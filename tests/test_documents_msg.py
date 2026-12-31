"""The Outlook `.msg` (MS-OXMSG) lane through its production entry points.

What this gate pins:

- sniffing: ``sniff`` answers ``Format.MSG`` for a message container and
  never misclassifies the committed legacy OLE trio under
  ``tests/legacy_corpus/`` (``.doc``/``.xls``/``.ppt``) or a
  password-protected Office package's outer CFB (``EncryptionInfo`` +
  ``EncryptedPackage``, the other OLE shape that shares the magic).
- conversion: the body priority (HTML, then LZFu-compressed RTF, then
  plain), the published MS-OXRTFCP ``LZFu`` vector, uncompressed ``MELA``
  RTF, the MS-OXRTFEX ``\fromhtml1`` shape V1 routes through the RTF
  reader (prose, list, table, and HYPERLINK preserved; the encapsulating
  HTML destinations dropped), and plain bodies through UTF-16, CP1252,
  and Shift-JIS. ``PR_HTML`` is read under its binary, UTF-16LE, and
  ``PtypString8`` spellings. The header block carries the message's own
  literals (``&amp;``, ``\\``) untouched in both modes, while only the
  anydoc-authored RTF body takes the entity/escape and hard-break
  stripping pass in ``to_text``.
- the refusals: forced ``backend=``, the PDF-only ``pages=``/
  ``password=``, a non-empty ``exclude_tags=``, an explicit ``max_bytes=``
  smaller than the input, a declared recipient/attachment count over its
  cap, a selected body whose value stream is missing, and a corrupted
  LZFu CRC all fail closed through the documented ``ValueError``.
- structured extraction: every ``MsgStructure``/``MsgPerson``/
  ``MsgAttachment`` field over the shared structure fixture (SMTP over
  X.500, submission vs delivery time, both raw body parts,
  metadata-only inline and depth-0-embedded attachments), the raw
  body-format vocabulary (``html``/``rtf``/``plain``/``none``, including
  an explicitly empty ``PR_BODY``), bounded metadata loss in
  ``unreadable_parts`` with the 32-entry cap, the 2,048 list caps'
  ``entries_truncated`` marker, structural equality, read-only
  immutability, and the ``path=``/``data=`` lanes agreeing.
- the property tag's wire word order: hand-written [MS-OXCDATA] literal
  entry bytes, independent of the fixture builder, resolve the subject,
  time, integer, string, and binary properties through both lanes, while
  the old inverted order matches nothing.
- geometry: all five surfaces answer exactly one unit of nothing for the
  single-flow format (``[None]`` / the empty single entry), from both
  lanes and from an explicit ``format="msg"``.
- the async twins: ``tors.documents.aio`` and ``tors_documents.aio``
  carry every msg surface through the existing thread hop with the same
  answers as the sync spellings; ``sniff`` and ``has_macros`` have twins too.
- GIL release: a 10 ms asyncio heartbeat stays responsive while a
  substantial message converts (``to_markdown``) and while a
  structure-dense message is extracted (``document_structure``) in a
  worker thread.

The fixtures come from ``tests/documents.py``'s deterministic CFB v3
builder — the corpus's single ``.msg`` writer.
"""

from __future__ import annotations

import asyncio
import re
import struct
from collections.abc import Callable
from pathlib import Path

import pytest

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
        Format,
        MsgAttachment,
        MsgPerson,
        MsgStructure,
        document_structure,
        page_geometry,
        page_images,
        page_layout,
        page_tables,
        page_text_chars,
        sniff,
        to_markdown,
        to_text,
    )
    from tors_documents import aio as payload_aio

    import tors.documents as documents
    from tors.documents import aio as shim_aio

from documents import (
    MsgBuilder,
    _cfb_container,
    generate_encrypted_office_package,
    generate_msg_html_string,
    generate_msg_minimal,
    generate_msg_structure,
    generate_msg_with_attachment,
)

LEGACY_DIR = Path(__file__).resolve().parent / "legacy_corpus"

# The official [MS-OXRTFCP] 3.1.1 Example 1 stream: 33 `LZFu` bytes that
# expand to ``{\rtf1\ansi\ansicpg1252\pard hello world}\r\n``. The protocol's
# own vector, so a decompressor regression cannot hide behind a fixture
# that encodes what the decompressor expects.
LZFU_HELLO = bytes(
    [
        0x2D, 0x00, 0x00, 0x00, 0x2B, 0x00, 0x00, 0x00, 0x4C, 0x5A, 0x46, 0x75,
        0xF1, 0xC5, 0xC7, 0xA7, 0x03, 0x00, 0x0A, 0x00, 0x72, 0x63, 0x70, 0x67,
        0x31, 0x32, 0x35, 0x42, 0x32, 0x0A, 0xF3, 0x20, 0x68, 0x65, 0x6C, 0x09,
        0x00, 0x20, 0x62, 0x77, 0x05, 0xB0, 0x6C, 0x64, 0x7D, 0x0A, 0x80, 0x0F,
        0xA0,
    ]
)


def _mela(rtf: bytes) -> bytes:
    """An uncompressed (``MELA``) compressed-RTF value wrapping ``rtf``: the
    COMPSIZE counts the payload plus the 12 remaining header bytes, and the
    spec forbids validating the zero CRC."""
    return struct.pack("<II", len(rtf) + 12, len(rtf)) + b"MELA" + struct.pack("<I", 0) + rtf


# An MS-OXRTFEX ``\fromhtml1`` body: the shape Outlook writes for an HTML
# message, where the HTML lives inside RTF as ``\*\htmltag`` destinations,
# a ``\pn`` bulleted list, a ``\trowd`` grid, and a ``HYPERLINK`` field. V1
# hands the decompressed RTF to the RTF reader instead of de-encapsulating
# it, so this is what that lane has to preserve (docs/documents.md's
# disclosed boundary).
FROMHTML1_RTF = (
    rb"{\rtf1\ansi\ansicpg1252\fromhtml1\deff0"
    rb"{\fonttbl{\f0\fswiss Arial;}}"
    rb"{\*\htmltag64 <html>}{\*\htmltag16 <body>}"
    rb"\pard\plain\f0\fs24 Prose paragraph about bushing torque.\par"
    rb"{\*\htmltag33 <ul>}"
    rb"\pard{\pntext\f2\'B7\tab}{\*\pn\pnlvlblt\pnf2\pnindent0{\pntxtb\'B7}}First item\par"
    rb"{\pntext\f2\'B7\tab}Second item\par"
    rb"{\*\htmltag34 </ul>}"
    rb"{\*\htmltag96 <table>}"
    rb"\pard\intbl\trowd\trgaph108\cellx2000\cellx4000 "
    rb"Cell A1\cell Cell B1\cell\row"
    rb"\trowd\trgaph108\cellx2000\cellx4000 Cell A2\cell Cell B2\cell\row"
    rb"{\*\htmltag97 </table>}"
    rb'\pard{\field{\*\fldinst{HYPERLINK "http://example.com/guide"}}'
    rb"{\fldrslt{\ul the linked text}}}\par"
    rb"{\*\htmltag17 </body>}{\*\htmltag65 </html>}"
    rb"}"
)


HTML_PARAGRAPH = b"<p>The bushing torque spec is 42 Nm; see the field handbook.</p>"


def _write(path: Path, raw: bytes) -> Path:
    path.write_bytes(raw)
    return path


# --- sniffing ----------------------------------------------------------------


class TestMsgSniffing:
    def test_sniff_answers_the_message_format(self) -> None:
        """``sniff`` is data-only and resolves the container by its MAPI
        property table; the format is the same string ``format=`` accepts."""
        assert sniff(generate_msg_structure()) is Format.MSG
        assert Format.MSG == "msg"

    def test_sniff_never_misclassifies_another_ole_container(self) -> None:
        """The legacy trio are real [MS-CFB]/OLE containers and the encrypted
        Office package is another; only the MAPI property table makes a
        message, so each keeps its own answer (or none at all)."""
        for name, expected in (
            ("t.doc", Format.DOC),
            ("book3.xls", Format.XLS),
            ("deck3.ppt", Format.PPT),
        ):
            assert sniff((LEGACY_DIR / name).read_bytes()) is expected, name
        assert sniff(generate_encrypted_office_package()) is None

    def test_an_explicit_msg_name_still_refuses_a_non_message(self, tmp_path: Path) -> None:
        """The explicit name is trusted, so a non-OLE body reaches the lane's
        own container refusal rather than being re-sniffed into another
        format."""
        with pytest.raises(ValueError, match="msg: malformed OLE container"):
            to_markdown(data=b"not an OLE container at all", format="msg")
        with pytest.raises(ValueError, match="msg: not an Outlook .msg file"):
            to_markdown(
                path=str(_write(tmp_path / "package.msg", generate_encrypted_office_package())),
                format="msg",
            )

    def test_ole_directory_guard_refuses_amplified_fat_on_sniff_and_conversion(
        self, tmp_path: Path
    ) -> None:
        """An OLE container that fails the pre-open directory guard—whether
        due to amplified FAT headers, truncated sectors, or an unsupported
        CFB version—returns ``None`` from ``sniff`` and fails conversion
        with a lane-neutral OLE pre-open guard error (never blaming
        ``anydoc:`` or ``Outlook .msg``)."""
        valid_doc = (LEGACY_DIR / "t.doc").read_bytes()

        def _assert_neutral_guard(raw: bytes, filename: str) -> None:
            assert sniff(raw) is None
            for call in (
                lambda: to_markdown(data=raw, format="doc"),
                lambda: to_markdown(path=str(_write(tmp_path / filename, raw))),
                lambda: to_text(path=str(_write(tmp_path / filename, raw))),
            ):
                with pytest.raises(ValueError, match=r"^OLE pre-open guard: ") as exc_info:
                    call()
                msg = str(exc_info.value)
                assert "anydoc:" not in msg
                assert "Outlook .msg" not in msg
                assert "MAPI" not in msg

        crafted = bytearray(valid_doc)
        struct.pack_into("<I", crafted, 44, 10_000)
        _assert_neutral_guard(bytes(crafted), "crafted.doc")

        for prefix_len in (600, 900):
            _assert_neutral_guard(valid_doc[:prefix_len], f"truncated-{prefix_len}.doc")

        bad_version = bytearray(valid_doc)
        struct.pack_into("<H", bad_version, 26, 5)
        _assert_neutral_guard(bytes(bad_version), "bad-version.doc")


# --- conversion --------------------------------------------------------------


class TestMsgConversion:
    def test_the_body_priority_is_html_then_rtf_then_plain(self) -> None:
        """All three body parts present: the rendered body is the HTML one,
        and dropping it hands the RTF one the lane (plain only when neither
        richer part exists)."""
        rtf = _mela(b"{\\rtf1\\ansi from rtf}")
        everything = (
            MsgBuilder()
            .binary(0x1013, b"<p>from html</p>")
            .binary(0x1009, rtf)
            .string(0x1000, "from plain")
            .build()
        )
        markdown = to_markdown(data=everything)[1]
        assert "from html" in markdown
        assert "from rtf" not in markdown and "from plain" not in markdown

        rtf_and_plain = MsgBuilder().binary(0x1009, rtf).string(0x1000, "from plain").build()
        markdown = to_markdown(data=rtf_and_plain)[1]
        assert "from rtf" in markdown
        assert "from plain" not in markdown

        plain = MsgBuilder().string(0x1000, "from plain").build()
        assert "from plain" in to_markdown(data=plain)[1]
        assert "from plain" in to_text(data=plain)[1]

    def test_the_published_lzfu_vector_decompresses_into_the_document(self) -> None:
        """``PR_RTF_COMPRESSED``'s LZFu mode end to end: the protocol's own
        example stream expands to its documented RTF and renders prose."""
        raw = MsgBuilder().string(0x0037, "Compressed").binary(0x1009, LZFU_HELLO).build()
        for rendered in (to_markdown(data=raw)[1], to_text(data=raw)[1]):
            assert "hello world" in rendered, rendered
            assert "Compressed" in rendered, rendered

    def test_an_encapsulated_html_body_renders_through_the_rtf_reader(self) -> None:
        """The disclosed V1 ``\\fromhtml1`` boundary: an HTML body Outlook
        stored as encapsulated RTF comes back with its prose, list items,
        table grid, and HYPERLINK target intact, and none of the
        encapsulating HTML destinations leak in as prose. The structure
        surface reports what happened — ``body_format="rtf"`` with
        ``body_html=None``, never HTML it did not de-encapsulate."""
        raw = MsgBuilder().binary(0x1009, _mela(FROMHTML1_RTF)).build()

        markdown = to_markdown(data=raw)[1]
        assert "Prose paragraph about bushing torque." in markdown
        assert re.search(r"^-\s.*First item$", markdown, re.MULTILINE), markdown
        assert re.search(r"^-\s.*Second item$", markdown, re.MULTILINE), markdown
        assert "| Cell A1 | Cell B1 |" in markdown
        assert "[the linked text](http://example.com/guide)" in markdown
        tags = ("<html>", "<body>", "<ul>", "<table>", "</html>")
        leaked = [tag for tag in tags if tag in markdown]
        assert not leaked, f"the encapsulation leaked into the body: {leaked}"

        assert "the linked text (http://example.com/guide)" in to_text(data=raw)[1]

        message = document_structure(data=raw).payload
        assert (message.body_format, message.body_html, message.has_rtf) == ("rtf", None, True)

    def test_only_the_anydoc_body_takes_the_entity_and_hard_break_pass(self) -> None:
        """The header carries the message's own literals: ``to_text`` must not
        unescape ``&amp;`` there or interpret ``\\*`` as Markdown. The RTF
        body is anydoc-authored Markdown, so its ``\\<`` escape and its
        trailing-backslash hard break DO become plain text."""
        rtf = b"{\\rtf1\\ansi Tom & Jerry\\par Line one\\line Line two <angle>}"
        raw = (
            MsgBuilder()
            .string(0x0037, r"Q&amp;A \ path \*literal\*")
            .binary(0x1009, _mela(rtf))
            .build()
        )
        markdown = to_markdown(data=raw)[1]
        assert r"Q&amp;A \ path \*literal\*" in markdown
        assert r"\<angle>" in markdown, "the anydoc body is Markdown-escaped"

        text = to_text(data=raw)[1]
        assert r"Q&amp;A \ path \*literal\*" in text, "the header is not unescaped"
        assert "<angle>" in text, "the body's escape is stripped in text mode"
        assert r"\<angle>" not in text, "the body's escape survived the text pass"
        assert "Line one\nLine two" in text, "the body's hard break becomes a newline"

    @pytest.mark.parametrize(
        ("codepage", "text", "payload"),
        [
            (None, "Héllo — wörld ✓", None),
            (1252, "café – “quoted”", "café – “quoted”".encode("cp1252")),
            (932, "日本語のテキスト", "日本語のテキスト".encode("shift_jis")),
            # WHATWG decodes CP20127's mislabeled high bytes as Windows-1252.
            (20127, "Euro €", b"Euro \x80"),
        ],
        ids=["utf16", "cp1252", "shift-jis", "us-ascii-windows-fallback"],
    )
    def test_plain_bodies_decode_through_their_codepage(
        self, codepage: int | None, text: str, payload: bytes | None
    ) -> None:
        builder = MsgBuilder().string(0x0037, "Encoded")
        if payload is None:
            builder.string(0x1000, text)
        else:
            assert codepage is not None
            builder.integer(0x3FFD, codepage).string8(0x1000, payload)
        raw = builder.build()
        for rendered in (to_markdown(data=raw)[1], to_text(data=raw)[1]):
            assert text in rendered, rendered

    def test_a_plain_body_is_not_interpreted_as_markdown(self) -> None:
        """A plain body is already text: Markdown-looking punctuation and
        backslashes in it are message content, not formatting to strip."""
        body = r"Literal \*stars\*, [brackets](target), and C:\\mail\\today"
        raw = MsgBuilder().string(0x1000, body).build()

        assert to_text(data=raw)[1] == body

    def test_an_html_body_decodes_through_the_internet_codepage(self) -> None:
        """``PR_HTML`` is a byte string in ``PidTagInternetCodepage``; a
        message whose two codepages differ must decode the HTML through the
        internet one, not the plain body's."""
        raw = (
            MsgBuilder()
            .integer(0x3FFD, 932)
            .integer(0x3FDE, 1252)
            .binary(0x1013, "<p>café &amp; more</p>".encode("cp1252"))
            .build()
        )
        assert "café & more" in to_markdown(data=raw)[1]

    @pytest.mark.parametrize(
        "codepages",
        [
            {},
            {0x3FDE: 1252},
            {0x3FDE: 932},
            {0x3FDE: 1251},
            {0x3FFD: 1252},
        ],
        ids=[
            "no-codepage",
            "internet-1252",
            "internet-932",
            "internet-1251",
            "message-1252",
        ],
    )
    def test_a_utf16_html_body_renders_through_every_surface(
        self, codepages: dict[int, int]
    ) -> None:
        """The ``PtypString`` spelling (``0x1013001F``) is decoded as
        UTF-16LE regardless of explicit codepage properties, takes the HTML
        slot ahead of RTF and plain text, and keeps an in-band
        ``<meta charset>`` as content rather than decoding the
        already-decoded text a second time."""
        html = '<meta charset="windows-1252"><p>café 日本語 &amp; more</p>'
        builder = MsgBuilder()
        for prop_id, codepage in codepages.items():
            builder.integer(prop_id, codepage)
        raw = (
            builder.string(0x1013, html)
            .binary(0x1009, _mela(b"{\\rtf1 rtf body}"))
            .string(0x1000, "plain body")
            .build()
        )

        assert "café 日本語 & more" in to_markdown(data=raw)[1]
        assert "café 日本語 & more" in to_text(data=raw)[1]
        payload = document_structure(data=raw).payload
        assert (payload.body_format, payload.body_html, payload.body_text) == (
            "html",
            html,
            "plain body",
        )
        assert payload.unreadable_parts == []

    @pytest.mark.parametrize(
        ("codepages", "html_bytes", "expected_html", "expected_losses"),
        [
            (
                {0x3FDE: 1252, 0x3FFD: 65001},
                b"<p>caf\xe9</p>",
                "<p>café</p>",
                [],
            ),
            ({0x3FFD: 1252}, b"<p>caf\xe9</p>", "<p>café</p>", []),
            (
                {},
                b'<meta charset="windows-1252"><p>caf\xe9</p>',
                '<meta charset="windows-1252"><p>café</p>',
                [],
            ),
            ({}, b"<p>caf\xc3\xa9</p>", "<p>café</p>", []),
            (
                {},
                b'\xef\xbb\xbf<meta charset="windows-1252"><p>caf\xc3\xa9</p>',
                '<meta charset="windows-1252"><p>café</p>',
                [],
            ),
            ({}, b"<p>caf\xe9</p>", "<p>café</p>", []),
            (
                {0x3FFD: 0xDEAD},
                b"<p>caf\xe9</p>",
                "<p>café</p>",
                ["codepage 57005 is unassigned; text decoded as windows-1252"],
            ),
        ],
        ids=[
            "internet-codepage",
            "message-codepage",
            "meta-charset-sniff",
            "utf8-sniff",
            "utf8-bom-overrides-meta",
            "legacy-byte-sniff",
            "unassigned-codepage",
        ],
    )
    def test_an_html_string8_body_decodes_through_its_codepage_mode(
        self,
        codepages: dict[int, int],
        html_bytes: bytes,
        expected_html: str,
        expected_losses: list[str],
    ) -> None:
        """The ``PtypString8`` spelling (``0x1013001E``) decodes through an
        explicit internet codepage first, then an explicit message codepage,
        then the HTML lane's sniffing, and an unassigned id falls back to
        Windows-1252 with one loss note."""
        builder = MsgBuilder()
        for prop_id, codepage in codepages.items():
            builder.integer(prop_id, codepage)
        raw = (
            builder.string8(0x1013, html_bytes)
            .binary(0x1009, _mela(b"{\\rtf1 rtf body}"))
            .string(0x1000, "plain body")
            .build()
        )

        assert "café" in to_markdown(data=raw)[1]
        assert "café" in to_text(data=raw)[1]
        payload = document_structure(data=raw).payload
        assert payload.body_format == "html"
        assert payload.body_html == expected_html
        assert payload.body_text == "plain body"
        assert payload.has_rtf is True
        assert payload.unreadable_parts == expected_losses

    def test_a_string_typed_html_body_over_its_ceiling_fails_by_declared_size(self) -> None:
        """The UTF-16 spelling's value stream carries the same 16 MiB body
        ceiling as the binary one, refused on the declaration before a byte
        is read in conversion and structured extraction alike."""
        ceiling = 16 * 1024 * 1024
        raw = MsgBuilder().string(0x1013, "x" * (ceiling // 2)).build()
        for convert in (to_markdown, to_text, document_structure):
            with pytest.raises(ValueError) as caught:
                convert(data=raw)
            assert f"{ceiling + 2} bytes, over its {ceiling}-byte ceiling" in str(caught.value), (
                caught.value
            )

    @pytest.mark.parametrize(
        ("codepage", "encoding", "html", "expected_text"),
        [
            (
                1252,
                "cp1252",
                '<html><head><meta charset="windows-1252"></head>'
                "<body><p>café naïve</p></body></html>",
                "café naïve",
            ),
            (
                1252,
                "cp1252",
                '<html><head><meta http-equiv="Content-Type" '
                'content="text/html; charset=windows-1252"></head>'
                "<body><p>café naïve</p></body></html>",
                "café naïve",
            ),
            (
                932,
                "cp932",
                '<html><head><meta charset="shift_jis"></head>'
                "<body><p>日本語</p></body></html>",
                "日本語",
            ),
        ],
        ids=["cp1252-meta-charset", "cp1252-http-equiv", "cp932-shift-jis-meta"],
    )
    def test_html_body_with_meta_charset_is_not_double_decoded(
        self,
        codepage: int,
        encoding: str,
        html: str,
        expected_text: str,
    ) -> None:
        """``PR_HTML`` is decoded once from ``PidTagInternetCodepage``; an
        in-band legacy ``<meta charset>`` must not trigger a second decode
        through the raw-HTML path, and conversion and structure must agree."""
        raw = MsgBuilder().integer(0x3FDE, codepage).binary(0x1013, html.encode(encoding)).build()

        assert to_markdown(data=raw)[1].strip() == expected_text
        assert to_text(data=raw)[1].strip() == expected_text
        report = document_structure(data=raw)
        assert isinstance(report.payload, MsgStructure)
        assert report.payload.body_html == html

    def test_the_header_block_names_only_the_present_fields(self) -> None:
        """A subject-only message renders one heading and no separator rule
        (there is no body to separate); the full header uses the concise
        GFM block with no YAML frontmatter."""
        subject_only = MsgBuilder().string(0x0037, "Only a subject").build()
        assert to_markdown(data=subject_only)[1] == "# Only a subject\n\n"

        full = (
            MsgBuilder()
            .string(0x0037, "Subject")
            .string(0x0042, "Alice")
            .string(0x5D02, "alice@example.com")
            .string(0x0E04, "Bob <bob@example.com>")
            .string(0x0E03, "Carol <carol@example.com>")
            .time(0x0039, 134_411_343_950_000_000)
            .string(0x1000, "Body text.")
            .build()
        )
        markdown = to_markdown(data=full)[1]
        assert markdown == (
            "# Subject\n\n"
            "**From:** Alice <alice@example.com>\n\n"
            "**To:** Bob <bob@example.com>\n\n"
            "**Cc:** Carol <carol@example.com>\n\n"
            "**Date:** 2026-12-07T16:26:35Z\n\n"
            "---\n\n"
            "Body text."
        ), markdown
        text = to_text(data=full)[1]
        assert text.startswith("Subject\n\nFrom: Alice <alice@example.com>\n")
        assert "To: Bob <bob@example.com>" in text
        assert "Cc: Carol <carol@example.com>" in text
        assert "Body text." in text

    def test_a_valid_html_spelling_does_not_read_missing_lower_streams(self) -> None:
        """A readable primary short-circuits the spelling precedence, so a
        lower property entry with no value stream causes neither a refusal
        nor a structure-lane loss."""
        cases = (
            (
                "binary",
                "<p>binary</p>",
                "binary",
                MsgBuilder()
                .binary(0x1013, b"<p>binary</p>")
                .raw_entry(0x1013, 0x001F)
                .raw_entry(0x1013, 0x001E)
                .build(),
            ),
            (
                "utf16",
                "<p>unicode</p>",
                "unicode",
                MsgBuilder()
                .string(0x1013, "<p>unicode</p>")
                .raw_entry(0x1013, 0x001E)
                .build(),
            ),
        )
        for case, html, text, raw in cases:
            assert text in to_markdown(data=raw)[1], case
            assert text in to_text(data=raw)[1], case
            payload = document_structure(data=raw).payload
            assert payload.body_html == html, case
            assert payload.unreadable_parts == [], case

    @pytest.mark.parametrize(
        "prop_type",
        [0x0102, 0x001F, 0x001E],
        ids=["binary", "utf16", "string8"],
    )
    def test_a_corrupted_selected_body_fails_closed(self, prop_type: int) -> None:
        """A body property whose value stream is missing is a refusal, not a
        silently empty document: the caller asked for the body and the
        container lies about it. The rule is the same for every ``PR_HTML``
        spelling."""
        raw = MsgBuilder().raw_entry(0x1013, prop_type).string(0x1000, "plain fallback").build()
        for convert in (to_markdown, to_text):
            with pytest.raises(ValueError, match="property 0x1013 has no value stream"):
                convert(data=raw)

    def test_a_bad_lzfu_crc_fails_closed(self) -> None:
        """The compressed-RTF header's CRC is verified before the body is
        trusted: one flipped CRC byte is a refusal naming the check."""
        corrupt = bytearray(LZFU_HELLO)
        corrupt[12] ^= 0xFF
        raw = MsgBuilder().binary(0x1009, bytes(corrupt)).build()
        for convert in (to_markdown, to_text):
            with pytest.raises(ValueError, match="CRC-32"):
                convert(data=raw)

    def test_a_body_over_its_stream_ceiling_fails_by_declared_size(self) -> None:
        """A value stream declaring more than its 16 MiB body ceiling is
        refused on the declaration, naming both numbers, before the stream is
        read. The other two bounds `read_stream` checks — a spent cumulative
        read budget, and a declaration the remaining budget cannot cover —
        are internal state the public surface cannot drive, so
        `msg_impl`'s own tests pin their order."""
        ceiling = 16 * 1024 * 1024
        # A `PtypString` value is UTF-16LE plus its terminating NUL.
        raw = MsgBuilder().string(0x1000, "x" * (ceiling // 2)).build()
        for convert in (to_markdown, to_text):
            with pytest.raises(ValueError) as caught:
                convert(data=raw)
            assert f"{ceiling + 2} bytes, over its {ceiling}-byte ceiling" in str(caught.value), (
                caught.value
            )


# --- the property tag's wire word order --------------------------------------


def _wire_entry(tag: bytes, value: bytes = b"") -> bytes:
    """One hand-written 16-byte [MS-OXMSG] 2.4.2.1/2.4.2.2 property entry from
    its four literal tag bytes, the property type on the wire first and then the
    property id. Nothing here goes through ``_msg_property_tag`` or
    ``MsgBuilder``."""
    assert len(tag) == 4
    return tag + struct.pack("<I", 0x2 | 0x4) + value + b"\0" * (8 - len(value))


def _wire_variable(size: int) -> bytes:
    """A variable-length entry's inline bytes: Size then Reserved."""
    return struct.pack("<II", size, 0)


def _raw_msg(
    table: bytes, streams: dict[str, bytes], objects: dict[str, dict[str, bytes]]
) -> bytes:
    """A CFB container assembled from a hand-written property table."""
    tree: dict[str, object] = {"__properties_version1.0": table}
    tree.update(streams)
    tree.update(objects)
    return _cfb_container(tree)


class TestMsgPropertyTagWireOrder:
    def test_type_then_id_wire_bytes_resolve_every_property(self) -> None:
        """The [MS-OXCDATA] wire layout end to end: every property entry is
        written from its literal tag bytes, so the reader cannot share an
        inversion with the fixture builder that would keep a tautological
        suite green. Both extraction and structure inspection resolve the
        subject, the submission time, an integer codepage, a
        ``PtypInteger16`` with non-zero reserved bytes, a ``PtypString8``
        body, a binary HTML part, and a recipient and attachment table."""
        # Outlook can omit the stream's terminating NUL while Size still
        # accounts for it.
        subject = "Raw subject".encode("utf-16-le")
        body = b"caf\xc3\xa9 body\0"
        html = b"<p>caf\xe9</p>"
        display_name = "Raw recipient\0".encode("utf-16-le")
        filename = "raw.bin\0".encode("utf-16-le")
        table = (
            b"\0" * 16
            + struct.pack("<II", 1, 1)
            + b"\0" * 8
            + _wire_entry(b"\x1f\x00\x37\x00", _wire_variable(len(subject) + 2))
            + _wire_entry(b"\x40\x00\x39\x00", struct.pack("<Q", 134_411_343_950_000_000))
            # Distinct codepages make both integer widths observable: the
            # Integer32 message codepage decodes the UTF-8 plain body, while
            # the Integer16 internet codepage decodes the CP1252 HTML body.
            + _wire_entry(b"\x03\x00\xfd\x3f", struct.pack("<I", 65001))
            + _wire_entry(b"\x02\x00\xde\x3f", b"\xe4\x04\xaa\xbb\xcc\xdd\xee\xff")
            + _wire_entry(b"\x1e\x00\x00\x10", _wire_variable(len(body)))
            + _wire_entry(b"\x02\x01\x13\x10", _wire_variable(len(html)))
        )
        recipient_table = (
            b"\0" * 8
            + _wire_entry(b"\x03\x00\x15\x0c", struct.pack("<I", 1))
            + _wire_entry(b"\x1f\x00\x01\x30", _wire_variable(len(display_name)))
        )
        attachment_table = (
            b"\0" * 8
            + _wire_entry(b"\x03\x00\x05\x37", struct.pack("<I", 1))
            + _wire_entry(b"\x1f\x00\x07\x37", _wire_variable(len(filename)))
        )
        raw = _raw_msg(
            table,
            {
                "__substg1.0_0037001F": subject,
                "__substg1.0_1000001E": body,
                "__substg1.0_10130102": html,
            },
            {
                "__recip_version1.0_#00000000": {
                    "__properties_version1.0": recipient_table,
                    "__substg1.0_3001001F": display_name,
                },
                "__attach_version1.0_#00000000": {
                    "__properties_version1.0": attachment_table,
                    "__substg1.0_3707001F": filename,
                    "__substg1.0_37010102": b"payload",
                },
            },
        )

        for rendered in (to_markdown(data=raw)[1], to_text(data=raw)[1]):
            assert "Raw subject" in rendered
            assert "2026-12-07T16:26:35Z" in rendered
            assert "caf\u00e9" in rendered
            assert "caf\u00e9 body" not in rendered

        message = document_structure(data=raw).payload
        assert message.subject == "Raw subject"
        assert message.sent_at == "2026-12-07T16:26:35Z"
        assert (message.body_format, message.body_text, message.body_html) == (
            "html",
            "caf\u00e9 body",
            "<p>caf\u00e9</p>",
        )
        assert [person.name for person in message.to] == ["Raw recipient"]
        assert [(a.filename, a.method, a.size_bytes) for a in message.attachments] == [
            ("raw.bin", "by_value", len(b"payload"))
        ]
        assert message.unreadable_parts == []

    def test_inverted_id_then_type_wire_bytes_match_no_property(self) -> None:
        """The pre-fix on-disk layout, written literally: the property id in
        wire bytes 0..2 and the type in bytes 2..4. The value streams exist
        under their spec names, so only the tag word order can be what fails
        to match them."""
        subject = "Inverted\0".encode("utf-16-le")
        table = (
            b"\0" * 16
            + struct.pack("<II", 1, 0)
            + b"\0" * 8
            + _wire_entry(b"\x37\x00\x1f\x00", _wire_variable(len(subject)))
        )
        recipient_table = b"\0" * 8 + _wire_entry(b"\x15\x0c\x03\x00", struct.pack("<I", 1))
        raw = _raw_msg(
            table,
            {"__substg1.0_0037001F": subject},
            {"__recip_version1.0_#00000000": {"__properties_version1.0": recipient_table}},
        )

        assert "Inverted" not in to_markdown(data=raw)[1]
        message = document_structure(data=raw).payload
        assert message.subject is None
        assert message.body_format == "none"
        assert message.to == []
        assert message.unreadable_parts == ["recipient 0 has no usable recipient type"]


@pytest.mark.parametrize("convert", [to_markdown, to_text], ids=["to_markdown", "to_text"])
class TestMsgArgumentRefusals:
    def test_forced_backends_are_the_capability_refusal(self, convert) -> None:
        """No third-party engine reads MS-OXMSG, so a forced backend is the
        conversion lane's own ``UnsupportedBackend`` message."""
        raw = generate_msg_structure()
        for backend in ("oxide", "anydoc"):
            with pytest.raises(ValueError) as raised:
                convert(data=raw, backend=backend)
            assert str(raised.value) == (
                f'backend "{backend}" cannot read format "msg": use backend=\'auto\''
            )

    def test_pdf_only_arguments_are_refused_by_name(self, convert) -> None:
        raw = generate_msg_structure()
        for kwargs, fragment in (
            ({"pages": 1}, 'pages= applies to PDF documents only, not "msg"'),
            ({"password": "secret"}, 'password= applies to PDF documents only, not "msg"'),
            (
                {"exclude_tags": ["nav"]},
                'exclude_tags= applies to HTML documents only, not "msg"',
            ),
        ):
            with pytest.raises(ValueError) as raised:
                convert(data=raw, **kwargs)
            assert str(raised.value) == fragment

    def test_an_explicit_ceiling_binds_before_the_parse(self, convert) -> None:
        raw = generate_msg_structure()
        with pytest.raises(ValueError, match="input ceiling") as raised:
            convert(data=raw, max_bytes=len(raw) - 1)
        assert f"the input ceiling is {len(raw) - 1} bytes" in str(raised.value)

    @pytest.mark.parametrize("recipients,attachments", [(2049, 0), (0, 2049)])
    def test_a_declared_collection_over_its_cap_fails_closed(
        self, convert, recipients: int, attachments: int
    ) -> None:
        """Conversion holds no partial message: a declared count over the
        2,048 cap is refused (the structure lane reports the truncation
        instead, its own bounded-degradation contract)."""
        raw = MsgBuilder().declared_counts(recipients, attachments).build()
        kind = "recipient" if recipients else "attachment"
        with pytest.raises(ValueError, match=f"declared {kind} count 2049 exceeds the 2048-entry"):
            convert(data=raw)


# --- structured extraction ---------------------------------------------------


class TestMsgStructure:
    def test_the_payload_pins_every_public_field(self) -> None:
        """The structure fixture's payload: the sender, the To/Cc/Bcc
        partition with the SMTP spelling preferred over an X.500 DN (whose
        own address type is preserved), the envelope fields, the submission
        and delivery times kept apart, both raw body parts (``body_format``
        names the one conversion renders), and the metadata-only
        attachments in the message's own numbering."""
        report = document_structure(data=generate_msg_structure())
        assert report.format == "msg"
        assert isinstance(report.payload, MsgStructure)
        msg = report.payload
        assert isinstance(msg.sender, MsgPerson)
        assert (msg.sender.name, msg.sender.address, msg.sender.address_type) == (
            "Alice & Bob",
            "alice@example.com",
            "SMTP",
        )
        assert [(p.name, p.address, p.address_type) for p in msg.to] == [
            ("Bob", "bob@example.com", "SMTP")
        ]
        assert [(p.name, p.address, p.address_type) for p in msg.cc] == [
            ("Carol", "/o=Contoso/cn=Carol", "EX")
        ]
        assert [(p.name, p.address, p.address_type) for p in msg.bcc] == [
            (None, "dave@example.com", "SMTP")
        ]
        assert msg.subject == f"Quarterly & <numbers> {chr(0xE9)}"
        assert msg.message_class == "IPM.Note"
        assert msg.message_id == "<quarterly@example.com>"
        assert msg.in_reply_to == "<earlier@example.com>"
        assert msg.sent_at == "2026-12-07T16:26:35Z"
        assert msg.received_at == "2026-12-07T16:26:40Z"
        assert msg.body_format == "html"
        assert msg.body_html == "<p>HTML body</p>"
        assert msg.body_text == "Plain body text."
        assert msg.has_rtf is False
        assert all(isinstance(attachment, MsgAttachment) for attachment in msg.attachments)
        assert [
            (a.index, a.filename, a.mime_type, a.content_id, a.size_bytes, a.method, a.is_inline)
            for a in msg.attachments
        ] == [
            (0, "quarterly.txt", "text/plain", "part-1", 16, "by_value", True),
            (1, "forwarded.msg", None, None, None, "embedded_msg", False),
        ]
        assert msg.unreadable_parts == []
        assert msg.entries_truncated is False
        # A depth-0 embedded message is reported, never walked: its own
        # properties stay inside the attachment storage.
        assert "Forwarded" not in (msg.subject or "")
        assert "Forwarded" not in (msg.body_text or "")
        assert "Forwarded" not in (msg.body_html or "")

    def test_the_raw_body_fields_name_what_conversion_would_render(self) -> None:
        """``body_format`` follows the conversion priority but the raw parts
        are reported verbatim: an HTML message keeps its plain body too, an
        RTF message reports ``body_format="rtf"`` with ``body_html=None``
        (the V1 ``\\fromhtml1`` scope), and an explicitly empty ``PR_BODY``
        is plain text that happens to be empty — not a missing body."""
        html = document_structure(
            data=MsgBuilder().binary(0x1013, b"<p>html</p>").string(0x1000, "plain").build()
        ).payload
        assert (
            html.body_format,
            html.body_html,
            html.body_text,
            html.has_rtf,
        ) == ("html", "<p>html</p>", "plain", False)

        rtf_report = document_structure(
            data=MsgBuilder().binary(0x1009, _mela(b"{\\rtf1 x}")).build()
        )
        assert (
            rtf_report.payload.body_format,
            rtf_report.payload.body_html,
            rtf_report.payload.body_text,
        ) == ("rtf", None, None)
        assert rtf_report.payload.has_rtf is True

        plain = document_structure(data=MsgBuilder().string(0x1000, "plain").build()).payload
        assert (plain.body_format, plain.body_html, plain.body_text, plain.has_rtf) == (
            "plain",
            None,
            "plain",
            False,
        )

        empty = document_structure(data=MsgBuilder().string(0x1000, "").build()).payload
        assert (empty.body_format, empty.body_text) == ("plain", "")

        none = document_structure(data=MsgBuilder().string(0x0037, "subject only").build()).payload
        assert (none.body_format, none.body_html, none.body_text, none.has_rtf) == (
            "none",
            None,
            None,
            False,
        )

    @pytest.mark.parametrize(
        "prop_type",
        [0x0102, 0x001F, 0x001E],
        ids=["binary", "utf16", "string8"],
    )
    @pytest.mark.parametrize(
        ("flags", "loss"),
        [
            (0x2 | 0x4, "property 0x1013 has no value stream"),
            (0x4, "property 0x1013 is marked unreadable"),
        ],
        ids=["missing-stream", "unreadable-entry"],
    )
    def test_a_damaged_html_spelling_owns_the_property_in_both_lanes(
        self, prop_type: int, flags: int, loss: str
    ) -> None:
        """A damaged primary is not skipped for a valid lower HTML spelling:
        conversion refuses, while structure records one loss and selects the
        readable RTF part ahead of plain text."""
        builder = MsgBuilder().raw_entry(0x1013, prop_type, flags=flags)
        if prop_type == 0x0102:
            builder.string(0x1013, "<p>lower unicode</p>")
            builder.string8(0x1013, b"<p>lower string8</p>")
        elif prop_type == 0x001F:
            builder.string8(0x1013, b"<p>lower string8</p>")
        raw = (
            builder.binary(0x1009, _mela(b"{\\rtf1 rtf body}"))
            .string(0x1000, "plain body")
            .build()
        )

        for convert in (to_markdown, to_text):
            with pytest.raises(ValueError, match=loss):
                convert(data=raw)
        payload = document_structure(data=raw).payload
        assert (payload.body_format, payload.body_html, payload.body_text) == (
            "rtf",
            None,
            "plain body",
        )
        assert payload.has_rtf is True
        assert payload.unreadable_parts == [loss]

    @pytest.mark.parametrize(
        "prop_type",
        [0x0102, 0x001F, 0x001E],
        ids=["binary", "utf16", "string8"],
    )
    @pytest.mark.parametrize("value", [b"", b"\0", b"\0\0"], ids=["empty", "nul", "two-nuls"])
    def test_an_empty_html_body_still_selects_html(self, prop_type: int, value: bytes) -> None:
        """Empty and NUL-only values are present HTML bodies, not a reason
        to fall through to the RTF or plain parts."""
        raw = (
            MsgBuilder()
            .raw_entry(0x1013, prop_type)
            .raw_stream(f"__substg1.0_1013{prop_type:04X}", value)
            .binary(0x1009, _mela(b"{\\rtf1 rtf body}"))
            .string(0x1000, "plain body")
            .build()
        )

        payload = document_structure(data=raw).payload

        assert (payload.body_format, payload.body_html, payload.body_text) == (
            "html",
            "",
            "plain body",
        )
        assert payload.has_rtf is True
        assert payload.unreadable_parts == []

    def test_metadata_losses_are_reported_without_failing(self) -> None:
        """The bounded-degradation contract through the public API: a
        DLP-stripped attachment (metadata intact, payload removed), a
        recipient without a usable type, a sub-storage with no property
        table, and an unassigned codepage are each reported in
        ``unreadable_parts`` (sanitized, in parse order) while the rest of
        the message is still served — and none sets ``entries_truncated``,
        which belongs to the list caps."""
        stripped = MsgBuilder.object()
        stripped.integer(0x3705, 1).string(0x3707, "stripped.txt")
        untyped = MsgBuilder.object()
        untyped.string(0x3001, "nameless")
        raw = (
            MsgBuilder()
            .string(0x0037, "losses")
            .attachment(0, stripped)
            .recipient(0, untyped)
            .build()
        )
        msg = document_structure(data=raw).payload
        assert [(a.filename, a.size_bytes, a.method) for a in msg.attachments] == [
            ("stripped.txt", None, "by_value")
        ]
        assert msg.to == [] and msg.cc == [] and msg.bcc == []
        assert msg.unreadable_parts == [
            "recipient 0 has no usable recipient type",
            "attachment 0 payload stream is missing",
        ]
        assert msg.entries_truncated is False

        tableless = MsgBuilder.object().without_property_stream()
        raw = MsgBuilder().attachment(3, tableless).build()
        msg = document_structure(data=raw).payload
        assert msg.attachments == []
        assert msg.unreadable_parts == ["attachment 3 has no property table"]

        raw = MsgBuilder().integer(0x3FFD, 0xDEAD).string8(0x1000, b"caf\xe9").build()
        msg = document_structure(data=raw).payload
        assert msg.body_text == f"caf{chr(0xE9)}"
        assert msg.unreadable_parts == [
            "codepage 57005 is unassigned; text decoded as windows-1252"
        ]

    def test_the_loss_list_is_capped_and_marks_the_truncation(self) -> None:
        """Thirty-six independent metadata losses keep the first 32 in parse
        order and set ``entries_truncated``: the cap is on record rather
        than silently applied."""
        builder = MsgBuilder()
        for index in range(36):
            builder.recipient(index, MsgBuilder.object().string(0x3001, "nameless"))
        msg = document_structure(data=builder.build()).payload
        assert len(msg.unreadable_parts) == 32
        assert msg.unreadable_parts[0] == "recipient 0 has no usable recipient type"
        assert msg.unreadable_parts[-1] == "recipient 31 has no usable recipient type"
        assert msg.entries_truncated is True

    def test_exactly_the_loss_list_cap_is_not_truncated(self) -> None:
        """The cap is inclusive: exactly 32 losses all fit, so none was dropped
        and ``entries_truncated`` stays false until a 33rd loss arrives."""
        builder = MsgBuilder()
        for index in range(32):
            builder.recipient(index, MsgBuilder.object().string(0x3001, "nameless"))

        msg = document_structure(data=builder.build()).payload

        assert len(msg.unreadable_parts) == 32
        assert msg.entries_truncated is False

    @pytest.mark.parametrize("recipients,attachments", [(2049, 0), (0, 2049)])
    def test_a_declared_collection_over_its_cap_marks_the_truncation(
        self, recipients: int, attachments: int
    ) -> None:
        """The structure lane degrades instead of refusing: a declared count
        over 2,048 truncates the payload and records the missing storages."""
        raw = MsgBuilder().declared_counts(recipients, attachments).build()
        msg = document_structure(data=raw).payload
        assert msg.entries_truncated is True
        kind = "recipient" if recipients else "attachment"
        plural = f"{kind}s"
        assert msg.unreadable_parts == [f"declared 2049 {plural} but found 0 {kind} storages"]

    def test_non_storage_collection_entries_and_declared_count_mismatches_report_loss(
        self,
    ) -> None:
        """Prefix-matching root streams and root headers declaring more
        recipients or attachments than sub-storages present are reported in
        ``unreadable_parts`` rather than silently omitted."""
        stream_entries = (
            MsgBuilder()
            .raw_stream("__recip_version1.0_#00000000", b"not a storage")
            .raw_stream("__attach_version1.0_#00000000", b"also not a storage")
            .build()
        )
        msg = document_structure(data=stream_entries).payload
        assert msg.to == [] and msg.cc == [] and msg.bcc == []
        assert msg.attachments == []
        assert msg.entries_truncated is False
        assert msg.unreadable_parts == [
            "1 non-storage recipient root entry ignored",
            "1 non-storage attachment root entry ignored",
        ]

        one_recipient = (
            MsgBuilder.object()
            .integer(0x0C15, 1)
            .string(0x3001, "Bob")
            .string(0x39FE, "bob@example.com")
        )
        mismatched = MsgBuilder().declared_counts(2, 2).recipient(0, one_recipient).build()
        msg = document_structure(data=mismatched).payload
        assert len(msg.to) == 1 and msg.attachments == []
        assert msg.entries_truncated is False
        assert msg.unreadable_parts == [
            "declared 2 recipients but found 1 recipient storage",
            "declared 2 attachments but found 0 attachment storages",
        ]

    def test_inline_and_regular_attachments_are_distinguished_by_content_id(self) -> None:
        """``is_inline`` is exactly the presence of a content id: an inline
        part carries one, a regular by-value attachment does not."""
        inline = MsgBuilder.object()
        inline.integer(0x3705, 1).string(0x3707, "logo.png").string(0x3712, "logo-1")
        inline.binary(0x3701, b"png")
        regular = MsgBuilder.object()
        regular.integer(0x3705, 1).string(0x3707, "report.txt").binary(0x3701, b"report")
        raw = MsgBuilder().attachment(0, inline).attachment(1, regular).build()
        msg = document_structure(data=raw).payload
        assert [(a.filename, a.content_id, a.is_inline) for a in msg.attachments] == [
            ("logo.png", "logo-1", True),
            ("report.txt", None, False),
        ]

    def test_rtf_metadata_losses_are_reported_without_changing_body_presence(self) -> None:
        """``has_rtf`` records the raw property's presence, not conversion
        success. An unreadable entry or missing value stream is nevertheless an
        independent loss, with the readable plain body preserved alongside it."""
        cases = (
            (
                "missing-stream",
                MsgBuilder().raw_entry(0x1009, 0x0102),
                "property 0x1009 has no value stream",
            ),
            (
                "unreadable-entry",
                MsgBuilder().raw_entry(0x1009, 0x0102, flags=0x4),
                "property 0x1009 is marked unreadable",
            ),
        )
        for case, builder, loss in cases:
            raw = builder.string(0x1000, "plain body").build()

            msg = document_structure(data=raw).payload

            assert (msg.body_format, msg.body_text, msg.has_rtf) == (
                "rtf",
                "plain body",
                True,
            ), case
            assert msg.unreadable_parts == [loss], case

    def test_forced_backends_and_the_ceiling_bind_the_structure_parse(self) -> None:
        """The structure lane reuses conversion's backend row and its own
        pre-parse ceiling: a forced backend is the same capability refusal,
        and an explicit ``max_bytes`` below the input refuses before the
        container is opened."""
        raw = generate_msg_structure()
        for backend in ("oxide", "anydoc"):
            with pytest.raises(ValueError) as raised:
                document_structure(data=raw, backend=backend)
            assert str(raised.value) == (
                f'backend "{backend}" cannot read format "msg": use backend=\'auto\''
            )
        with pytest.raises(ValueError, match="input ceiling") as raised:
            document_structure(data=raw, max_bytes=len(raw) - 1)
        assert f"the input ceiling is {len(raw) - 1} bytes" in str(raised.value)
        with pytest.raises(ValueError, match="max_cell_chars serves xlsx and ods only") as raised:
            document_structure(data=raw, max_cell_chars=10)
        assert "resolved format is msg" in str(raised.value)

    def test_the_payload_is_structurally_comparable_and_read_only(self) -> None:
        """Two calls over the same bytes compare structurally at every level,
        and the native classes are read-only: a caller cannot mutate a
        shared report in place."""
        raw = generate_msg_structure()
        first = document_structure(data=raw)
        second = document_structure(data=raw)
        assert first == second
        assert first.payload == second.payload
        msg = first.payload
        for obj, attribute in (
            (msg, "subject"),
            (msg.sender, "name"),
            (msg.to[0], "address"),
            (msg.attachments[0], "filename"),
        ):
            with pytest.raises(AttributeError):
                setattr(obj, attribute, "mutated")

    def test_the_path_and_data_lanes_serve_the_same_payload(self, tmp_path: Path) -> None:
        raw = generate_msg_structure()
        path = str(_write(tmp_path / "structure.msg", raw))
        assert document_structure(path) == document_structure(data=raw)
        assert to_markdown(path) == to_markdown(data=raw)
        assert to_text(path) == to_text(data=raw)


# --- geometry ----------------------------------------------------------------


class TestMsgGeometry:
    def test_every_geometry_surface_answers_one_empty_unit(self, tmp_path: Path) -> None:
        """A message is a single flow of no declared geometry: one unit, no
        spans, no tables, no images, no characters — from ``data=``,
        ``path=``, and an explicit ``format="msg"`` alike."""
        raw = generate_msg_structure()
        path = str(_write(tmp_path / "geometry.msg", raw))
        lanes = ({"data": raw}, {"path": path}, {"data": raw, "format": "msg"})
        for lane in lanes:
            assert page_geometry(**lane) == [None]
            layout = page_layout(**lane)
            assert (len(layout), layout[0].page_index, layout[0].format) == (1, 0, "msg")
            assert layout[0].geometry is None
            assert (layout[0].spans, layout[0].lines, layout[0].images) == ([], [], [])
            tables = page_tables(**lane)
            assert (len(tables), tables[0].tables, tables[0].tables_refused) == (1, [], False)
            images = page_images(**lane)
            assert (len(images), images[0].images) == (1, [])
            chars = page_text_chars(**lane)
            assert (len(chars), chars[0].chars) == (1, [])


# --- the async twins ---------------------------------------------------------


class TestMsgAsyncParity:
    def test_every_surface_matches_its_sync_twin(self, tmp_path: Path) -> None:
        """The ``aio`` wrappers add the thread hop, not a second contract:
        each answer equals the sync spelling's, and the shim's aio module
        re-exports the payload's own objects."""
        raw = generate_msg_structure()
        path = str(_write(tmp_path / "async.msg", raw))
        structure = document_structure(str(path))
        assert structure.format == "msg"
        assert isinstance(structure.payload, MsgStructure)
        string_html = MsgBuilder().string(0x1013, "<p>café 日本語</p>").build()
        string8_html = (
            MsgBuilder().integer(0x3FDE, 1252).string8(0x1013, b"<p>caf\xe9</p>").build()
        )

        async def collect() -> dict[str, object]:
            return {
                "markdown": await payload_aio.to_markdown(str(path)),
                "text": await payload_aio.to_text(data=raw),
                "structure": await payload_aio.document_structure(str(path)),
                "geometry": await payload_aio.page_geometry(data=raw),
                "layout": await payload_aio.page_layout(str(path)),
                "tables": await payload_aio.page_tables(data=raw),
                "images": await payload_aio.page_images(str(path)),
                "chars": await payload_aio.page_text_chars(data=raw),
                "string_markdown": await payload_aio.to_markdown(data=string_html),
                "string_text": await payload_aio.to_text(data=string_html),
                "string_structure": await payload_aio.document_structure(data=string_html),
                "string8_markdown": await payload_aio.to_markdown(data=string8_html),
                "string8_text": await payload_aio.to_text(data=string8_html),
                "string8_structure": await payload_aio.document_structure(data=string8_html),
            }

        answers = asyncio.run(collect())
        assert answers["markdown"] == to_markdown(str(path))
        assert answers["text"] == to_text(data=raw)
        assert answers["structure"] == structure
        assert answers["string_markdown"] == to_markdown(data=string_html)
        assert answers["string_text"] == to_text(data=string_html)
        assert answers["string_structure"] == document_structure(data=string_html)
        assert answers["string8_markdown"] == to_markdown(data=string8_html)
        assert answers["string8_text"] == to_text(data=string8_html)
        assert answers["string8_structure"] == document_structure(data=string8_html)
        assert answers["geometry"] == [None]
        assert answers["layout"] == page_layout(str(path))
        assert answers["tables"] == page_tables(data=raw)
        assert answers["images"] == page_images(str(path))
        assert answers["chars"] == page_text_chars(data=raw)
        assert shim_aio.page_geometry is payload_aio.page_geometry

    def test_sniff_and_has_macros_have_awaitable_twins(self) -> None:
        """Both metadata entries take a ``path=`` and open a file, the same
        input-scaling work every wrapped entry pays for: both lanes carry
        their awaitable twins, and the sync names are the payload's."""
        for name in ("sniff", "has_macros"):
            assert hasattr(payload_aio, name), name
            assert hasattr(shim_aio, name), name
            assert getattr(payload_aio, name) is getattr(shim_aio, name), name
        assert documents.sniff is tors_documents.sniff
        assert documents.has_macros is tors_documents.has_macros


# --- the fixture builder's large-container shape -----------------------------


class TestMsgFixtureContainerShape:
    def test_a_multi_megabyte_payload_lands_in_a_difat_container(self) -> None:
        """The fixture builder emits DIFAT sectors once the FAT outgrows the
        header's 109-entry window, so a realistic multi-megabyte attachment
        lands in a container the reader accepts and whose declared payload
        size remains available through the structure surface."""
        payload = b"x" * (8 * 1024 * 1024)
        raw = generate_msg_with_attachment(payload)

        # DIFAT sectors have their own FAT marker, not an ordinary chain link.
        # Permissive CFB readers repair this in memory, so pin the bytes too.
        fat_sector_count = int.from_bytes(raw[44:48], "little")
        first_difat = int.from_bytes(raw[68:72], "little")
        assert fat_sector_count > 109
        fat_index = first_difat // 128
        assert fat_index < 109  # this fixture's containing FAT is header-listed
        fat_sector = int.from_bytes(raw[76 + 4 * fat_index : 80 + 4 * fat_index], "little")
        fat_entry = (fat_sector + 1) * 512 + (first_difat % 128) * 4
        assert int.from_bytes(raw[fat_entry : fat_entry + 4], "little") == 0xFFFFFFFC

        assert sniff(raw) is Format.MSG
        report = document_structure(data=raw)
        assert report.format == "msg"
        assert [(a.size_bytes, a.method) for a in report.payload.attachments] == [
            (len(payload), "by_value")
        ]

    @pytest.mark.parametrize(
        ("seed_name", "generate", "subject", "body_format", "recipients", "attachments"),
        [
            (
                "structure-message.msg",
                generate_msg_structure,
                "Quarterly & <numbers> " + chr(0xE9),
                "html",
                3,
                2,
            ),
            (
                "minimal-message.msg",
                generate_msg_minimal,
                "Quarterly numbers",
                "plain",
                1,
                0,
            ),
            (
                "html-string-message.msg",
                generate_msg_html_string,
                "HTML string body",
                "html",
                0,
                0,
            ),
        ],
        ids=["structure", "minimal", "html-string"],
    )
    def test_msg_fuzz_seed_matches_fixture_generator_byte_for_byte(
        self,
        seed_name: str,
        generate: Callable[[], bytes],
        subject: str,
        body_format: str,
        recipients: int,
        attachments: int,
    ) -> None:
        """Each tracked `.msg` fuzz seed stays byte-for-byte identical to the
        Python fixture builder that produces it, and the seed's own fields
        parse back: a generator update cannot silently diverge from the seed
        corpus, and a contaminated seed cannot sit unread in the corpus."""
        seed = (
            Path(__file__).resolve().parent.parent
            / "fuzz"
            / "seeds"
            / "documents_msg"
            / seed_name
        )
        raw = seed.read_bytes()
        assert raw == generate()
        message = document_structure(data=raw).payload
        assert message.subject == subject
        assert message.body_format == body_format
        assert len(message.to) + len(message.cc) + len(message.bcc) == recipients
        assert len(message.attachments) == attachments
        assert message.unreadable_parts == []


# --- GIL release -------------------------------------------------------------


def _heartbeat_message() -> bytes:
    """A ~10 MiB HTML body (below the 16 MiB body cap): the conversion's wall
    is well above the 33 ms ping-ratio floor on fast runners, so a 10 ms
    heartbeat clears the 30% ratio budget while a GIL-held pass still fails."""
    return MsgBuilder().string(0x0037, "Heartbeat").binary(0x1013, HTML_PARAGRAPH * 160_000).build()


# The walk's cost is per directory entry, and every variable-length property
# is one value stream. At the 2,048 recipient and 2,048 attachment caps the
# message already holds 18,435 directory entries; seven extra properties on
# each object add 28,672, keeping the directory under the 50,000-entry cap.
_DENSE_EXTRA_PROPERTY_COUNT = 7


def _add_dense_metadata_properties(table: MsgBuilder) -> None:
    """PidTag ids the structure walk never selects: each still adds a metadata
    value stream the directory index must enumerate."""
    for offset in range(_DENSE_EXTRA_PROPERTY_COUNT):
        table.string8(0x5F00 + offset, b"x")


def _dense_structure_message() -> bytes:
    """2,048 recipients and 2,048 attachments — both structure lanes' caps —
    each carrying extra metadata value streams (47,107 directory entries):
    the metadata walk runs at roughly twice the 33 ms ping-ratio floor on fast
    runners, so a 10 ms heartbeat clears the 30% ratio budget while a
    GIL-held metadata pass still fails."""
    count = 2_048
    builder = MsgBuilder().declared_counts(count, count).string(0x0037, "Dense")
    for index in range(count):
        recipient = MsgBuilder.object()
        recipient.integer(0x0C15, 1).string(0x3001, f"Recipient {index} " + "x" * 200)
        recipient.string(0x39FE, f"recipient{index}@example.com")
        _add_dense_metadata_properties(recipient)
        builder.recipient(index, recipient)
        attachment = MsgBuilder.object()
        attachment.integer(0x3705, 1).string(0x3707, f"file{index}.bin")
        attachment.string(0x370E, "application/octet-stream").binary(0x3701, b"x" * 32)
        _add_dense_metadata_properties(attachment)
        builder.attachment(index, attachment)
    return builder.build()


@pytest.mark.timing
def test_to_markdown_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The whole read+parse+render pass runs under ``py.detach``: a
    ``to_thread`` wrap keeps a 10 ms heartbeat alive through a real
    message conversion."""
    from loop_harness import assert_loop_stays_responsive

    raw = _heartbeat_message()

    def op() -> None:
        to_markdown(data=raw)

    asyncio.run(assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


@pytest.mark.timing
def test_document_structure_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The metadata walk (recipients, attachments, every value stream) runs
    under the same detach, so a structure-dense message cannot hold the
    loop for its whole parse."""
    from loop_harness import assert_loop_stays_responsive

    raw = _dense_structure_message()
    # Pin the fixture's parsed shape outside the timed op so a silent
    # truncation cannot shrink the walk while keeping the cell green.
    message = document_structure(data=raw).payload
    assert len(message.to) + len(message.cc) + len(message.bcc) == 2_048
    assert len(message.attachments) == 2_048
    assert message.unreadable_parts == []

    def op() -> None:
        document_structure(data=raw)

    asyncio.run(assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))
