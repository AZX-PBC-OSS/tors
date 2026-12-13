"""The macro detector's and the seekable sniffer's behavioural contract through
the real typed surface (``tors.documents``), sync and ``aio`` alike.

- ``has_macros`` answers ``True`` only for a container that carries macro
  evidence (a macro part name, a macro content or relationship type, an OLE2
  macro storage or corroborated project, a Word 6.0/95 macro-text count, a BIFF
  ``ObProj``/macro sheet, a PowerPoint ``VBAInfoAtom``) and ``False`` for an
  inspected container with none, including the macro-enabled-but-empty
  ``.docm``/``.xlsm``/``.pptm`` shapes.
- It fails closed: a corrupt, truncated, or encrypted-uninspectable container
  raises ``ValueError``, never ``False``. In particular a ``FilePass`` BIFF
  workbook whose ciphertext happens to place a macro-sheet byte at
  ``BoundSheet8.dt`` must be refused, not read as a macro workbook.
- Positive evidence short-circuits, so a damaged or encrypted metadata part
  cannot hide a declared project.
- ``sniff(path=...)`` answers from content alone, never from the filename, and
  agrees with ``sniff(data=...)`` on the same bytes; a garbage file named
  ``evil.pdf`` answers ``None`` on both lanes.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import struct
import warnings
import zipfile
from pathlib import Path

import pytest
from tors_documents import Format, has_macros, sniff, to_markdown

from documents import (
    ENGINES_DIR,
    _cfb_container,
    _zip_bytes,
    generate_docm_rich,
    generate_xlsm,
    generate_xlsx_macro,
)

_MACRO_ENABLED_PPTX = (
    '<Override PartName="/ppt/presentation.xml" ContentType='
    '"application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml"/>'
)
_MACRO_PROJECT_CONTENT_TYPE = "application/vnd.ms-office.vbaProject"


def _content_types(extra_overrides: str = "") -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/'
        'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        f"{extra_overrides}</Types>"
    ).encode()


def _package(extra: dict[str, bytes], overrides: str = "") -> bytes:
    entries = [
        ("[Content_Types].xml", _content_types(overrides)),
        ("word/document.xml", b"<w:document/>"),
    ]
    entries.extend(extra.items())
    return _zip_bytes(entries)


def _biff_record(record_type: int, body: bytes = b"") -> bytes:
    return record_type.to_bytes(2, "little") + len(body).to_bytes(2, "little") + body


def _biff_bof(substream: int) -> bytes:
    body = (0x0600).to_bytes(2, "little") + substream.to_bytes(2, "little") + bytes(12)
    return _biff_record(0x0809, body)


def _biff_boundsheet(dt: int) -> bytes:
    body = bytes(4) + bytes([0, dt]) + bytes([3, 0]) + b"One"
    return _biff_record(0x0085, body)


def _zip_with_tail_decoy_eocd() -> tuple[bytes, int]:
    """A valid ZIP whose real central directory starts before the 1 MiB tail
    window and carries a forged EOCD inside a tail-window entry comment."""
    entries: list[tuple[str, bytes]] = [
        ("[Content_Types].xml", _content_types()),
        ("word/document.xml", b"<w:document/>"),
        ("word/vbaProject.bin", b"macro-project-bytes"),
    ]
    for i in range(4_500):
        entries.append(("filler/" + "a" * 240 + f"{i:06d}.txt", b""))

    out = bytearray()
    local_offsets: list[int] = []
    for name, data in entries:
        encoded = name.encode()
        local_offsets.append(len(out))
        out += struct.pack(
            "<4s5H3I2H",
            b"PK\x03\x04",
            20,
            0,
            0,
            0,
            0,
            0,
            len(data),
            len(data),
            len(encoded),
            0,
        )
        out += encoded + data

    cd_start = len(out)
    cd_offsets: list[int] = []
    target = len(entries) - 2
    for index, ((name, data), local_offset) in enumerate(zip(entries, local_offsets, strict=True)):
        encoded = name.encode()
        cd_offsets.append(len(out))
        record_comment = b""
        if index == len(entries) - 1:
            record_comment = struct.pack(
                "<4s4H2IH", b"PK\x05\x06", 0, 0, 1, 1, 0, cd_offsets[target], 0
            )
        out += struct.pack(
            "<4s6H3I5H2I",
            b"PK\x01\x02",
            20,
            20,
            0,
            0,
            0,
            0,
            0,
            len(data),
            len(data),
            len(encoded),
            0,
            len(record_comment),
            0,
            0,
            0,
            local_offset,
        )
        out += encoded + record_comment
    cd_size = len(out) - cd_start
    out += struct.pack(
        "<4s4H2IH",
        b"PK\x05\x06",
        0,
        0,
        len(entries),
        len(entries),
        cd_size,
        cd_start,
        0,
    )
    return bytes(out), cd_start


def _zip_with_eocd_comment_decoy(*, with_macro: bool) -> bytes:
    """A valid DOCX whose real central directory exceeds the 1 MiB tail and
    whose real EOCD carries a forged 22-byte EOCD pointing at offset 0 in its
    comment."""
    entries: list[tuple[str, bytes]] = [
        ("[Content_Types].xml", _content_types()),
        ("word/document.xml", b"<w:document/>"),
    ]
    if with_macro:
        entries.append(("word/vbaProject.bin", b"macro-project-bytes"))
    for i in range(4_500):
        entries.append(("filler/" + "b" * 240 + f"{i:06d}.txt", b""))

    out = bytearray()
    local_offsets: list[int] = []
    for name, data in entries:
        encoded = name.encode()
        local_offsets.append(len(out))
        out += struct.pack(
            "<4s5H3I2H",
            b"PK\x03\x04",
            20,
            0,
            0,
            0,
            0,
            0,
            len(data),
            len(data),
            len(encoded),
            0,
        )
        out += encoded + data

    cd_start = len(out)
    for (name, data), local_offset in zip(entries, local_offsets, strict=True):
        encoded = name.encode()
        out += struct.pack(
            "<4s6H3I5H2I",
            b"PK\x01\x02",
            20,
            20,
            0,
            0,
            0,
            0,
            0,
            len(data),
            len(data),
            len(encoded),
            0,
            0,
            0,
            0,
            0,
            local_offset,
        )
        out += encoded
    cd_size = len(out) - cd_start
    decoy_comment = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 100, 100, 0, 0, 0)
    out += struct.pack(
        "<4s4H2IH",
        b"PK\x05\x06",
        0,
        0,
        len(entries),
        len(entries),
        cd_size,
        cd_start,
        len(decoy_comment),
    )
    out += decoy_comment
    return bytes(out)


def _ppt_with_out_of_range_persist_offset(offset: int) -> bytes:
    def _rec(record_type: int, version_word: int, body: bytes) -> bytes:
        return struct.pack("<HHI", version_word, record_type, len(body)) + body

    document = _rec(0x03E8, 0x000F, b"")
    directory = struct.pack("<II", 1 | (1 << 20), offset)
    dir_offset = len(document)
    document += _rec(0x1772, 0, directory)
    edit = struct.pack("<7I", 0, 0, 0, dir_offset, 1, 0, 0)
    edit_offset = len(document)
    document += _rec(0x0FF5, 0, edit)
    current_user_atom = struct.pack(
        "<IIIHHBBH", 20, 0xE391C05F, edit_offset, 0, 0, 0, 0, 0
    )
    return _cfb_container(
        {
            "PowerPoint Document": document,
            "Current User": _rec(0x0FF6, 0, current_user_atom),
        }
    )


def _incompressible_bytes(size: int) -> bytes:
    chunks: list[bytes] = []
    produced = 0
    counter = 0
    while produced < size:
        digest = hashlib.sha256(counter.to_bytes(8, "little")).digest()
        chunks.append(digest)
        produced += len(digest)
        counter += 1
    return b"".join(chunks)[:size]


def _workbook_package(records: list[bytes], encrypted: bool) -> bytes:
    stream = _biff_bof(0x0005)
    if encrypted:
        stream += _biff_record(0x002F, bytes([0x12, 0x34, 0x56, 0x78]))
    for record in records:
        stream += record
    stream += _biff_record(0x000A)
    return _cfb_container({"Workbook": stream})


class TestOoxmlEvidence:
    def test_a_plain_package_carries_no_macros(self, tmp_path: Path) -> None:
        path = ENGINES_DIR / "engines_report.docx"
        assert has_macros(path) is False
        assert has_macros(data=path.read_bytes()) is False

    @pytest.mark.parametrize(
        "build",
        [
            generate_docm_rich,
            generate_xlsm,
            lambda: _package(
                {"ppt/presentation.xml": b"<p:presentation/>"},
                _MACRO_ENABLED_PPTX,
            ),
        ],
        ids=["docm", "xlsm", "pptm"],
    )
    def test_a_macro_enabled_container_without_a_macro_part_answers_false(
        self, build
    ) -> None:
        """`*.macroEnabled.main+xml` names a package that MAY carry macros,
        not one that does: an empty macro-enabled container is clean."""
        assert has_macros(data=build()) is False

    def test_a_real_macro_sheet_answers_true(self, tmp_path: Path) -> None:
        path = tmp_path / "macro.xlsm"
        path.write_bytes(generate_xlsx_macro())
        assert has_macros(path) is True
        assert has_macros(data=path.read_bytes()) is True

    @pytest.mark.parametrize(
        "part",
        [
            "word/vbaProject.bin",
            "xl/vbaProject.bin",
            "custom/vbaProject.bin",
            "word/vbaData.xml",
            "xl/macrosheets/sheet1.xml",
            "xl/intlmacrosheets/sheet1.xml",
        ],
    )
    def test_a_macro_part_name_answers_true(self, part: str) -> None:
        assert has_macros(data=_package({part: b"part"})) is True

    @pytest.mark.parametrize(
        "part",
        ["xl/vbaData.xml", "ppt/vbaData.xml", "word/vbaProjectSignature.bin"],
    )
    def test_parts_that_are_not_macro_evidence_answer_false(self, part: str) -> None:
        assert has_macros(data=_package({part: b"part"})) is False

    def test_a_macro_content_type_answers_true_through_the_path_lane(
        self, tmp_path: Path
    ) -> None:
        package = _package(
            {"word/vbaProject.bin": b"project"},
            f'<Override PartName="/word/vbaProject.bin" '
            f'ContentType="{_MACRO_PROJECT_CONTENT_TYPE}"/>',
        )
        path = tmp_path / "declared.docm"
        path.write_bytes(package)
        assert has_macros(path) is True

    def test_positive_evidence_short_circuits_a_damaged_metadata_part(self) -> None:
        package = _zip_bytes(
            [
                ("[Content_Types].xml", b"<Types><Override"),
                ("word/vbaProject.bin", b"project"),
            ]
        )
        assert has_macros(data=package) is True

    def test_a_duplicate_metadata_entry_cannot_hide_the_evidence(self) -> None:
        macro_types = _content_types(
            f'<Override PartName="/word/vbaProject.bin" '
            f'ContentType="{_MACRO_PROJECT_CONTENT_TYPE}"/>'
        )
        for order in ((_content_types(), macro_types), (macro_types, _content_types())):
            # zipfile warns about the duplicate name it is being asked to
            # write; the duplicate is the fixture's whole point.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                package = _zip_bytes(
                    [
                        ("[Content_Types].xml", order[0]),
                        ("[Content_Types].xml", order[1]),
                    ]
                )
            assert has_macros(data=package) is True

    def test_a_prefixed_zip_package_is_inspected_on_both_lanes(
        self, tmp_path: Path
    ) -> None:
        prefix = b"P" * 512
        macro_data = prefix + _package({"word/vbaProject.bin": b"project"})
        macro_path = tmp_path / "prefixed.docm"
        macro_path.write_bytes(macro_data)
        assert has_macros(data=macro_data) is True
        assert has_macros(macro_path) is True

        clean_data = prefix + _package({})
        clean_path = tmp_path / "prefixed.docx"
        clean_path.write_bytes(clean_data)
        assert has_macros(data=clean_data) is False
        assert has_macros(clean_path) is False

    def test_main_part_relationship_with_renamed_macro_part_answers_true(self) -> None:
        rels = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" '
            b'Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" '
            b'Target="renamedProject.bin"/>'
            b"</Relationships>"
        )
        package = _package(
            {
                "word/renamedProject.bin": b"project",
                "word/_rels/document.xml.rels": rels,
            }
        )
        assert has_macros(data=package) is True


class TestOdfEvidence:
    _ODT_MIMETYPE = b"application/vnd.oasis.opendocument.text"
    _CLEAN_MANIFEST = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
        b'<manifest:file-entry manifest:full-path="/" '
        b'manifest:media-type="application/vnd.oasis.opendocument.text"/>'
        b'<manifest:file-entry manifest:full-path="content.xml" '
        b'manifest:media-type="text/xml"/>'
        b"</manifest:manifest>"
    )
    _MACRO_MANIFEST = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
        b'<manifest:file-entry manifest:full-path="/" '
        b'manifest:media-type="application/vnd.oasis.opendocument.text"/>'
        b'<manifest:file-entry manifest:full-path="Basic/Standard/Module1.xml" '
        b'manifest:media-type="text/xml"/>'
        b"</manifest:manifest>"
    )

    def test_macro_bearing_odt_answers_true_on_both_lanes(self, tmp_path: Path) -> None:
        odt = _zip_bytes(
            [
                ("mimetype", self._ODT_MIMETYPE),
                ("META-INF/manifest.xml", self._MACRO_MANIFEST),
                ("content.xml", b"<office:document-content/>"),
                ("Basic/Standard/Module1.xml", b"<script:module/>"),
            ]
        )
        path = tmp_path / "macro.odt"
        path.write_bytes(odt)
        assert has_macros(data=odt) is True
        assert has_macros(path=path) is True

    def test_clean_odt_and_corpus_odf_answer_false(self, tmp_path: Path) -> None:
        clean = _zip_bytes(
            [
                ("mimetype", self._ODT_MIMETYPE),
                ("META-INF/manifest.xml", self._CLEAN_MANIFEST),
                ("content.xml", b"<office:document-content/>"),
            ]
        )
        path = tmp_path / "clean.odt"
        path.write_bytes(clean)
        assert has_macros(data=clean) is False
        assert has_macros(path=path) is False
        for corpus_name in ("engines_manual.odt", "engines_units.ods", "engines_review.odp"):
            corpus_path = ENGINES_DIR / corpus_name
            assert has_macros(corpus_path) is False
            assert has_macros(data=corpus_path.read_bytes()) is False

    def test_corrupt_odf_manifest_fails_closed(self) -> None:
        corrupt = _zip_bytes(
            [
                ("mimetype", self._ODT_MIMETYPE),
                ("META-INF/manifest.xml", b"<manifest:manifest><broken"),
                ("content.xml", b"<office:document-content/>"),
            ]
        )
        with pytest.raises(ValueError, match="did not parse"):
            has_macros(data=corrupt)

    def test_generic_non_odf_zip_with_scripts_folder_answers_false(self) -> None:
        generic = _zip_bytes(
            [
                ("README.md", b"# Tool"),
                ("Scripts/tool.py", b"print('hello')"),
            ]
        )
        assert has_macros(data=generic) is False


class TestFailClosedRefusals:
    def test_a_truncated_package_is_refused_not_reported_clean(self) -> None:
        package = _package({})
        truncated = package[: len(package) // 2]
        with pytest.raises(ValueError, match="has_macros"):
            has_macros(data=truncated)

    def test_a_document_type_declaration_is_refused(self) -> None:
        package = _zip_bytes(
            [
                (
                    "[Content_Types].xml",
                    b'<?xml version="1.0"?><!DOCTYPE Types ['
                    b'<!ENTITY vba "application/vnd.ms-office.vbaProject">]>'
                    b'<Types><Override PartName="/a" ContentType="&vba;"/></Types>',
                )
            ]
        )
        with pytest.raises(ValueError, match="document type definition"):
            has_macros(data=package)

    def test_an_encrypted_workbook_is_refused(self) -> None:
        package = _workbook_package([_biff_boundsheet(0x00)], encrypted=True)
        # The refusal names the stream and the reason; docs/api.md shows this
        # message as its worked example, so the text is pinned here.
        with pytest.raises(ValueError) as raised:
            has_macros(data=package)
        assert str(raised.value) == (
            "has_macros: the Workbook stream: the workbook is encrypted (it carries "
            "a FilePass record) and holds no readable macro project record"
        )

    def test_a_ciphertext_sheet_type_is_not_read_as_a_macro(self) -> None:
        """[MS-XLS] 2.2.10: after FilePass only record headers stay in the
        clear, so a macro-sheet byte at BoundSheet8.dt is ciphertext. The
        answer must be a refusal, never True."""
        for dt in (0x01, 0x06):
            package = _workbook_package([_biff_boundsheet(dt)], encrypted=True)
            with pytest.raises(ValueError, match="encrypted"):
                has_macros(data=package)

    def test_an_encrypted_workbook_that_declares_a_project_answers_true(self) -> None:
        package = _workbook_package(
            [_biff_record(0x00D3)], encrypted=True
        )
        assert has_macros(data=package) is True

    def test_an_encrypted_ooxml_package_is_refused(self) -> None:
        package = _cfb_container(
            {
                "EncryptionInfo": bytes([4, 0, 4, 0]),
                "EncryptedPackage": bytes(4096),
            }
        )
        with pytest.raises(ValueError, match="encrypted OOXML package"):
            has_macros(data=package)

    def test_a_ppt_persist_offset_past_stream_end_is_a_value_error(self) -> None:
        package = _ppt_with_out_of_range_persist_offset(0xFFFF_FFF0)
        with pytest.raises(ValueError, match="has_macros"):
            has_macros(data=package)

    def test_a_tail_decoy_eocd_cannot_hide_macros_on_either_lane(self, tmp_path: Path) -> None:
        data, cd_start = _zip_with_tail_decoy_eocd()
        assert cd_start < len(data) - 1024 * 1024
        path = tmp_path / "decoy.docx"
        path.write_bytes(data)
        assert sniff(data=data) is Format.DOCX
        assert sniff(path=path) is Format.DOCX
        assert has_macros(data=data) is True
        assert has_macros(path) is True

    def test_an_eocd_comment_decoy_preserves_sniff_and_macro_parity(
        self, tmp_path: Path
    ) -> None:
        data = _zip_with_eocd_comment_decoy(with_macro=True)
        path = tmp_path / "comment_decoy.docx"
        path.write_bytes(data)
        assert sniff(data=data) is Format.DOCX
        assert sniff(path=path) is Format.DOCX
        assert has_macros(data=data) is True
        assert has_macros(path) is True

    def test_duplicate_metadata_parts_exceeding_cumulative_budget_are_refused(
        self, tmp_path: Path
    ) -> None:
        import io

        unit = b'<Extra a="1" b="2"/>'
        repeats = (1_600_000 // len(unit)) + 1
        xml = (
            b'<?xml version="1.0"?>'
            b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            + unit * repeats
            + b"</Types>"
        )
        assert len(xml) < 2 * 1024 * 1024
        assert len(xml) * 3 > 4 * 1024 * 1024

        buf = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for _ in range(3):
                    archive.writestr("[Content_Types].xml", xml)
        data = buf.getvalue()
        path = tmp_path / "duplicate_metadata.docx"
        path.write_bytes(data)
        with pytest.raises(ValueError, match="cumulative bound"):
            has_macros(data=data)
        with pytest.raises(ValueError, match="cumulative bound"):
            has_macros(path)

    def test_corrupt_ole_header_raises_lane_neutral_guard_refusal(self) -> None:
        corrupt_ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(504)
        with pytest.raises(ValueError) as raised:
            has_macros(data=corrupt_ole)
        message = str(raised.value)
        assert message == (
            "has_macros: OLE pre-open guard: invalid or truncated OLE/CFB header or sector layout"
        )
        assert "Outlook" not in message
        assert "MAPI" not in message

    def test_corrupt_and_over_cap_generic_zips_fail_closed(self) -> None:
        plain = _zip_bytes([("notes.txt", b"plain text")])
        assert has_macros(data=plain) is False

        with pytest.raises(ValueError, match="end-of-directory"):
            has_macros(data=plain[:-22])

        # A valid non-office ZIP exceeding the 100,000-entry seek cap fails closed.
        entry_count = 100_001
        local_header = struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 0, 0, 0, 0, 0, 0, 0, 1, 0) + b"a"
        cd_record = (
            struct.pack(
                "<4s6H3I5H2I", b"PK\x01\x02", 20, 20, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0
            )
            + b"a"
        )
        cd_offset = len(local_header)
        cd_size = len(cd_record) * entry_count
        zip64_eocd_offset = cd_offset + cd_size
        zip64_eocd = struct.pack(
            "<4sQ2H2I4Q",
            b"PK\x06\x06",
            44,
            45,
            45,
            0,
            0,
            entry_count,
            entry_count,
            cd_size,
            cd_offset,
        )
        zip64_locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, zip64_eocd_offset, 1)
        eocd = struct.pack(
            "<4s4H2IH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0
        )
        over_cap_zip = local_header + cd_record * entry_count + zip64_eocd + zip64_locator + eocd
        with pytest.raises(ValueError, match="100,000-entry"):
            has_macros(data=over_cap_zip)


class TestOleEvidence:
    def test_a_macro_storage_answers_true(self, tmp_path: Path) -> None:
        package = _cfb_container({"Macros": {"VBA": {"dir": bytes(16)}}})
        path = tmp_path / "macro.doc"
        path.write_bytes(package)
        assert has_macros(path) is True
        assert has_macros(data=package) is True

    def test_a_corroborated_project_shape_answers_true(self) -> None:
        package = _cfb_container(
            {
                "PROJECT": bytes(32),
                "VBA": {"_VBA_PROJECT": bytes(16), "dir": bytes(16)},
            }
        )
        assert has_macros(data=package) is True

    def test_a_partial_project_shape_is_not_evidence(self) -> None:
        package = _cfb_container({"PROJECT": bytes(32), "VBA": {"dir": bytes(16)}})
        assert has_macros(data=package) is False

    def test_a_generic_compound_file_answers_false(self) -> None:
        assert has_macros(data=_cfb_container({"Data": bytes(64)})) is False

    def test_a_workbook_macro_sheet_declaration_answers_true(self) -> None:
        package = _workbook_package([_biff_boundsheet(0x01)], encrypted=False)
        assert has_macros(data=package) is True

    def test_an_obproj_record_answers_true(self) -> None:
        package = _workbook_package([_biff_record(0x00D3)], encrypted=False)
        assert has_macros(data=package) is True

    def test_a_clean_workbook_answers_false(self) -> None:
        package = _workbook_package([_biff_boundsheet(0x00)], encrypted=False)
        assert has_macros(data=package) is False


class TestNonOfficeInput:
    @pytest.mark.parametrize(
        "data",
        [b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n", b"<!DOCTYPE html><html></html>", b"", b"plain"],
        ids=["pdf", "html", "empty", "prose"],
    )
    def test_non_office_input_answers_false(self, data: bytes) -> None:
        assert has_macros(data=data) is False


class TestArgumentContract:
    def test_bare_bytes_in_the_path_position_is_a_type_error(self) -> None:
        ascii_path = os.fsencode(ENGINES_DIR / "engines_report.docx")
        doc_bytes = (ENGINES_DIR / "engines_report.docx").read_bytes()
        values: tuple[object, ...] = (
            b"PK\x03\x04",
            bytearray(b"PK\x03\x04"),
            memoryview(b"PK\x03\x04"),
            ascii_path,
            b"%PDF-1.4\n",
            doc_bytes,
        )
        for value in values:
            expected = (
                f"path must be a str or os.PathLike, not {type(value).__name__} "
                "(pass data=... for raw bytes)"
            )
            with pytest.raises(TypeError) as raised_macros:
                has_macros(value)  # type: ignore[arg-type]  # runtime boundary test
            assert str(raised_macros.value) == expected

            with pytest.raises(TypeError) as raised_sniff:
                sniff(path=value)  # type: ignore[arg-type]  # runtime boundary test
            message = str(raised_sniff.value)
            assert message == expected
            assert len(message) < 512, f"unbounded path diagnostic ({len(message)} chars)"

    def test_bare_bytes_path_is_refused_on_preexisting_surface(self) -> None:
        for value in (b"foo.pdf", bytearray(b"foo.pdf"), memoryview(b"foo.pdf")):
            with pytest.raises(TypeError) as raised:
                to_markdown(path=value)  # type: ignore[arg-type]  # runtime boundary test
            assert str(raised.value) == (
                f"path must be a str or os.PathLike, not {type(value).__name__} "
                "(pass data=... for raw bytes)"
            )

    def test_long_string_and_large_container_diagnostics_stay_bounded(self) -> None:
        long_nul_path = "a" * 20_000 + "\0"
        with pytest.raises(ValueError) as raised_path:
            has_macros(long_nul_path)
        path_msg = str(raised_path.value)
        assert "embedded null byte" in path_msg
        assert len(path_msg) < 512, f"unbounded long-string path diagnostic ({len(path_msg)} chars)"

        with pytest.raises(TypeError) as raised_max_bytes:
            to_markdown(
                data=b"hello",
                max_bytes="x" * 20_000,  # type: ignore[arg-type]  # runtime boundary test
            )
        max_bytes_msg = str(raised_max_bytes.value)
        assert "max_bytes" in max_bytes_msg
        assert "20000 chars" in max_bytes_msg
        assert len(max_bytes_msg) < 512, (
            f"unbounded long-string max_bytes diagnostic ({len(max_bytes_msg)} chars)"
        )

        with pytest.raises(ValueError) as raised_backend:
            to_markdown(data=b"hello", backend="x" * 20_000)
        backend_msg = str(raised_backend.value)
        assert "backend" in backend_msg
        assert len(backend_msg) < 512, (
            f"unbounded long-string backend diagnostic ({len(backend_msg)} chars)"
        )

        large_list = list(range(200_000))
        with pytest.raises(TypeError) as raised_py_container:
            to_markdown(path=large_list)  # type: ignore[arg-type]  # runtime boundary test
        py_container_msg = str(raised_py_container.value)
        assert "path must be a str or os.PathLike" in py_container_msg
        assert len(py_container_msg) < 512, (
            f"unbounded Python container diagnostic ({len(py_container_msg)} chars)"
        )

        with pytest.raises(TypeError) as raised_rust_container:
            to_markdown(
                data=b"hello",
                backend=large_list,  # type: ignore[arg-type]  # runtime boundary test
            )
        rust_container_msg = str(raised_rust_container.value)
        assert "backend" in rust_container_msg
        assert "<list>" in rust_container_msg
        assert len(rust_container_msg) < 512, (
            f"unbounded Rust container diagnostic ({len(rust_container_msg)} chars)"
        )

    def test_a_bytes_fspath_keeps_working(self, tmp_path: Path) -> None:
        path = tmp_path / "clean.docx"
        path.write_bytes(_package({}))

        class BytesPath:
            def __fspath__(self) -> bytes:
                return os.fsencode(path)

        assert has_macros(BytesPath()) is False
        assert sniff(path=BytesPath()) is Format.DOCX

    def test_both_sources_and_neither_source_are_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "clean.docx"
        path.write_bytes(_package({}))
        with pytest.raises(TypeError, match="missing required argument"):
            sniff()
        with pytest.raises(ValueError, match="not both"):
            sniff(b"%PDF-1.7", path=path)
        with pytest.raises(TypeError, match="missing required argument"):
            has_macros()
        with pytest.raises(ValueError, match="not both"):
            has_macros(path, data=b"PK\x03\x04")


class TestSeekableSniff:
    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("engines_report.docx", Format.DOCX),
            ("engines_samples.xlsx", Format.XLSX),
            ("engines_review.pptx", Format.PPTX),
            ("engines_two_page.pdf", Format.PDF),
        ],
    )
    def test_sniff_path_agrees_with_sniff_data(
        self, name: str, expected: Format
    ) -> None:
        path = ENGINES_DIR / name
        assert sniff(path=path) is expected
        assert sniff(data=path.read_bytes()) is expected

    def test_a_garbage_file_named_pdf_answers_none_on_both_lanes(
        self, tmp_path: Path
    ) -> None:
        spoofed = tmp_path / "evil.pdf"
        spoofed.write_bytes(b"this is not a document at all")
        assert sniff(path=spoofed) is None
        assert sniff(data=spoofed.read_bytes()) is None

    def test_a_package_whose_metadata_lies_past_the_prefix_resolves(
        self, tmp_path: Path
    ) -> None:
        """The late-metadata shape: incompressible filler sits before
        [Content_Types].xml and _rels/.rels (strictly past the 64 KiB sniff
        prefix), and no conventional part path is present, so classification
        genuinely depends on reading the late metadata parts."""
        import io

        content_types = (
            b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            b'<Override PartName="/custom/workbook.xml" ContentType="application/'
            b'vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>'
        )
        rels = (
            b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/'
            b'officeDocument/2006/relationships/officeDocument" '
            b'Target="custom/workbook.xml"/></Relationships>'
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("media/blob.bin", _incompressible_bytes(72 * 1024))
            archive.writestr("[Content_Types].xml", content_types)
            archive.writestr("_rels/.rels", rels)
            archive.writestr("custom/workbook.xml", b"<workbook/>")
        package = buf.getvalue()
        assert package.index(b"[Content_Types].xml") > 64 * 1024
        path = tmp_path / "late.xlsx"
        path.write_bytes(package)
        assert sniff(path=path) is Format.XLSX
        assert sniff(data=package) is Format.XLSX

    def test_seek_directory_region_cap_divergence_between_data_and_path(
        self, tmp_path: Path
    ) -> None:
        """A central directory exceeding the 17 MiB seek cap still resolves in
        memory (``sniff(data=...)``), while ``sniff(path=...)`` stops at the
        bounded seek cap and returns ``None``."""
        target_region_len = 17 * 1024 * 1024 + 1
        base_entries: list[tuple[bytes, bytes]] = [
            (b"[Content_Types].xml", _content_types()),
            (b"word/document.xml", b"<w:document/>"),
        ]
        out = bytearray()
        local_offsets: list[int] = []
        for name, body in base_entries:
            local_offsets.append(len(out))
            out += struct.pack(
                "<4s5H3I2H", b"PK\x03\x04", 20, 0, 0, 0, 0, 0, len(body), len(body), len(name), 0
            )
            out += name + body

        base_cd_size = sum(46 + len(name) for name, _ in base_entries)
        remaining = target_region_len - (22 + base_cd_size)
        filler_fixed = 46 + 5
        filler_comments: list[int] = []
        while remaining > filler_fixed + 0xFFFF:
            filler_comments.append(0xFFFF)
            remaining -= filler_fixed + 0xFFFF
        if remaining < filler_fixed:
            borrow = filler_fixed - remaining
            filler_comments[-1] -= borrow
            remaining += borrow
        filler_comments.append(remaining - filler_fixed)

        filler_names: list[bytes] = []
        filler_offsets: list[int] = []
        for idx in range(len(filler_comments)):
            name = f"f{idx:04d}".encode()
            filler_offsets.append(len(out))
            out += struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, 0, 0, 0, 0, 0, 0, 0, len(name), 0)
            out += name
            filler_names.append(name)

        cd_start = len(out)
        for (name, body), offset in zip(base_entries, local_offsets, strict=True):
            out += struct.pack(
                "<4s6H3I5H2I",
                b"PK\x01\x02",
                20,
                20,
                0,
                0,
                0,
                0,
                0,
                len(body),
                len(body),
                len(name),
                0,
                0,
                0,
                0,
                0,
                offset,
            )
            out += name
        comment_buf = b"c" * 0xFFFF
        for name, comment_len, offset in zip(
            filler_names, filler_comments, filler_offsets, strict=True
        ):
            out += struct.pack(
                "<4s6H3I5H2I",
                b"PK\x01\x02",
                20,
                20,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                len(name),
                0,
                comment_len,
                0,
                0,
                0,
                offset,
            )
            out += name + comment_buf[:comment_len]
        cd_size = len(out) - cd_start
        total = len(base_entries) + len(filler_names)
        out += struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, total, total, cd_size, cd_start, 0)
        assert len(out) - cd_start == target_region_len

        over_cap = bytes(out)
        path = tmp_path / "over_cap.docx"
        path.write_bytes(over_cap)
        assert sniff(data=over_cap) is Format.DOCX
        assert sniff(path=path) is None


class TestAsyncParity:
    def test_the_aio_twins_answer_what_the_sync_calls_answer(
        self, tmp_path: Path
    ) -> None:
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        plain = tmp_path / "plain.docx"
        plain.write_bytes(_package({}))
        macro = tmp_path / "macro.docx"
        macro.write_bytes(_package({"word/vbaProject.bin": b"project"}))

        for module in (payload_aio, shim_aio):
            assert "sniff" in module.__all__
            assert "has_macros" in module.__all__
            assert asyncio.run(module.sniff(path=plain)) is Format.DOCX
            assert asyncio.run(module.sniff(data=plain.read_bytes())) is Format.DOCX
            assert asyncio.run(module.has_macros(plain)) is False
            assert asyncio.run(module.has_macros(macro)) is True
