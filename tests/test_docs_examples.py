"""The worked examples in README.md and docs/** are extracted and executed.

Each fenced Python block is read from the Markdown on disk, its documented
output comments become assertions, and the block runs against the built
extension in a shared per-document namespace.  A documentation edit that
changes a call or an expected output therefore fails here instead of silently
drifting away from the code.

Blocks that are API signature listings or non-standalone illustrative
fragments are accounted for explicitly in ``SKIPPED_BLOCKS``; the accounting
test fails when a block is neither executable nor explicitly recorded, and when
a record no longer matches any block.  The runtime behavior those illustrative
snippets describe is covered by the executable examples or the focused
fallback tests at the bottom of this module.
"""

from __future__ import annotations

import ast
import hashlib
import shutil
import time
import uuid
from pathlib import Path

import pytest

import docs_examples
from docs_examples import DocBlock, execute_block, iter_python_blocks

ROOT = Path(__file__).resolve().parents[1]

# Blocks that are not executed as examples, keyed by (source, code digest).
# Every entry names the concrete reason and where the behavior it illustrates
# is exercised instead.  The accounting test below rejects unlisted blocks and
# stale entries, so a new docs code block cannot silently escape coverage.
SKIPPED_BLOCKS: dict[tuple[str, str], str] = {
    ("docs/api.md", "b3b3775ec137724a"): (
        "illustrative normalize identity fragment using the prose variable `s`; "
        "the identity-return contract is pinned by tests/test_normalize.py"
    ),
    ("docs/api.md", "e195151689e091a5"): (
        "type-alias and parameter declaration sketch, not a runnable example; "
        "the closed action vocabulary is covered by tests/test_typing_contracts.py"
    ),
    ("docs/api.md", "5482891bc2c96c75"): (
        "return-shape placeholder containing `<scrubbed str>`, not Python; "
        "the report shape is pinned by tests/test_scrub_pii.py"
    ),
    ("docs/api.md", "1ca613a24850c325"): (
        "PdfDocument class signature listing without bodies, not executable Python; "
        "the handle is covered by the executed PdfDocument example and "
        "tests/test_typing_contracts.py"
    ),
    ("docs/api.md", "1e03d8adaf7247b0"): (
        "illustrative stdlib Python-spec formula over the caller's `obj`; "
        "content_hash Python/JCS behavior is pinned by the executable content_hash examples"
    ),
    ("docs/api.md", "66f802c3f1768ca7"): (
        "illustrative stdlib SHA-256 formula over the caller's `obj`; "
        "content_hash behavior is pinned by the executable content_hash examples"
    ),
    ("docs/api.md", "062a3e24d675aa47"): (
        "illustrative MinHash agreement formula over caller variables `sig_a`/`sig_b`; "
        "minhash_jaccard behavior is pinned by the executable minhash examples"
    ),
    ("docs/api.md", "d463d52b9e90b12b"): (
        "illustrative reuse loop over caller variables `lemma_dict`/`many_batches`; "
        "CompiledLemmaDict is exercised by tests/test_apply_pipeline.py"
    ),
    ("docs/api.md", "ed3d3c7e650b9803"): (
        "live uuid7() sample output shows one clock-dependent draw; "
        "the timestamp shape is pinned by the uuid7 fallback test below"
    ),
    ("docs/api.md", "0f1cf0d1fa7fb502"): (
        "live uuid7_bytes() timestamp sample shows one clock-dependent draw; "
        "the version/variant and timestamp-slice shapes are pinned by the fallback test below"
    ),
    ("docs/documents.md", "1d0016a866ef7ebe"): (
        "module signature listing, not an executable example; "
        "the signatures are checked by tests/test_pyi_drift.py and the typed "
        "calls by tests/test_typing_contracts.py"
    ),
    ("docs/documents.md", "5bedb59bfcd3b220"): (
        "document_images quickstart reads a binary report.docx fixture with embedded images; "
        "covered by the document_images fallback tests below"
    ),
    ("docs/documents.md", "e7e632c01d89d48e"): (
        "completeness check over the prior fixture block's `result`; "
        "covered by the document_images fallback tests below"
    ),
    ("docs/recipe-evidence.md", "8be71728d193fece"): (
        "coordinate-space arithmetic using caller-supplied `pt`/`box_*` values; "
        "the geometry surface is pinned by the executable page_geometry examples"
    ),
    ("docs/recipe-evidence.md", "6ee392b9119b1db9"): (
        "illustrative report.pdf lookup for a line absent from the fixture; "
        "page_layout behavior is pinned by the executable page_layout examples"
    ),
    ("docs/recipe-evidence.md", "43d5ad674594e10f"): (
        "illustrative report.pdf table lookup; page_tables behavior is pinned by "
        "the executable page_tables examples"
    ),
    ("docs/recipe-evidence.md", "90b34351546824f0"): (
        "illustrative sample label list on an external report.pdf; "
        "pdf_page_labels behavior is pinned by the executable labeled.pdf example"
    ),
    ("docs/recipe-evidence.md", "74f4a5ad9424a8b9"): (
        "branch sketch using caller variable `path`; pdf_security behavior is "
        "pinned by the executable report.pdf and locked.pdf examples"
    ),
    ("docs/recipe-evidence.md", "0ea6fb6da2214d0b"): (
        "external report.docx/workbook.xlsx guide row without a B3 cell in the shared fixture; "
        "document_structure behavior is pinned by the executable workbook/temporal examples"
    ),
}


def _quarterly_review_pdf() -> bytes:
    """A three-page PDF whose extracted text is the docs' running-header example."""
    from documents import pdf_from_objects

    bodies = [
        "Body alpha text.",
        "Body bravo text.",
        "Body charlie text.",
    ]
    kids = " ".join(f"{4 + 2 * page} 0 R" for page in range(len(bodies)))
    objects: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Kids [{kids}] /Count {len(bodies)} >>".encode("ascii"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    for page, body in enumerate(bodies):
        content = (
            f"BT /F1 12 Tf 72 720 Td (Quarterly Review) Tj ET\n"
            f"BT /F1 12 Tf 72 700 Td ({body}) Tj ET\n"
            f"BT /F1 12 Tf 72 60 Td (Page {page + 1}) Tj ET"
        ).encode("ascii")
        objects += [
            f"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >>"
            f" /MediaBox [0 0 612 792] /Contents {5 + 2 * page} 0 R >>".encode("ascii"),
            f"<< /Length {len(content)} >>\nstream\n".encode("ascii")
            + content
            + b"\nendstream",
        ]
    return pdf_from_objects(objects)


def _populate_document_fixtures(directory: Path) -> None:
    """Create the external files the docs' PDF/office examples name."""
    from documents import (
        ENGINES_DIR,
        encrypted_pdf,
        generate_msg_structure,
        generate_pdf_blank,
        generate_pdf_form_survey,
        generate_pdf_layout_baseline,
        generate_pdf_layout_dct,
        generate_pdf_layout_gradient,
        generate_pdf_mixed,
        generate_pdf_outline_guide,
        generate_pdf_page_labels,
        generate_pdf_scanned,
        generate_pdf_table_ruled,
        generate_pdf_two_page,
        generate_xlsx_shared_text,
        generate_xlsx_structure,
        generate_xlsx_temporal,
    )

    def engines(name: str) -> bytes:
        return (ENGINES_DIR / name).read_bytes()

    fixtures: dict[str, bytes] = {
        "baseline.pdf": generate_pdf_layout_baseline(),
        "blank.pdf": generate_pdf_blank(),
        "form.pdf": generate_pdf_form_survey(),
        "gradient_image.pdf": generate_pdf_layout_gradient(),
        "incoming.pdf": generate_pdf_two_page(),
        "jpeg_image.pdf": generate_pdf_layout_dct(),
        "labeled.pdf": generate_pdf_page_labels(),
        "link.pdf": engines("engines_link.pdf"),
        "locked.pdf": encrypted_pdf(),
        "message.msg": generate_msg_structure(),
        "mixed.pdf": generate_pdf_mixed(),
        "outlines.pdf": generate_pdf_outline_guide(),
        "page.html": engines("engines_page.html"),
        "quarterly.pdf": _quarterly_review_pdf(),
        "report.docx": engines("engines_report.docx"),
        "report.pdf": engines("engines_report.pdf"),
        "ruled_table.pdf": generate_pdf_table_ruled(),
        "scanned.pdf": generate_pdf_scanned(),
        "shared_text.xlsx": generate_xlsx_shared_text("x" * 40_000, cells=2),
        "temporal.xlsx": generate_xlsx_temporal(),
        "two_page.pdf": engines("engines_two_page.pdf"),
        "units.csv": engines("engines_units.csv"),
        "upload.bin": engines("engines_report.docx"),
        "workbook.xlsx": generate_xlsx_structure(),
    }
    for name, content in fixtures.items():
        (directory / name).write_bytes(content)


@pytest.fixture(scope="session")
def doc_fixture_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("docs-fixtures")
    _populate_document_fixtures(directory)
    return directory


def _blocks_by_source() -> dict[str, list[DocBlock]]:
    grouped: dict[str, list[DocBlock]] = {}
    for block in iter_python_blocks():
        grouped.setdefault(block.source, []).append(block)
    return grouped


def _classify(block: DocBlock) -> str:
    if (block.source, block.digest) in SKIPPED_BLOCKS:
        return "skipped"
    if docs_examples.is_declaration_block(block):
        return "declaration"
    try:
        compile(block.code, block.block_id, "exec", ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
    except SyntaxError:
        return "unparsed"
    return "executable"


def test_every_python_block_is_accounted_for() -> None:
    blocks = iter_python_blocks()
    live_keys = {(block.source, block.digest) for block in blocks}
    stale = sorted(set(SKIPPED_BLOCKS) - live_keys)
    assert not stale, (
        "SKIPPED_BLOCKS contains entries that no longer match a docs code block: "
        f"{stale}"
    )
    unclassified: list[str] = []
    counts = {"declaration": 0, "executable": 0, "skipped": 0}
    for block in blocks:
        kind = _classify(block)
        if kind == "unparsed":
            unclassified.append(f"{block.block_id} ({block.digest})")
        else:
            counts[kind] += 1
    assert not unclassified, (
        "python docs blocks are neither runnable nor accounted for in "
        f"SKIPPED_BLOCKS: {unclassified}"
    )
    # The docs carry roughly 190 executable blocks; the floor stops a
    # classifier regression from silently sweeping them into another bucket.
    assert counts["executable"] > 150
    assert counts["skipped"] == len(SKIPPED_BLOCKS)


SOURCES = sorted(
    source
    for source, blocks in _blocks_by_source().items()
    if any(_classify(block) == "executable" for block in blocks)
)


@pytest.mark.parametrize("source", SOURCES)
def test_document_examples(
    source: str,
    doc_fixture_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(doc_fixture_dir)
    namespace: dict[str, object] = {}
    executed = 0
    for block in _blocks_by_source()[source]:
        if _classify(block) != "executable":
            continue
        execute_block(block, namespace)
        executed += 1
    assert executed > 0


def test_documented_output_edit_in_a_temp_copy_fails(tmp_path: Path) -> None:
    shutil.copy(ROOT / "README.md", tmp_path / "README.md")
    (tmp_path / "docs").mkdir()
    blocks = docs_examples.iter_python_blocks(tmp_path)
    assert len(blocks) == 3
    namespace: dict[str, object] = {}
    assert execute_block(blocks[0], namespace) == 3

    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    mutated_output = readme.replace(
        "# 'line one\\n\\nline two'", "# 'wrong output'", 1
    )
    (tmp_path / "README.md").write_text(mutated_output, encoding="utf-8")
    mutated_blocks = docs_examples.iter_python_blocks(tmp_path)
    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(mutated_blocks[0], {})

    mutated_code = readme.replace(
        'tors.normalize("line one  \\n\\n\\n\\nline two\\r\\n")',
        'tors.normalize("something else")',
        1,
    )
    (tmp_path / "README.md").write_text(mutated_code, encoding="utf-8")
    mutated_blocks = docs_examples.iter_python_blocks(tmp_path)
    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(mutated_blocks[0], {})


def test_unrecognized_documented_output_shape_fails(tmp_path: Path) -> None:
    shutil.copy(ROOT / "README.md", tmp_path / "README.md")
    (tmp_path / "docs").mkdir()
    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    mutated_output = readme.replace(
        "# 'line one\\n\\nline two'",
        '# SomeOtherClass(value="line one")',
        1,
    )
    (tmp_path / "README.md").write_text(mutated_output, encoding="utf-8")
    blocks = docs_examples.iter_python_blocks(tmp_path)

    with pytest.raises(AssertionError, match="unrecognized documented output"):
        execute_block(blocks[0], {})


def test_unrecognized_inline_output_shape_fails() -> None:
    block = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = "actual"\nanswer  # SomeOtherClass(value="actual")',
    )

    with pytest.raises(AssertionError, match="unrecognized documented output"):
        execute_block(block, {})

    nested = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = {"x": "actual"}\nanswer  # {"x": SomeOtherClass(value="actual")}',
    )
    with pytest.raises(AssertionError, match="unrecognized documented output"):
        execute_block(nested, {})


def test_unrecognized_arithmetic_output_shape_fails() -> None:
    block = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code="answer = 1\nanswer\n# 1 + 2",
    )

    with pytest.raises(AssertionError, match="unrecognized documented output"):
        execute_block(block, {})


def test_unrecognized_named_output_shape_fails() -> None:
    block = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code=(
            "import uuid\n"
            "answer = (7, uuid.RFC_4122)\n"
            "answer\n"
            "# (7, RFC_4123)"
        ),
    )

    with pytest.raises(AssertionError, match="unrecognized documented output"):
        execute_block(block, {})


def test_unrecognized_output_expression_with_prose_suffix_fails() -> None:
    grouped = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = "actual"\nanswer\n# SomeOtherClass(value="actual")  (repr)',
    )
    with pytest.raises(AssertionError, match="unrecognized documented output"):
        execute_block(grouped, {})

    inline = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = "actual"\nanswer  # SomeOtherClass(value="actual") -- repr',
    )
    with pytest.raises(AssertionError, match="unrecognized documented output"):
        execute_block(inline, {})

    free_form_suffix = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code=(
            'answer = "actual"\nanswer\n'
            '# SomeOtherClass(value="actual") whenever the value is returned'
        ),
    )
    with pytest.raises(AssertionError, match="unrecognized documented output"):
        execute_block(free_form_suffix, {})

    compound = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = "actual"\nanswer\n# "actual" + SomeOtherClass(value="actual")',
    )
    with pytest.raises(AssertionError, match="unrecognized documented output"):
        execute_block(compound, {})

    raw_compound = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = "actual"\nanswer\n# PdfFormField(name="actual") + SomeOtherClass()',
    )
    with pytest.raises(AssertionError, match="unrecognized documented output"):
        execute_block(raw_compound, {})


def test_output_with_explanatory_suffix_is_checked() -> None:
    matching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = "actual"\nanswer\n# "actual" whenever the value is returned',
    )
    assert execute_block(matching, {}) == 1

    mismatching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = "other"\nanswer\n# "actual" whenever the value is returned',
    )
    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(mismatching, {})


def test_untaken_branch_documented_output_is_rejected() -> None:
    block = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code=(
            "if False:\n"
            '    answer = "actual"\n'
            '    # "actual"\n'
            'else:\n'
            '    answer = "other"\n'
            '    # "other"'
        ),
    )

    with pytest.raises(AssertionError, match="documented output was never checked"):
        execute_block(block, {})


def test_inline_output_with_explanatory_suffix_is_checked() -> None:
    matching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = True\nanswer  # True whenever the pipeline changes nothing',
    )
    assert execute_block(matching, {}) == 1

    mismatching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = False\nanswer  # True whenever the pipeline changes nothing',
    )
    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(mismatching, {})


def test_unparseable_new_block_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "README.md").write_text(
        "# test\n\n```python\ntors.keyword = <not python>\n```\n",
        encoding="utf-8",
    )
    blocks = docs_examples.iter_python_blocks(tmp_path)
    assert len(blocks) == 1
    assert _classify(blocks[0]) == "unparsed"


def test_numeric_inline_prose_is_not_an_output_assertion() -> None:
    block = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code=(
            'route("incoming.pdf", [0])  '
            "# 0-based indices, same as pages_needing_ocr"
        ),
    )

    assert execute_block(block, {"route": lambda *_: None}) == 0


def test_print_with_multiple_values_checks_documented_output() -> None:
    matching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='print("actual", 42)\n# actual 42',
    )
    mismatching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='print("actual", 42)\n# expected 42',
    )

    assert execute_block(matching, {}) == 1
    with pytest.raises(AssertionError, match="printed output mismatch"):
        execute_block(mismatching, {})


def test_inline_print_output_is_checked() -> None:
    matching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='print("actual")  # actual',
    )
    mismatching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='print("actual")  # expected',
    )

    assert execute_block(matching, {}) == 1
    with pytest.raises(AssertionError, match="printed output mismatch"):
        execute_block(mismatching, {})


def test_output_comments_inside_example_functions_are_checked() -> None:
    matching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='def show():\n    print("actual")\n    # actual\nshow()',
    )
    mismatching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='def show():\n    print("actual")\n    # expected\nshow()',
    )

    assert execute_block(matching, {}) == 1
    with pytest.raises(AssertionError, match="printed output mismatch"):
        execute_block(mismatching, {})


def test_inline_output_edit_fails() -> None:
    matching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = "documented"\nanswer  # "documented"',
    )
    mismatching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = "actual"\nanswer  # "documented"',
    )

    assert execute_block(matching, {}) == 1
    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(mismatching, {})


def test_numeric_output_type_edit_fails() -> None:
    block = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code="answer = 1.0\n# 1",
    )

    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(block, {})

    negative = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code="answer = -1.0\n# -1",
    )
    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(negative, {})

    from decimal import Decimal

    other_numeric_type = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='answer = Decimal("1")\n# 1',
    )
    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(other_numeric_type, {"Decimal": Decimal})


def test_bytes_output_type_edit_fails() -> None:
    block = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code="answer = bytearray(b'payload')\n# b'payload'",
    )

    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(block, {})


def test_augmented_assignment_output_is_checked() -> None:
    block = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code="count = 1\ncount += 1\n# 1",
    )

    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(block, {})


def test_chained_assignment_output_is_checked() -> None:
    matching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='left = right = "documented"\n# "documented"',
    )
    mismatching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code='left = right = "actual"\n# "documented"',
    )

    assert execute_block(matching, {}) == 1
    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(mismatching, {})


def test_ellipsis_matches_any_number_of_items_at_any_position() -> None:
    matching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code=(
            "sequence = (1, 2, 3)\n"
            "# (1, ..., 3)\n"
            "items = {1, 2, 3}\n"
            "# {1, ...}"
        ),
    )
    mismatching = DocBlock(
        source="example.md",
        line=1,
        index=0,
        code="sequence = (1, 3, 4)\n# (1, ..., 3)",
    )

    assert execute_block(matching, {}) == 2
    with pytest.raises(AssertionError, match="output mismatch"):
        execute_block(mismatching, {})


def test_uuid7_example_shape() -> None:
    import tors

    before = time.time() * 1000
    value = tors.uuid7()
    after = time.time() * 1000
    assert len(value) == 36
    assert value[14] == "7"
    timestamp_ms = int(value[:8] + value[9:13], 16)
    assert before - 5_000 <= timestamp_ms <= after + 5_000


def test_uuid7_bytes_example_shape() -> None:
    import tors

    wrapped = uuid.UUID(bytes=tors.uuid7_bytes())
    assert (wrapped.version, wrapped.variant) == (7, uuid.RFC_4122)

    before = time.time() * 1000
    prefix = tors.uuid7_bytes().hex()[:12]
    after = time.time() * 1000
    assert len(prefix) == 12
    assert before - 5_000 <= int(prefix, 16) <= after + 5_000


def test_document_images_quickstart_and_completeness(tmp_path: Path) -> None:
    import tors.documents
    from documents import generate_docx_images

    path = tmp_path / "report.docx"
    path.write_bytes(generate_docx_images())
    result = tors.documents.document_images(path, include_bytes=True)

    assert (result.entries_truncated, result.bytes_truncated, result.text_truncated) == (
        False,
        False,
        False,
    )
    assert (result.skipped_oversized, result.unreadable_parts) == (0, [])
    assert result.format == "docx"
    assert len(result.images) == 3
    logo = result.images[0]
    assert (
        logo.index,
        logo.media_type,
        logo.format,
        logo.width_px,
        logo.height_px,
        logo.dpi,
    ) == (0, "image/png", "png", 10, 20, None)
    assert (
        logo.source_path,
        logo.location,
        logo.section,
        logo.section_label,
    ) == ("word/media/logo.png", "word/document.xml#rId1", 1, None)
    assert (logo.heading, logo.alt_text, logo.caption) == (
        "Overview",
        "Logo alt",
        "Logo caption",
    )
    assert logo.size_bytes == 58
    assert logo.sha256 == (
        "680446acfc6004b77c43ef40f9b0d861b958f0efc7b93b6f8055bbfd6813167a"
    )
    assert hashlib.sha256(logo.data).hexdigest() == logo.sha256
    assert result.images[1].sha256 == logo.sha256
    assert result.images[1].location == "word/document.xml#rId2"
    assert result.images[2].sha256 == (
        "c84f3e484e75fc45b96c59e6649cd7e49fa2200bdc9b6f9233fcb4d617b22f6d"
    )

    meta = tors.documents.document_images(path, include_bytes=False)
    assert [(image.sha256, image.size_bytes) for image in meta.images] == [
        (logo.sha256, 58),
        (logo.sha256, 58),
        ("c84f3e484e75fc45b96c59e6649cd7e49fa2200bdc9b6f9233fcb4d617b22f6d", 58),
    ]
    assert all(image.data is None for image in meta.images)
    assert (
        meta.entries_truncated,
        meta.bytes_truncated,
        meta.text_truncated,
    ) == (False, False, False)
    assert (meta.skipped_oversized, meta.unreadable_parts) == (0, [])
