"""Behavioral and adversarial coverage for ``pdf_form_fields`` and the form
surfaces (``PdfDocument.form_fields``, the aio twin,
``AsyncPdfDocument.form_fields``).

Fixtures are minimal byte-deterministic PDFs built through
``tests/documents.py``'s object writer, so every outcome is grounded in a real
parsed document: field discovery and inheritance, every field type and value
rule, widget placement and cropped/rotated geometry, hostile cycles and DAGs,
resource caps, refusal precedence, and sync/aio/handle parity.
"""

from __future__ import annotations

import asyncio
import io
import subprocess
import sys
from pathlib import Path

import peak_rss
import pytest

from documents import encrypted_pdf, pdf_from_objects

try:  # the payload wheel (tors[documents])
    from tors_documents import (
        Backend,
        PdfDocument,
        PdfFormField,
        PdfFormWidget,
        pdf_form_fields,
    )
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


def _field_id(index: int, page_count: int = 1) -> int:
    return 4 + page_count + index


def _tail_id(index: int, field_count: int, page_count: int = 1) -> int:
    return 4 + page_count + field_count + index


def _form_pdf(
    fields: list[bytes],
    *,
    roots: list[int] | None = None,
    page_count: int = 1,
    page_dicts: list[bytes] | None = None,
    acroform_body: bytes | None = None,
    acroform_extra: bytes = b"",
    catalog_extra: bytes = b"",
    tail: list[bytes] | None = None,
) -> bytes:
    """Build a PDF whose catalog names ``/AcroForm`` at a fixed object id.

    Object layout: 1 catalog, 2 page tree, 3..3+page_count-1 pages,
    3+page_count AcroForm, then ``fields``, then ``tail``. Use ``_field_id``
    and ``_tail_id`` to reference objects from test field bodies.
    """
    acroform_id = 3 + page_count
    if page_dicts is None:
        page_dicts = [
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"
            for _ in range(page_count)
        ]
    page_refs = " ".join(f"{3 + page} 0 R" for page in range(page_count))
    objects: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm "
        + f"{acroform_id} 0 R ".encode("ascii")
        + catalog_extra
        + b" >>",
        f"<< /Type /Pages /Kids [{page_refs}] /Count {page_count} >>".encode("ascii"),
        *page_dicts,
    ]
    if acroform_body is None:
        root_refs = " ".join(
            f"{_field_id(index, page_count)} 0 R"
            for index in (range(len(fields)) if roots is None else roots)
        )
        acroform = f"<< /Fields [{root_refs}] ".encode("ascii") + acroform_extra + b">>"
    else:
        acroform = acroform_body
    objects.append(acroform)
    objects.extend(fields)
    objects.extend(tail or [])
    return pdf_from_objects(objects)


def _simple_form_document() -> bytes:
    return _form_pdf(
        [
            b"<< /T (name) /FT /Tx /V (Ada) /Kids [6 0 R] >>",
            b"<< /Subtype /Widget /Rect [10 20 110 40] /P 3 0 R /Parent 5 0 R /AS /Yes >>",
        ],
        roots=[0],
        page_dicts=[
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Annots [6 0 R] >>"
        ],
    )


def _assert_untagged(exc: BaseException) -> None:
    assert getattr(exc, "kind", None) is None, exc


def _run_form_peak_measurement(
    tmp_path: Path, name: str, data: bytes, *, timeout: float = 60.0
) -> str:
    """Run one form extraction in a disposable child and return its report."""
    pdf_path = tmp_path / name
    pdf_path.write_bytes(data)
    code = peak_rss.CHILD_PEAK_KIB + """\
import sys
from tors_documents import pdf_form_fields

with open(sys.argv[1], "rb") as fh:
    data = fh.read()
try:
    fields = pdf_form_fields(data=data)
    print(f"RESULT ok {len(fields)}")
except BaseException as exc:
    print(f"RESULT raised {type(exc).__name__}: {str(exc)[:200]}")
_kib, _src = _peak_kib()
print(f"HWM {_kib} {_src}")
"""
    done = subprocess.run(
        [sys.executable, "-c", code, str(pdf_path)],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    assert done.returncode == 0, (
        f"measurement child failed (rc={done.returncode}):\n{done.stdout}\n{done.stderr}"
    )
    return done.stdout


def _peak_hwm_kib(report: str) -> tuple[int, str]:
    line = next(
        (line for line in report.splitlines() if line.startswith("HWM ")), None
    )
    assert line is not None, f"child did not report peak RSS:\n{report}"
    _, kib, source = line.split()
    return int(kib), source


def _expected_bbox(
    rect: tuple[float, float, float, float],
    visible: tuple[float, float, float, float],
    rotation: int,
) -> tuple[float, float, float, float]:
    x1, y1, x2, y2 = rect
    x = min(x1, x2) - visible[0]
    y = min(y1, y2) - visible[1]
    width = abs(x2 - x1)
    height = abs(y2 - y1)
    frame_w = visible[2] - visible[0]
    frame_h = visible[3] - visible[1]
    if rotation == 90:
        return (y, frame_w - x - width, height, width)
    if rotation == 180:
        return (frame_w - x - width, frame_h - y - height, width, height)
    if rotation == 270:
        return (frame_h - y - height, x, height, width)
    return (x, y, width, height)


class TestPdfFormFieldDiscovery:
    def test_absent_and_null_acroform_or_fields_return_empty_without_annots_scan(self) -> None:
        absent = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Annots [6 0 R] >>",
                b"6 0 R",
            ]
        )
        null_acroform = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R /AcroForm null >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Annots [6 0 R] >>",
                b"6 0 R",
            ]
        )
        null_fields = _form_pdf(
            [],
            acroform_body=b"<< /Fields null >>",
        )
        missing_fields = _form_pdf([], acroform_body=b"<< >>")
        for data in (absent, null_acroform, null_fields, missing_fields):
            assert pdf_form_fields(data=data) == []

    def test_non_dictionary_acroform_and_non_array_fields_fail_closed(self) -> None:
        bad_acroform = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R /AcroForm [1 2 3] >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            ]
        )
        with pytest.raises(ValueError, match="AcroForm"):
            pdf_form_fields(data=bad_acroform)

        bad_fields = _form_pdf([], acroform_body=b"<< /Fields (not an array) >>")
        with pytest.raises(ValueError, match="Fields"):
            pdf_form_fields(data=bad_fields)

    def test_merged_field_widget_inheritance_dot_join_and_local_scope(self) -> None:
        data = _form_pdf(
            [
                b"<< /T (form) /FT /Tx /Ff 3 /V (inherited) /TU (parent tip) "
                b"/Opt [(ignored)] /Kids [6 0 R 9 0 R] >>",
                b"<< /T (child) /TU (child tip) /Kids [7 0 R 8 0 R] >>",
                b"<< /Rect [10 20 110 40] /P 3 0 R /AS /Yes "
                b"/AP << /N << /Off 1 0 R /Yes 2 0 R >> >> >>",
                b"<< /Rect [0 0 20 20] /P 3 0 R >>",
                b"<< /T (choice) /FT /Ch /Ff 131072 /V (local) "
                b"/Opt [(A) [(exp) (Disp)]] /Kids [10 0 R] >>",
                b"<< /Rect [5 6 25 36] /P 3 0 R >>",
            ],
            roots=[0],
        )
        fields = pdf_form_fields(data=data)
        assert len(fields) == 2
        child, choice = fields

        assert isinstance(child, PdfFormField)
        assert child.name == "form.child"
        assert child.field_type == "text"
        assert child.value == "inherited"
        assert child.tooltip == "child tip"
        assert child.options == []
        assert child.flags == 3
        assert child.read_only is True
        assert child.required is True
        assert child.page_index == 0
        assert child.bbox == pytest.approx((10.0, 20.0, 100.0, 20.0))
        assert len(child.widgets) == 2
        assert all(isinstance(widget, PdfFormWidget) for widget in child.widgets)
        assert child.widgets[0].page_index == 0
        assert child.widgets[0].bbox == pytest.approx((10.0, 20.0, 100.0, 20.0))
        assert child.widgets[0].appearance_state == "Yes"
        assert child.widgets[0].on_state == "Yes"
        assert child.widgets[1].bbox == pytest.approx((0.0, 0.0, 20.0, 20.0))
        assert child.widgets[1].appearance_state is None
        assert child.widgets[1].on_state is None

        assert choice.name == "form.choice"
        assert choice.field_type == "combo_box"
        assert choice.value == "local"
        assert choice.tooltip is None
        assert choice.flags == 131072
        assert choice.options == [("A", "A"), ("exp", "Disp")]
        assert choice.read_only is False
        assert choice.required is False
        assert choice.bbox == pytest.approx((5.0, 6.0, 20.0, 30.0))

    def test_non_terminal_container_suppression_and_anonymous_junk_skipping(self) -> None:
        data = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                b"<< /Fields [5 0 R << /Junk (value) >> 7 0 R] >>",
                b"<< /T (topmostSubform[0]) /Kids [6 0 R] >>",
                b"<< /T (field) /FT /Tx /V (ok) >>",
                b"<< /Foo (bar) >>",
            ]
        )
        fields = pdf_form_fields(data=data)
        assert [(field.name, field.value) for field in fields] == [
            ("topmostSubform[0].field", "ok")
        ]

    def test_null_entries_override_inherited_field_attributes(self) -> None:
        data = _form_pdf(
            [
                b"<< /T (parent) /FT /Tx /Ff 3 /V (inherited) /Kids [6 0 R] >>",
                b"<< /T (child) /FT null /Ff null /V null >>",
            ],
            roots=[0],
        )

        (field,) = pdf_form_fields(data=data)

        assert field.name == "parent.child"
        assert field.field_type == "unknown"
        assert field.flags == 0
        assert field.read_only is False
        assert field.required is False
        assert field.value is None

    def test_anonymous_terminal_field_inherits_and_keeps_its_widget_kids(self) -> None:
        data = _form_pdf(
            [
                b"<< /T (group) /FT /Tx /V (inherited) /Kids [6 0 R] >>",
                b"<< /Kids [7 0 R] >>",
                b"<< /Rect [10 20 110 40] /P 3 0 R >>",
            ],
            roots=[0],
        )

        (field,) = pdf_form_fields(data=data)

        assert field.name == "group"
        assert field.field_type == "text"
        assert field.value == "inherited"
        assert len(field.widgets) == 1
        assert field.widgets[0].bbox == (10.0, 20.0, 100.0, 20.0)

    def test_choice_options_are_not_inherited(self) -> None:
        data = _form_pdf(
            [
                b"<< /T (parent) /FT /Ch /Opt [(parent-option)] /Kids [6 0 R] >>",
                b"<< /T (child) >>",
            ],
            roots=[0],
        )

        (field,) = pdf_form_fields(data=data)

        assert field.name == "parent.child"
        assert field.field_type == "list_box"
        assert field.options == []

    @pytest.mark.parametrize("metadata_kind", ["tooltip", "options"])
    def test_nonterminal_container_ignores_discarded_local_metadata(
        self, metadata_kind: str
    ) -> None:
        cap = 16 * 1024 * 1024
        if metadata_kind == "tooltip":
            parent = b"<< /FT /Tx /TU (" + b"a" * cap + b") /Kids [6 0 R] >>"
        else:
            parent = b"<< /FT /Ch /Opt [(" + b"a" * cap + b")] /Kids [6 0 R] >>"
        data = _form_pdf([parent, b"<< /T (child) >>"], roots=[0])

        (field,) = pdf_form_fields(data=data)

        assert field.name == "child"
        assert field.tooltip is None
        assert field.options == []

    def test_anonymous_junk_widget_kid_is_skipped(self) -> None:
        data = _form_pdf(
            [
                b"<< /T (field) /FT /Tx /Kids [6 0 R] >>",
                b"<< /Foo (bar) >>",
            ],
            roots=[0],
        )

        (field,) = pdf_form_fields(data=data)

        assert field.name == "field"
        assert field.widgets == []
        assert field.page_index is None
        assert field.bbox is None

    @pytest.mark.parametrize(
        (
            "parent",
            "child",
            "expected_name",
            "expected_type",
            "expected_value",
            "expected_flags",
            "expected_options",
            "expected_tooltip",
        ),
        [
            (
                b"<< /T (group) /FT /Tx /Kids [6 0 R] >>",
                b"<< /FT /Tx /V (child-value) /TU (child-tip) "
                b"/Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>",
                "group",
                "text",
                "child-value",
                0,
                [],
                "child-tip",
            ),
            (
                b"<< /T (group) /FT /Tx /Kids [6 0 R] >>",
                b"<< /FT /Tx /Ff 1 /V (child-value) /Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>",
                "group",
                "text",
                "child-value",
                1,
                [],
                None,
            ),
            (
                b"<< /T (cb) /FT /Btn /Kids [6 0 R] >>",
                b"<< /FT /Btn /V /Yes /Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>",
                "cb",
                "checkbox",
                True,
                0,
                [],
                None,
            ),
            (
                b"<< /T (choice) /FT /Ch /Ff 131072 /Kids [6 0 R] >>",
                b"<< /FT /Ch /Ff 131072 /V (pro) /Opt [(pro) (Pro)] "
                b"/Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>",
                "choice",
                "combo_box",
                "pro",
                131072,
                [("pro", "pro"), ("Pro", "Pro")],
                None,
            ),
            (
                b"<< /T (group) /FT /Tx /V (parent-value) /Kids [6 0 R] >>",
                b"<< /V (child-only-value) /Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>",
                "group",
                "text",
                "child-only-value",
                0,
                [],
                None,
            ),
            (
                b"<< /T (group) /FT /Tx /V (inherited) /Kids [6 0 R] >>",
                b"<< /TU (child-only-tip) /Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>",
                "group",
                "text",
                "inherited",
                0,
                [],
                "child-only-tip",
            ),
            (
                b"<< /T (group) /FT /Tx /V (inherited) /Kids [6 0 R] >>",
                b"<< /Ff 1 /Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>",
                "group",
                "text",
                "inherited",
                1,
                [],
                None,
            ),
            (
                b"<< /T (choice) /FT /Ch /Ff 131072 /V (pro) /Kids [6 0 R] >>",
                b"<< /Opt [(pro) (Pro)] /Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>",
                "choice",
                "combo_box",
                "pro",
                131072,
                [("pro", "pro"), ("Pro", "Pro")],
                None,
            ),
        ],
        ids=[
            "text-value",
            "read-only-flags",
            "checked-checkbox",
            "choice-options",
            "local-v-only",
            "local-tu-only",
            "local-ff-only",
            "local-opt-only",
        ],
    )
    def test_anonymous_merged_terminal_field_child_overrides_container(
        self,
        parent: bytes,
        child: bytes,
        expected_name: str,
        expected_type: str,
        expected_value: str | bool,
        expected_flags: int,
        expected_options: list[tuple[str, str]],
        expected_tooltip: str | None,
    ) -> None:
        data = _form_pdf([parent, child], roots=[0])

        (field,) = pdf_form_fields(data=data)

        assert field.name == expected_name
        assert field.field_type == expected_type
        assert field.value == expected_value
        assert field.flags == expected_flags
        assert field.read_only is bool(expected_flags & 1)
        assert field.options == expected_options
        assert field.tooltip == expected_tooltip
        assert len(field.widgets) == 1
        assert field.page_index == 0
        assert field.bbox == pytest.approx((0.0, 0.0, 10.0, 10.0))

    def test_shared_indirect_empty_kids_array_emits_both_fields(self) -> None:
        empty_kids_id = _tail_id(0, field_count=2)
        shared_empty = _form_pdf(
            [
                f"<< /T (first) /FT /Tx /V (one) /Kids {empty_kids_id} 0 R >>".encode(),
                f"<< /T (second) /FT /Tx /V (two) /Kids {empty_kids_id} 0 R >>".encode(),
            ],
            tail=[b"[]"],
        )

        fields = pdf_form_fields(data=shared_empty)

        assert [(field.name, field.value) for field in fields] == [
            ("first", "one"),
            ("second", "two"),
        ]

        non_empty_kids_id = _tail_id(0, field_count=3)
        child_id = _field_id(2)
        shared_non_empty = _form_pdf(
            [
                f"<< /T (first) /FT /Tx /Kids {non_empty_kids_id} 0 R >>".encode(),
                f"<< /T (second) /FT /Tx /Kids {non_empty_kids_id} 0 R >>".encode(),
                b"<< /T (leaf) /FT /Tx >>",
            ],
            roots=[0, 1],
            tail=[f"[{child_id} 0 R]".encode()],
        )
        with pytest.raises(ValueError, match="circular or duplicate"):
            pdf_form_fields(data=shared_non_empty)


class TestPdfFormFieldValues:
    def test_text_checkbox_radio_pushbutton_signature_and_unknown(self) -> None:
        field_count = 17
        widget_base = _tail_id(0, field_count)
        fields = [
            b"<< /T (text) /FT /Tx /V (hello) >>",
            f"<< /T (stream) /FT /Tx /V {widget_base + 3} 0 R >>".encode(),
            b"<< /T (cb_yes) /FT /Btn /V /Yes >>",
            b"<< /T (cb_off) /FT /Btn /V /Off >>",
            b"<< /T (cb_no) /FT /Btn /V /No >>",
            f"<< /T (cb_as) /FT /Btn /Kids [{widget_base} 0 R] >>".encode(),
            b"<< /T (cb_absent) /FT /Btn >>",
            b"<< /T (cb_bool) /FT /Btn /V true >>",
            f"<< /T (radio) /FT /Btn /Ff 32768 "
            f"/Kids [{widget_base + 1} 0 R {widget_base + 2} 0 R] >>".encode(),
            b"<< /T (radio_v) /FT /Btn /Ff 32768 /V /Choice >>",
            b"<< /T (radio_off) /FT /Btn /Ff 32768 /V /Off >>",
            b"<< /T (push) /FT /Btn /Ff 65536 /V /Yes >>",
            b"<< /T (sig_unsigned) /FT /Sig >>",
            b"<< /T (sig_signed) /FT /Sig /V << /Type /Sig /Name (n) >> >>",
            b"<< /T (sig_empty) /FT /Sig /V << >> >>",
            b"<< /T (unknown) /FT /Bogus /V (x) >>",
            b"<< /T (missing_ft) /V true >>",
        ]
        tail = [
            b"<< /AS /Yes >>",
            b"<< /AS /Off >>",
            b"<< /AS /Option2 >>",
            b"<< /Length 3 >>\nstream\nabc\nendstream",
        ]
        data = _form_pdf(fields, tail=tail)
        result = pdf_form_fields(data=data)
        assert [field.name for field in result] == [
            "text",
            "stream",
            "cb_yes",
            "cb_off",
            "cb_no",
            "cb_as",
            "cb_absent",
            "cb_bool",
            "radio",
            "radio_v",
            "radio_off",
            "push",
            "sig_unsigned",
            "sig_signed",
            "sig_empty",
            "unknown",
            "missing_ft",
        ]
        assert result[0].value == "hello"
        assert result[1].value is None
        assert result[2].value is True
        assert result[3].value is False
        assert result[4].value is True
        assert result[5].value is True
        assert result[6].value is False
        assert result[7].value is True
        assert result[8].field_type == "radio"
        assert result[8].value == "Option2"
        assert result[8].widgets[0].appearance_state == "Off"
        assert result[8].widgets[1].appearance_state == "Option2"
        assert result[9].value == "Choice"
        assert result[10].value is None
        assert result[11].field_type == "push_button"
        assert result[11].value is None
        assert result[12].field_type == "signature"
        assert result[12].value is False
        assert result[13].value is True
        assert result[14].value is False
        assert result[15].field_type == "unknown"
        assert result[15].value == "x"
        assert result[16].field_type == "unknown"
        assert result[16].value is True

    def test_checkbox_text_string_value_is_false(self) -> None:
        data = _form_pdf([b"<< /T (cb_string) /FT /Btn /V (Yes) >>"])

        (field,) = pdf_form_fields(data=data)

        assert field.value is False

    def test_choice_options_and_single_or_multi_select_values(self) -> None:
        data = _form_pdf(
            [
                b"<< /T (combo) /FT /Ch /Ff 131072 /Opt "
                b"[(A) [(exp) (Disp)] (B)] /V (A) >>",
                b"<< /T (list) /FT /Ch /Opt [(one) (two)] /V [(one) (two)] >>",
                b"<< /T (single) /FT /Ch /V /Solo >>",
                b"<< /T (empty) /FT /Ch >>",
            ]
        )
        combo, multi, single, empty = pdf_form_fields(data=data)
        assert combo.field_type == "combo_box"
        assert combo.value == "A"
        assert combo.options == [
            ("A", "A"),
            ("exp", "Disp"),
            ("B", "B"),
        ]
        assert multi.field_type == "list_box"
        assert multi.value == ["one", "two"]
        assert multi.options == [("one", "one"), ("two", "two")]
        assert single.value == "Solo"
        assert empty.value is None
        assert empty.options == []

    def test_on_state_is_deterministic_and_as_off_never_becomes_on_state(self) -> None:
        data = _form_pdf(
            [
                b"<< /T (f) /FT /Btn /Kids [6 0 R 7 0 R 8 0 R] >>",
                b"<< /AS /Off /AP << /N << /Off 1 0 R /Yes 2 0 R "
                b"/Alpha 3 0 R >> >> >>",
                b"<< /AS /Yes /AP << /N << /Off 1 0 R /Yes 2 0 R "
                b"/Alpha 3 0 R >> >> >>",
                b"<< /AS /Missing /AP << /N << /Off 1 0 R /Beta 2 0 R >> >> >>",
            ],
            roots=[0],
        )
        (field,) = pdf_form_fields(data=data)
        assert [widget.appearance_state for widget in field.widgets] == [
            "Off",
            "Yes",
            "Missing",
        ]
        assert [widget.on_state for widget in field.widgets] == [
            "Alpha",
            "Yes",
            "Beta",
        ]

    @pytest.mark.parametrize("indirect_n", [True, False], ids=["indirect-n", "indirect-ap"])
    def test_shared_multi_state_appearance_dict_scales_within_node_budget(
        self, indirect_n: bool
    ) -> None:
        widget_count = 8_000
        first_widget = _field_id(1)
        ap_id = _tail_id(0, field_count=1 + widget_count)
        n_id = ap_id + 1
        kids = " ".join(f"{first_widget + i} 0 R" for i in range(widget_count))
        states = " ".join(f"/State{idx:02d} null" for idx in range(21))
        states_dict = f"<< /Off null {states} >>".encode("ascii")

        widgets: list[bytes] = []
        for idx in range(widget_count):
            if idx == 0:
                as_clause = "/AS /State15 "
            elif idx == 1:
                as_clause = "/AS /Off "
            elif idx == 2:
                as_clause = "/AS /Missing "
            else:
                as_clause = ""
            if indirect_n:
                ap_clause = f"/AP << /N {n_id} 0 R >>"
            else:
                ap_clause = f"/AP {ap_id} 0 R"
            widgets.append(
                f"<< /Rect [0 0 10 10] /P 3 0 R {as_clause}{ap_clause} >>".encode("ascii")
            )

        tail = (
            [b"<< >>", states_dict]
            if indirect_n
            else [b"<< /N " + states_dict + b" >>"]
        )
        data = _form_pdf(
            [f"<< /T (grid) /FT /Btn /Kids [{kids}] >>".encode("ascii"), *widgets],
            roots=[0],
            tail=tail,
        )

        (field,) = pdf_form_fields(data=data)

        assert len(field.widgets) == widget_count
        assert field.widgets[0].appearance_state == "State15"
        assert field.widgets[0].on_state == "State15"
        assert field.widgets[1].appearance_state == "Off"
        assert field.widgets[1].on_state == "State00"
        assert field.widgets[2].appearance_state == "Missing"
        assert field.widgets[2].on_state == "State00"
        assert all(widget.on_state == "State00" for widget in field.widgets[3:])

    @pytest.mark.parametrize(
        "field_body",
        [
            b"<< /T (conflict) /FT /Btn /Ff 98304 >>",
            b"<< /T (negative) /FT /Tx /Ff -1 >>",
            b"<< /T (negative_real) /FT /Tx /Ff -1.5 >>",
            b"<< /T (too_large) /FT /Tx /Ff 4294967296 >>",
            b"<< /T (too_large_real) /FT /Tx /Ff 4294967296.0 >>",
            b"<< /T (beyond_i64) /FT /Tx /Ff 9223372036854775808 >>",
        ],
        ids=[
            "radio-pushbutton-conflict",
            "negative-ff",
            "negative-real-ff",
            "ff-over-u32",
            "ff-real-over-u32",
            "ff-beyond-i64",
        ],
    )
    def test_contradictory_button_flags_and_out_of_range_ff_fail_closed(
        self, field_body: bytes
    ) -> None:
        data = _form_pdf([field_body])
        with pytest.raises(ValueError) as raised:
            pdf_form_fields(data=data)
        _assert_untagged(raised.value)

    @pytest.mark.parametrize(
        "field_body",
        [
            b"<< /T (name) /FT /Tx /Ff /ReadOnly >>",
            b"<< /T (real) /FT /Tx /Ff 3.0 >>",
        ],
        ids=["ff-name", "ff-real"],
    )
    def test_non_integer_ff_value_fails_closed(self, field_body: bytes) -> None:
        data = _form_pdf([field_body])
        with pytest.raises(ValueError) as raised:
            pdf_form_fields(data=data)
        _assert_untagged(raised.value)


class TestPdfFormFieldWidgets:
    def test_widget_placement_uses_p_then_annots_fallback_and_unplaced_is_none(self) -> None:
        page_dicts = [
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Annots [7 0 R 9 0 R] >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Annots [8 0 R] >>",
        ]
        data = _form_pdf(
            [
                b"<< /T (placed) /FT /Tx /Kids [7 0 R 8 0 R 9 0 R] >>",
                b"<< /Rect [0 0 10 10] /P 3 0 R >>",
                b"<< /Rect [0 0 20 20] /P 99 0 R >>",
                b"<< /Rect [0 0 30 30] >>",
                b"<< /T (orphan) /FT /Tx /Kids [11 0 R] >>",
                b"<< /Rect [0 0 40 40] >>",
                b"<< /T (headless) /FT /Tx >>",
            ],
            roots=[0, 4, 6],
            page_count=2,
            page_dicts=page_dicts,
        )
        placed, orphan, headless = pdf_form_fields(data=data)
        assert [widget.page_index for widget in placed.widgets] == [0, 1, 0]
        assert [widget.bbox for widget in placed.widgets] == [
            (0.0, 0.0, 10.0, 10.0),
            (0.0, 0.0, 20.0, 20.0),
            (0.0, 0.0, 30.0, 30.0),
        ]
        assert placed.page_index == 0
        assert placed.bbox == (0.0, 0.0, 10.0, 10.0)

        assert orphan.widgets[0].page_index is None
        assert orphan.widgets[0].bbox is None
        assert orphan.page_index is None
        assert orphan.bbox is None
        assert headless.widgets == []
        assert headless.page_index is None
        assert headless.bbox is None

    @pytest.mark.parametrize("annotation_id", [6, 7], ids=["alias", "terminal"])
    def test_annots_fallback_matches_widget_resolution_chain(self, annotation_id: int) -> None:
        page = (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            + f"/Annots [{annotation_id} 0 R] >>".encode()
        )
        data = _form_pdf(
            [
                b"<< /T (f) /FT /Tx /Kids [6 0 R] >>",
                b"7 0 R",
                b"<< /Rect [0 0 10 10] >>",
            ],
            roots=[0],
            page_dicts=[page],
        )

        (field,) = pdf_form_fields(data=data)

        assert field.widgets[0].page_index == 0
        assert field.widgets[0].bbox == (0.0, 0.0, 10.0, 10.0)

    def test_annots_fallback_resolves_annotation_alias_to_widget(self) -> None:
        page = (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Annots [7 0 R] >>"
        )
        data = _form_pdf(
            [
                b"<< /T (f) /FT /Tx /Kids [6 0 R] >>",
                b"<< /Rect [0 0 10 10] >>",
            ],
            roots=[0],
            page_dicts=[page],
            tail=[b"6 0 R"],
        )

        (field,) = pdf_form_fields(data=data)

        assert field.widgets[0].page_index == 0
        assert field.widgets[0].bbox == (0.0, 0.0, 10.0, 10.0)

    @pytest.mark.parametrize("annotation_id", [7, 8], ids=["alias", "terminal"])
    def test_annots_fallback_stops_after_matching_any_widget_alias(
        self, annotation_id: int
    ) -> None:
        pages = [
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            + f"/Annots [{annotation_id} 0 R] >>".encode(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Annots 9 0 R >>",
        ]
        data = _form_pdf(
            [
                b"<< /T (f) /FT /Tx /Kids [7 0 R] >>",
                b"8 0 R",
                b"<< /Rect [0 0 10 10] >>",
            ],
            roots=[0],
            page_count=2,
            page_dicts=pages,
            tail=[b"9 0 R"],
        )

        (field,) = pdf_form_fields(data=data)

        assert field.widgets[0].page_index == 0
        assert field.widgets[0].bbox == (0.0, 0.0, 10.0, 10.0)

    def test_annots_fallback_is_skipped_when_every_widget_has_resolvable_p(self) -> None:
        # A page whose /Annots is a self-cycle would fail if scanned; the
        # widget's resolvable /P must short-circuit the fallback entirely.
        page = (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Annots 6 0 R >>"
        )
        explicit = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                page,
                b"<< /Fields [5 0 R] >>",
                b"<< /T (f) /FT /Tx /Kids [7 0 R] >>",
                b"6 0 R",
                b"<< /Rect [0 0 10 10] /P 3 0 R >>",
            ]
        )
        (field,) = pdf_form_fields(data=explicit)
        assert field.widgets[0].page_index == 0
        assert field.widgets[0].bbox == (0.0, 0.0, 10.0, 10.0)

        missing_p = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                page,
                b"<< /Fields [5 0 R] >>",
                b"<< /T (f) /FT /Tx /Kids [7 0 R] >>",
                b"6 0 R",
                b"<< /Rect [0 0 10 10] >>",
            ]
        )
        with pytest.raises(ValueError, match="circular"):
            pdf_form_fields(data=missing_p)

    @pytest.mark.parametrize("rotation", [0, 90, 180, 270])
    @pytest.mark.parametrize(
        ("cropbox", "visible"),
        [
            (None, (0.0, 0.0, 612.0, 792.0)),
            (b"/CropBox [100 100 500 700] ", (100.0, 100.0, 500.0, 700.0)),
        ],
        ids=["uncropped", "cropped"],
    )
    def test_widget_bbox_matches_cropped_rotated_render_frame(
        self,
        rotation: int,
        cropbox: bytes | None,
        visible: tuple[float, float, float, float],
    ) -> None:
        page = (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            + (cropbox or b"")
            + f"/Rotate {rotation} >>".encode()
        )
        data = _form_pdf(
            [
                b"<< /T (f) /FT /Sig /Kids [6 0 R 7 0 R] >>",
                b"<< /Rect [150 200 350 300] /P 3 0 R >>",
                b"<< /Rect [120 200 120 200] /P 3 0 R >>",
            ],
            roots=[0],
            page_dicts=[page],
        )
        (field,) = pdf_form_fields(data=data)
        rect = (150.0, 200.0, 350.0, 300.0)
        zero_rect = (120.0, 200.0, 120.0, 200.0)
        assert field.widgets[0].bbox == pytest.approx(
            _expected_bbox(rect, visible, rotation)
        )
        assert field.widgets[1].bbox == pytest.approx(
            _expected_bbox(zero_rect, visible, rotation)
        )

    def test_widget_page_reference_alias_resolves_to_the_terminal_page(self) -> None:
        data = _form_pdf(
            [
                b"<< /T (field) /FT /Tx /Kids [6 0 R] >>",
                b"<< /Rect [0 0 10 10] /P 7 0 R >>",
            ],
            roots=[0],
            tail=[b"3 0 R"],
        )

        (field,) = pdf_form_fields(data=data)

        assert field.widgets[0].page_index == 0
        assert field.widgets[0].bbox == (0.0, 0.0, 10.0, 10.0)

    def test_widget_rect_resolves_indirect_numeric_entries(self) -> None:
        data = _form_pdf(
            [
                b"<< /T (field) /FT /Tx /Kids [6 0 R] >>",
                b"<< /Rect [7 0 R 20 110 40] /P 3 0 R >>",
            ],
            roots=[0],
            tail=[b"10"],
        )

        (field,) = pdf_form_fields(data=data)

        assert field.widgets[0].bbox == (10.0, 20.0, 100.0, 20.0)

    def test_widget_bbox_never_emits_non_finite_transformed_coordinates(self) -> None:
        page = (
            "<< /Type /Page /Parent 2 0 R /MediaBox "
            f"[-2{'0' * 38}.0 0 -1{'0' * 38}.0 1{'0' * 38}.0] >>"
        ).encode()
        data = _form_pdf(
            [
                b"<< /T (f) /FT /Sig /Kids [6 0 R] >>",
                f"<< /Rect [3{'0' * 38}.0 0 3{'0' * 38}.0 0] /P 3 0 R >>".encode(),
            ],
            roots=[0],
            page_dicts=[page],
        )

        (field,) = pdf_form_fields(data=data)

        assert field.widgets[0].bbox is None

    def test_unplaced_first_widget_drives_the_derived_page_and_bbox(self) -> None:
        data = _form_pdf(
            [
                b"<< /T (f) /FT /Tx /Kids [6 0 R 7 0 R] >>",
                b"<< /Rect [0 0 10 10] >>",
                b"<< /Rect [0 0 20 20] /P 3 0 R >>",
            ],
            roots=[0],
        )
        (field,) = pdf_form_fields(data=data)
        assert field.widgets[0].page_index is None
        assert field.widgets[1].page_index == 0
        assert field.page_index is None
        assert field.bbox is None


class TestPdfFormFieldHostility:
    def test_kids_cycle_and_thirty_level_binary_dag_fail_closed(self) -> None:
        cycle = _form_pdf([b"<< /T (a) /Kids [5 0 R] >>"])
        with pytest.raises(ValueError, match="circular or duplicate"):
            pdf_form_fields(data=cycle)

        fields: list[bytes] = []
        for level in range(30):
            next_a = _field_id(2 * (level + 1))
            next_b = next_a + 1
            for offset in range(2):
                if level + 1 < 30:
                    fields.append(
                        f"<< /T (n{level}_{offset}) /FT /Tx "
                        f"/Kids [{next_a} 0 R {next_b} 0 R] >>".encode()
                    )
                else:
                    fields.append(
                        f"<< /T (n{level}_{offset}) /FT /Tx >>".encode()
                    )
        dag = _form_pdf(fields, roots=[0])
        with pytest.raises(ValueError, match="circular or duplicate"):
            pdf_form_fields(data=dag)

    def test_depth_cap_exact_and_cap_plus_one(self) -> None:
        def chain(length: int, *, widget_at_leaf: bool = False) -> bytes:
            fields: list[bytes] = []
            for index in range(length):
                if index + 1 < length:
                    fields.append(
                        f"<< /T (n{index}) /FT /Tx "
                        f"/Kids [{_field_id(index + 1)} 0 R] >>".encode()
                    )
                elif widget_at_leaf:
                    fields.append(
                        f"<< /T (leaf{index}) /FT /Tx "
                        f"/Kids [{_field_id(length)} 0 R] >>".encode()
                    )
                    fields.append(b"<< /Rect [0 0 10 10] >>")
                else:
                    fields.append(f"<< /T (leaf{index}) /FT /Tx >>".encode())
            return _form_pdf(fields, roots=[0])

        at_cap = pdf_form_fields(data=chain(101))
        assert len(at_cap) == 1
        assert at_cap[0].field_type == "text"
        with pytest.raises(ValueError, match="nesting depth"):
            pdf_form_fields(data=chain(102))
        with pytest.raises(ValueError, match="nesting depth"):
            pdf_form_fields(data=chain(101, widget_at_leaf=True))

    def test_text_budget_exact_cap_and_cap_plus_one(self) -> None:
        cap = 16 * 1024 * 1024
        at_cap = _form_pdf(
            [f"<< /FT /Tx /V <EFBBBF{'61' * cap}> >>".encode()],
        )
        fields = pdf_form_fields(data=at_cap)
        assert len(fields) == 1
        assert isinstance(fields[0].value, str)
        assert len(fields[0].value) == cap

        over = _form_pdf(
            [f"<< /FT /Tx /V <EFBBBF{'61' * (cap + 1)}> >>".encode()],
        )
        with pytest.raises(ValueError, match="text budget"):
            pdf_form_fields(data=over)

    @pytest.mark.parametrize("option_kind", ["string", "name"])
    def test_text_budget_charges_both_choice_option_strings(self, option_kind: str) -> None:
        cap = 16 * 1024 * 1024
        half = cap // 2

        def option(size: int) -> bytes:
            if option_kind == "string":
                return f"<EFBBBF{'61' * size}>".encode()
            return b"/" + b"a" * size

        # A single-value /Opt entry is emitted as both export value and
        # display label, so its retained text counts twice against the budget.
        at_cap = _form_pdf([b"<< /FT /Ch /Ff 131072 /Opt [" + option(half) + b"] >>"])
        (field,) = pdf_form_fields(data=at_cap)
        assert len(field.options) == 1
        assert len(field.options[0][0]) == half
        assert len(field.options[0][1]) == half

        over = _form_pdf([b"<< /FT /Ch /Ff 131072 /Opt [" + option(half + 1) + b"] >>"])
        with pytest.raises(ValueError, match="text budget"):
            pdf_form_fields(data=over)

    def test_node_budget_charges_options_and_examined_annots(self) -> None:
        at_cap_options = " ".join("()" for _ in range(199_997))
        at_cap_pdf = _form_pdf(
            [
                b"<< /T (f) /FT /Ch /Ff 131072 /Opt ["
                + at_cap_options.encode("ascii")
                + b"] >>"
            ]
        )
        (at_cap_field,) = pdf_form_fields(data=at_cap_pdf)
        assert len(at_cap_field.options) == 199_997

        options = " ".join("()" for _ in range(200_000))
        options_pdf = _form_pdf(
            [
                b"<< /T (f) /FT /Ch /Ff 131072 /Opt ["
                + options.encode("ascii")
                + b"] >>"
            ]
        )
        with pytest.raises(ValueError, match="traversal budget"):
            pdf_form_fields(data=options_pdf)

        at_cap_values = " ".join("null" for _ in range(199_997))
        at_cap_values_pdf = _form_pdf(
            [
                b"<< /T (f) /FT /Ch /V ["
                + at_cap_values.encode("ascii")
                + b"] >>"
            ]
        )
        (at_cap_values_field,) = pdf_form_fields(data=at_cap_values_pdf)
        assert at_cap_values_field.value == []

        values = " ".join("null" for _ in range(199_998))
        values_pdf = _form_pdf(
            [b"<< /T (f) /FT /Ch /V [" + values.encode("ascii") + b"] >>"]
        )
        with pytest.raises(ValueError, match="traversal budget"):
            pdf_form_fields(data=values_pdf)

        annots = " ".join("null" for _ in range(200_000))
        page = (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Annots [" + annots.encode("ascii") + b"] >>"
        )
        annots_pdf = _form_pdf(
            [
                b"<< /T (f) /FT /Tx /Kids [6 0 R] >>",
                b"<< /Rect [0 0 10 10] >>",
            ],
            roots=[0],
            page_dicts=[page],
        )
        with pytest.raises(ValueError, match="traversal budget"):
            pdf_form_fields(data=annots_pdf)

    @pytest.mark.parametrize(
        "node_body",
        [b"<< /Rect [0 0 1 1] >>", b"<< /Junk (value) >>", b"null"],
        ids=["widget", "anonymous-junk", "null"],
    )
    def test_node_budget_charges_entries_across_anonymous_containers(
        self, node_body: bytes
    ) -> None:
        nodes = b" ".join([node_body] * 100_000)
        fields = [
            b"<< /Kids [" + nodes + f" {_field_id(2)} 0 R] >>".encode(),
            b"<< /Kids [" + nodes + f" {_field_id(3)} 0 R] >>".encode(),
            b"<< /T (first) >>",
            b"<< /T (second) >>",
        ]
        data = _form_pdf(fields, roots=[0, 1])

        with pytest.raises(ValueError, match="traversal budget"):
            pdf_form_fields(data=data)

    def test_node_budget_charges_null_root_field_entries(self) -> None:
        roots = " ".join(["null"] * 199_997 + [f"{_field_id(0)} 0 R"])
        data = _form_pdf(
            [b"<< /T (f) /FT /Ch /Opt [()] >>"],
            acroform_body=f"<< /Fields [{roots}] >>".encode(),
        )

        with pytest.raises(ValueError, match="traversal budget"):
            pdf_form_fields(data=data)

    def test_wide_inherited_composite_value_keeps_memory_bounded(
        self, tmp_path: Path
    ) -> None:
        child_count = 20_000
        value = " ".join("null" for _ in range(2_000))
        first_child = _field_id(1)
        refs = " ".join(f"{first_child + i} 0 R" for i in range(child_count))
        fields = [
            f"<< /T (parent) /FT /Ch /V [{value}] /Kids [{refs}] >>".encode(),
            *(f"<< /T (c{i}) >>".encode() for i in range(child_count)),
        ]
        report = _run_form_peak_measurement(
            tmp_path, "wide-inherited.pdf", _form_pdf(fields, roots=[0])
        )
        assert "RESULT raised ValueError:" in report, report
        assert "traversal budget" in report, report
        peak_kib, source = _peak_hwm_kib(report)
        peak_rss.skip_unmeasurable_peak(source)
        assert peak_kib < 400_000, (
            f"inherited composite /V inflated child peak RSS to {peak_kib} kB:\n"
            f"{report}"
        )

    def test_wide_inherited_field_type_keeps_memory_bounded(
        self, tmp_path: Path
    ) -> None:
        child_count = 20_000
        unknown_type = "Unsupported" + "x" * 20_000
        first_child = _field_id(1)
        refs = " ".join(f"{first_child + i} 0 R" for i in range(child_count))
        fields = [
            f"<< /T (parent) /FT /{unknown_type} /Kids [{refs}] >>".encode(),
            *(f"<< /T (c{i}) >>".encode() for i in range(child_count)),
        ]

        report = _run_form_peak_measurement(
            tmp_path, "wide-field-type.pdf", _form_pdf(fields, roots=[0])
        )

        assert f"RESULT ok {child_count}" in report, report
        peak_kib, source = _peak_hwm_kib(report)
        peak_rss.skip_unmeasurable_peak(source)
        assert peak_kib < 400_000, (
            f"inherited /FT inflated child peak RSS to {peak_kib} kB:\n{report}"
        )

    def test_over_cap_inline_tree_refuses_without_duplicating_the_loaded_tree(
        self, tmp_path: Path
    ) -> None:
        leaf = b"<< /T (l) /FT /Tx >>"
        leaf_kids = b" ".join([leaf] * 1_000)
        branches = [
            b"<< /T (g) /Kids [" + leaf_kids + b"] >>" for _ in range(1_000)
        ]
        kids = b" ".join(branches)

        def document(conflicting_flags: bool) -> bytes:
            head = (
                b"<< /T (root) /FT /Btn /Ff 98304 /Kids ["
                if conflicting_flags
                else b"<< /T (root) /FT /Tx /Kids ["
            )
            return _form_pdf([head + kids + b"] >>"])

        # The conflicting-flags control loads the same inline root object and
        # refuses before entering its /Kids, pinning pdf_oxide's unavoidable
        # load_object materialization. The traversal must stay close to that
        # baseline instead of cloning the pending forest on top of it.
        control_report = _run_form_peak_measurement(
            tmp_path, "inline-control.pdf", document(True), timeout=120.0
        )
        assert "RESULT raised ValueError:" in control_report, control_report
        assert "radio and pushbutton" in control_report, control_report

        report = _run_form_peak_measurement(
            tmp_path, "inline-forest.pdf", document(False), timeout=120.0
        )
        assert "RESULT raised ValueError:" in report, report
        assert "traversal budget" in report, report

        control_kib, control_source = _peak_hwm_kib(control_report)
        peak_kib, source = _peak_hwm_kib(report)
        peak_rss.skip_unmeasurable_peak(control_source)
        peak_rss.skip_unmeasurable_peak(source)
        assert peak_kib - control_kib < 256_000, (
            f"over-cap inline field traversal added {peak_kib - control_kib} kB "
            f"over the {control_kib} kB loaded-tree control before refusing:\n"
            f"{control_report}\n{report}"
        )


class TestPdfFormFieldRepresentation:
    def test_repr_hides_value_and_tooltip_and_is_bounded(self) -> None:
        value_secret = "SSN-123-45-6789-SECRET-VALUE"
        tooltip_secret = "TOOLTIP-SECRET-PASSWORD"
        option_secret = "OPTION-DISPLAY-SECRET"
        long_name = "N" * 400
        long_state = "S" * 400
        data = _form_pdf(
            [
                f"<< /T ({long_name}) /FT /Ch /Ff 131072 "
                f"/V ({value_secret}) /TU ({tooltip_secret}) "
                f"/Opt [({option_secret})] /Kids [6 0 R] >>".encode(),
                f"<< /Rect [0 0 10 10] /P 3 0 R /AS /{long_state} "
                f"/AP << /N << /Off 1 0 R /{long_state} 2 0 R >> >> >>".encode(),
            ],
            roots=[0],
        )
        (field,) = pdf_form_fields(data=data)
        rendered = repr(field)
        assert rendered.startswith("PdfFormField(name=")
        assert 'field_type="combo_box"' in rendered
        assert "value_set=True" in rendered
        assert "options=1" in rendered
        assert "widgets=1" in rendered
        assert "Some(" not in rendered
        assert value_secret not in rendered
        assert tooltip_secret not in rendered
        assert option_secret not in rendered
        assert len(rendered) < 600

        widget_rendered = repr(field.widgets[0])
        assert widget_rendered.startswith("PdfFormWidget(page_index=0, bbox=")
        assert "appearance_state=" in widget_rendered
        assert "on_state=" in widget_rendered
        assert "Some(" not in widget_rendered
        assert len(widget_rendered) < 900

    def test_items_are_frozen_structural_and_report_the_family_module(self) -> None:
        data = _simple_form_document()
        left = pdf_form_fields(data=data)[0]
        right = pdf_form_fields(data=data)[0]
        assert isinstance(left, PdfFormField)
        assert isinstance(left.widgets[0], PdfFormWidget)
        assert left == right
        assert left.widgets[0] == right.widgets[0]
        assert left != object()
        assert left.widgets[0] != object()
        assert left.__module__ == "_tors_documents"
        assert left.widgets[0].__module__ == "_tors_documents"
        with pytest.raises(AttributeError):
            left.name = "mutated"  # type: ignore[misc]
        with pytest.raises(AttributeError):
            left.widgets[0].page_index = 1  # type: ignore[misc]


class TestPdfFormFieldRefusalsAndParity:
    def test_backend_anydoc_refuses_before_encryption_and_read(self, tmp_path: Path) -> None:
        locked = encrypted_pdf()
        missing = str(tmp_path / "absent.pdf")
        for source in ({"data": locked}, {"path": missing}):
            with pytest.raises(ValueError, match='backend "anydoc" cannot serve') as raised:
                pdf_form_fields(**source, backend="anydoc")
            assert "encrypted" not in str(raised.value)
            _assert_untagged(raised.value)
        with pytest.raises(ValueError, match="AcroForm field tree"):
            pdf_form_fields(data=locked, backend=Backend.ANYDOC)

    def test_max_bytes_binds_before_the_pdf_is_parsed(self) -> None:
        data = _simple_form_document()
        with pytest.raises(ValueError, match="max_bytes") as raised:
            pdf_form_fields(data=data, max_bytes=1)
        _assert_untagged(raised.value)

    def test_encrypted_locked_wrong_and_right_password(self) -> None:
        locked = encrypted_pdf()
        with pytest.raises(ValueError) as raised:
            pdf_form_fields(data=locked)
        assert type(raised.value) is ValueError
        assert str(raised.value) == ENCRYPTED_MESSAGE
        assert getattr(raised.value, "kind", None) == "encrypted"

        with pytest.raises(ValueError) as wrong:
            pdf_form_fields(data=locked, password="not-the-password")
        assert type(wrong.value) is ValueError
        assert "did not unlock" in str(wrong.value)
        _assert_untagged(wrong.value)

        assert pdf_form_fields(data=locked, password="torque") == []

    def test_encrypted_form_document_unlocks_with_right_password(self) -> None:
        from pypdf import PdfWriter

        plain = _simple_form_document()
        expected = pdf_form_fields(data=plain)
        writer = PdfWriter()
        writer.append(io.BytesIO(plain))
        writer.encrypt(user_password="torque", algorithm="RC4-128")
        out = io.BytesIO()
        writer.write(out)
        locked = out.getvalue()

        with pytest.raises(ValueError, match="encrypted and requires a password"):
            pdf_form_fields(data=locked)
        unlocked = pdf_form_fields(data=locked, password="torque")

        assert unlocked == expected
        assert unlocked[0].value == "Ada"
        assert unlocked[0].widgets[0].bbox == (10.0, 20.0, 100.0, 20.0)

    def test_max_pages_refuses_before_damaged_form_walk_and_tags_kind(self) -> None:
        damaged = _form_pdf(
            [f"<< /T (Loop) /FT /Tx /Kids [{_field_id(0, 2)} 0 R] >>".encode()],
            page_count=2,
        )
        with pytest.raises(ValueError) as raised:
            pdf_form_fields(data=damaged, max_pages=1)
        assert "max_pages ceiling" in str(raised.value)
        assert getattr(raised.value, "kind", None) == "page_limit_exceeded"

        with pytest.raises(ValueError, match="circular or duplicate") as damaged_error:
            pdf_form_fields(data=damaged)
        _assert_untagged(damaged_error.value)

    def test_zero_page_document_fits_positive_budget(self) -> None:
        empty = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [] /Count 0 >>",
            ]
        )
        assert pdf_form_fields(data=empty, max_pages=1) == []

    def test_closed_handle_raises_exact_message(self) -> None:
        doc = PdfDocument.open(data=_simple_form_document())
        doc.close()
        with pytest.raises(ValueError) as raised:
            doc.form_fields()
        assert type(raised.value) is ValueError
        assert str(raised.value) == "PdfDocument is closed"
        _assert_untagged(raised.value)
        with pytest.raises(ValueError, match="PdfDocument is closed") as budgeted:
            doc.form_fields(max_pages=1)
        _assert_untagged(budgeted.value)

    def test_sync_aio_and_handle_parity_and_path_data_parity(self, tmp_path: Path) -> None:
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        data = _simple_form_document()
        path = tmp_path / "form.pdf"
        path.write_bytes(data)
        expected = pdf_form_fields(data=data)
        assert expected
        assert pdf_form_fields(path=path) == expected
        assert pdf_form_fields(data=data, backend="oxide") == expected
        assert pdf_form_fields(path=path, backend="oxide") == expected

        doc = PdfDocument.open(data=data)
        assert doc.form_fields() == expected
        assert doc.form_fields(max_pages=1) == expected
        held = doc.form_fields()
        doc.close()
        assert held == expected
        assert held[0].name == "name"
        assert asyncio.run(payload_aio.pdf_form_fields(data=data)) == expected
        assert asyncio.run(shim_aio.pdf_form_fields(path=path)) == expected

        async def _consume() -> list[PdfFormField]:
            async with shim_aio.open_pdf(data=data) as doc:
                return await doc.form_fields(max_pages=1)

        consumed = asyncio.run(_consume())
        assert consumed == expected
        assert consumed[0].name == "name"
