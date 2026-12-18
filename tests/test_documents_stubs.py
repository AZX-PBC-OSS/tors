"""The documents stubs' drift guard: the tors.documents layer's
counterpart of test_pyi_drift.py (which holds the base wheel's stub to
``tors.__all__`` and the live pyo3 functions). Two layers of stub, two
pins:

- The payload stubs (``tors_documents/__init__.pyi`` and ``aio.pyi``) are
  held to the live typed surface: every ``__all__`` name appears in the
  stub (nothing ships untyped, nothing stale ships), the enum classes
  carry the live members, and every stub ``def`` (package and aio alike)
  is diffed against ``inspect.signature`` of the live function:
  parameter names in order, kinds, defaults, and annotations. The
  annotations are comparable here (unlike the base wheel's pyo3 surface,
  the documents functions are typed Python wrappers, so inspect sees the
  full contract: the aio wrappers are ``wraps`` of the typed sync
  functions, and inspect follows the chain). Default semantics follow pyi
  convention: ``= ...`` means "optional, value deliberately not pinned"
  (only the default's existence is compared: the payload spells enum and
  None-machinery defaults the stub cannot), while a spelled literal
  (``= None``) is compared by value.
- The shim stubs (``python/tors/documents/*.pyi``) are the payload stubs'
  standalone twins (base-only type checks must resolve without the
  payload wheel) so their bodies are compared node-for-node, modulo the
  deltas the mirror doctrine documents: each file's own header docstring;
  the ``__version__`` blocks (same declaration on both sides,
  deliberately different nuance docstrings); and, on the aio pair, the
  import line (the shim imports the names from ``tors.documents``, the
  payload from ``tors_documents``: the one line that is the two-wheel
  split). Everything else (classes, enum members, signatures, every
  inner docstring) must be identical.
- ``sniff`` and ``has_macros`` are part of the surface on both lanes: both
  package stubs declare them and both aio stubs carry their awaitable
  twins, because a ``sniff(path=...)`` call opens a file and seeks through a
  container's metadata exactly like every other wrapped entry (the runtime
  side of the same rule is pinned by the engines suite's aio gate).

Skipped loudly when the payload wheel is not built: this guard compares
the payload's stubs against the payload's live surface, so without the
payload there is nothing to hold (the base wheel's own stub guard,
test_pyi_drift.py, stays payload-free by design)."""

from __future__ import annotations

import ast
import inspect
from collections.abc import Callable
from enum import Enum
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

try:
    import tors_documents
except ModuleNotFoundError as exc:  # pragma: no cover - the source-checkout alternative
    if exc.name == "tors_documents":
        pytest.skip(
            "documents payload not built: the stub guard compares its stubs to its "
            "live surface (uv sync --reinstall-package tors-documents, or maturin "
            "develop in tors-documents/) — there is nothing to validate",
            allow_module_level=True,
        )
    raise
else:
    from tors_documents import (
        Cell,
        ColumnLayout,
        DocumentStructure,
        DocxStructure,
        FurnitureLine,
        FurniturePattern,
        HtmlStructure,
        ImageBox,
        MsgStructure,
        OdpStructure,
        OdsStructure,
        OdtStructure,
        PageClassification,
        PageFurniture,
        PageLayout,
        PageTables,
        PdfClassification,
        PptxStructure,
        Row,
        Table,
        TextLine,
        TextSpan,
        Word,
        XlsxStructure,
        detect_page_furniture,
        document_structure,
        page_geometry,
        page_layout,
        pdf_classify,
    )
    from tors_documents import aio as payload_aio

_ROOT = Path(__file__).resolve().parent.parent
_PAYLOAD_STUB = _ROOT / "tors-documents" / "python" / "tors_documents" / "__init__.pyi"
_PAYLOAD_AIO_STUB = _ROOT / "tors-documents" / "python" / "tors_documents" / "aio.pyi"
_SHIM_STUB = _ROOT / "python" / "tors" / "documents" / "__init__.pyi"
_SHIM_AIO_STUB = _ROOT / "python" / "tors" / "documents" / "aio.pyi"

# "No default at all", distinct from every legal default value (``None`` is
# a real default; Ellipsis is the pyi spelling of "optional, value not
# pinned"), and from inspect's own ``Parameter.empty`` sentinel: unified
# on both sides of the comparison.
_NO_DEFAULT = object()

# The two spellings of "import the documents surface's types": the payload
# stubs' module name and the shim stubs' (the aio pair's one intentional
# difference, normalized away by _normalized_nodes).
_DOCUMENTS_SURFACE_IMPORTS = {"tors_documents", "tors.documents"}


def _stub_functions(path: Path) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    """The pyi's top-level function defs (sync and async alike), by name."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    defs = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert defs, f"{path}: no top-level defs parsed — the guard is broken"
    return defs


def _annotation(annotation: ast.expr | None) -> str | None:
    """The stub annotation's source text (``None`` = unannotated: a
    typed-surface defect the signature test fails on)."""
    return None if annotation is None else ast.unparse(annotation)


def _stub_params(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[tuple[str, str, Any, str | None]]:
    """The stub function's parameters as ``(name, kind, default,
    annotation)``: kind an inspect ``_ParameterKind`` spelling, default
    ``_NO_DEFAULT`` when absent / Ellipsis when the pyi spells ``= ...`` /
    the ast constant's value otherwise, annotation per :func:`_annotation`.
    Any non-constant default raises: these stubs spell literals and
    ``...`` only, and the guard refuses to guess at anything richer."""
    a = fn.args
    out: list[tuple[str, str, Any, str | None]] = []

    def literal(expr: ast.expr | None, param: str) -> Any:
        if expr is None:
            return _NO_DEFAULT
        assert isinstance(expr, ast.Constant), (
            f"{fn.name}: a non-literal default for {param} ({ast.unparse(expr)}): "
            "the guard compares literal values and `...` only; teach it the shape first"
        )
        return expr.value

    positional = [*a.posonlyargs, *a.args]
    first_defaulted = len(positional) - len(a.defaults)
    for index, arg in enumerate(positional):
        kind = "positional-only" if arg in a.posonlyargs else "positional-or-keyword"
        default = (
            literal(a.defaults[index - first_defaulted], arg.arg)
            if index >= first_defaulted
            else _NO_DEFAULT
        )
        out.append((arg.arg, kind, default, _annotation(arg.annotation)))
    if a.vararg is not None:
        out.append((a.vararg.arg, "var-positional", _NO_DEFAULT, _annotation(a.vararg.annotation)))
    for arg, expr in zip(a.kwonlyargs, a.kw_defaults, strict=True):
        out.append((arg.arg, "keyword-only", literal(expr, arg.arg), _annotation(arg.annotation)))
    if a.kwarg is not None:
        out.append((a.kwarg.arg, "var-keyword", _NO_DEFAULT, _annotation(a.kwarg.annotation)))
    return out


_KINDS = {
    inspect.Parameter.POSITIONAL_ONLY: "positional-only",
    inspect.Parameter.POSITIONAL_OR_KEYWORD: "positional-or-keyword",
    inspect.Parameter.VAR_POSITIONAL: "var-positional",
    inspect.Parameter.KEYWORD_ONLY: "keyword-only",
    inspect.Parameter.VAR_KEYWORD: "var-keyword",
}


def _live_signature(
    fn: Callable[..., Any],
) -> tuple[list[tuple[str, str, Any, str | None]], str | None]:
    """The live function's parameters and return in the stub's comparison
    shape, via ``inspect.signature`` (``Parameter.empty`` normalized to
    ``_NO_DEFAULT``/``None``; the annotations arrive as source text because
    the payload's wrappers evaluate them lazily; and the aio wrappers'
    ``wraps`` chain resolves to the typed sync signatures)."""
    sig = inspect.signature(fn)
    params: list[tuple[str, str, Any, str | None]] = []
    for param in sig.parameters.values():
        default = _NO_DEFAULT if param.default is inspect.Parameter.empty else param.default
        annotation = None if param.annotation is inspect.Parameter.empty else param.annotation
        params.append((param.name, _KINDS[param.kind], default, annotation))
    returns = None if sig.return_annotation is inspect.Signature.empty else sig.return_annotation
    return params, returns


def _default_agrees(stub_default: Any, live_default: Any) -> bool:
    """The pyi default semantics: absent must match absent; ``...`` asserts
    only that a default exists (the value is the payload's own machinery,
    deliberately unpinned by the stub); a spelled literal is pinned by
    value."""
    if stub_default is _NO_DEFAULT or live_default is _NO_DEFAULT:
        return stub_default is live_default
    if stub_default is ...:
        return True
    return stub_default == live_default


def _normalized_nodes(path: Path) -> list[str]:
    """The stub's top-level nodes as comparable dumps, modulo the deltas the
    mirror doctrine documents (see the module docstring): the module
    docstring and the ``from __future__`` import drop entirely; an import
    of the documents surface is canonicalized to the imported names alone;
    the ``__version__`` declaration keeps its target and annotation (both
    sides declare the same shape) but drops its docstring (the two sides
    carry deliberately different nuance text). Everything else dumps
    verbatim (inner docstrings included) so wording drift anywhere else
    in the mirror fails."""
    out: list[str] = []
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            continue  # the module docstring: each stub's own header
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            continue
        if (
            isinstance(node, ast.ImportFrom)
            and node.module in _DOCUMENTS_SURFACE_IMPORTS
            and node.level == 0
        ):
            out.append(f"documents-surface-import:{sorted(alias.name for alias in node.names)}")
            continue
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "__version__"
        ):
            out.append(f"__version__:{ast.unparse(node.annotation)}")
            continue
        out.append(ast.dump(node))
    return out


# --- the payload stubs vs the live surface ---------------------------------------


@pytest.mark.parametrize(
    ("stub", "exported"),
    [
        (_PAYLOAD_STUB, tors_documents.__all__),
        (_PAYLOAD_AIO_STUB, payload_aio.__all__),
    ],
    ids=["package", "aio"],
)
def test_the_payload_stubs_name_exactly_the_exported_surface(
    stub: Path, exported: list[str]
) -> None:
    """The runtime ``__all__`` is the truth; the stub must carry exactly
    that set as top-level defs, classes, and declarations: no missing
    entries (a new export that ships untyped), no stale ones (a stub for a
    name that no longer exists): the name-set pin the base wheel's guard
    runs, on both of this layer's stubs."""
    stubbed: set[str] = set()
    for node in ast.parse(stub.read_text(encoding="utf-8")).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            stubbed.add(node.name)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            stubbed.add(node.target.id)
    assert stubbed == set(exported), (
        f"{stub} drifted from the exported surface: missing from the stub: "
        f"{sorted(set(exported) - stubbed)}; stale in the stub: "
        f"{sorted(stubbed - set(exported))}"
    )


def test_the_payload_stub_enums_carry_the_live_members() -> None:
    """The str enums are the accepted-string vocabulary: every stub enum's
    members (names and values, in declaration order) must be the live
    enum's: a member drift here is wrong types at every call site that
    spells the string."""
    tree = ast.parse(_PAYLOAD_STUB.read_text(encoding="utf-8"))
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        live = getattr(tors_documents, node.name, None)
        if not (isinstance(live, type) and issubclass(live, Enum)):
            continue  # PdfClassification/NeedsOcrError: not enums (the name-set pin covers them)
        stub_members = [
            (stmt.targets[0].id, stmt.value.value)
            for stmt in node.body
            if isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and isinstance(stmt.value, ast.Constant)
        ]
        assert stub_members == [(member.name, member.value) for member in live], (
            f"{node.name}: the stub's enum members drifted from the live enum"
        )


def _stub_classes(path: Path) -> dict[str, ast.ClassDef]:
    """The pyi's top-level class defs, by name."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}


def _assert_stub_signature_matches_live(
    qualname: str,
    stub_fn: ast.FunctionDef | ast.AsyncFunctionDef,
    live_fn: Callable[..., Any],
) -> None:
    """Assert parameter names/kinds/defaults/annotations, return annotation,
    and coroutine-ness agree between a stub def and its live Python callable."""
    stub_params = _stub_params(stub_fn)
    live_params, live_return = _live_signature(live_fn)
    assert [p[:2] for p in stub_params] == [p[:2] for p in live_params], (
        f"{qualname}: the stub's parameters (names in order, kinds) drifted from "
        f"the live function: stub {[p[:2] for p in stub_params]} vs live "
        f"{[p[:2] for p in live_params]}"
    )
    for stub_p, live_p in zip(stub_params, live_params, strict=True):
        assert _default_agrees(stub_p[2], live_p[2]), (
            f"{qualname}: default for {stub_p[0]} drifted: stub {stub_p[2]!r} vs live {live_p[2]!r}"
        )
        assert stub_p[3] == live_p[3], (
            f"{qualname}: annotation for {stub_p[0]} drifted: stub {stub_p[3]!r} "
            f"vs live {live_p[3]!r}"
        )
    assert _annotation(stub_fn.returns) == live_return, (
        f"{qualname}: return annotation drifted: stub {_annotation(stub_fn.returns)!r} "
        f"vs live {live_return!r}"
    )
    stub_async = isinstance(stub_fn, ast.AsyncFunctionDef)
    live_async = inspect.iscoroutinefunction(live_fn)
    assert stub_async == live_async, (
        f"{qualname}: coroutine-ness drifted: stub async={stub_async} vs live async={live_async}"
    )


def _stub_member_kind(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Classify a stub class method/property by its decorator."""
    decorators = [ast.unparse(dec) for dec in node.decorator_list]
    if "staticmethod" in decorators:
        return "staticmethod"
    if "classmethod" in decorators:
        return "classmethod"
    if "property" in decorators:
        return "property"
    assert not decorators, f"{node.name}: unsupported stub decorators {decorators!r}"
    return "method"


@pytest.mark.parametrize(
    ("stub", "module"),
    [(_PAYLOAD_STUB, tors_documents), (_PAYLOAD_AIO_STUB, payload_aio)],
    ids=["package", "aio"],
)
def test_every_payload_stub_signature_matches_the_live_typed_function(
    stub: Path, module: ModuleType
) -> None:
    """The full-signature pin: for every function in the payload stub, the
    stub's parameter names in order and kinds, its defaults (by existence
    where the pyi spells ``...``, by value where it spells a literal), and
    its parameter and return annotations must equal the live function's
    ``inspect.signature``: the aio lane included (the live aio wrappers
    are ``wraps`` of the typed sync functions, so their signatures are the
    typed surface's). A drift on any axis fails naming the function and
    the axis."""
    for name, stub_fn in _stub_functions(stub).items():
        live_fn = getattr(module, name, None)
        assert live_fn is not None, f"{name}: stubbed but absent from the live {module.__name__}"
        _assert_stub_signature_matches_live(name, stub_fn, live_fn)


@pytest.mark.parametrize(
    ("stub", "module", "class_name"),
    [
        (_PAYLOAD_STUB, tors_documents, "PdfDocument"),
        (_PAYLOAD_AIO_STUB, payload_aio, "AsyncPdfDocument"),
    ],
    ids=["PdfDocument", "AsyncPdfDocument"],
)
def test_every_stubbed_python_class_matches_its_live_methods_and_properties(
    stub: Path, module: ModuleType, class_name: str
) -> None:
    """Pure-Python wrapper classes in the payload stubs must match their live
    methods, properties, descriptors, coroutine-ness, and annotations on every
    axis, and no public non-dunder attribute on the live class may be missing
    from the stub."""
    stub_cls = _stub_classes(stub)[class_name]
    live_cls = getattr(module, class_name)

    stub_members: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {
        stmt.name: stmt
        for stmt in stub_cls.body
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert stub_members, f"{class_name}: no stubbed members parsed"

    live_public = {
        name for name in live_cls.__dict__ if not name.startswith("_")
    }
    stub_public = {name for name in stub_members if not name.startswith("_")}
    assert stub_public == live_public, (
        f"{class_name}: public class surface drifted from stub: "
        f"missing from stub {sorted(live_public - stub_public)}; "
        f"stale in stub {sorted(stub_public - live_public)}"
    )

    for name, stub_fn in stub_members.items():
        qualname = f"{class_name}.{name}"
        assert name in live_cls.__dict__, (
            f"{qualname}: stubbed but absent from live {class_name}.__dict__"
        )
        raw = live_cls.__dict__[name]
        expected_kind = _stub_member_kind(stub_fn)
        if expected_kind == "staticmethod":
            assert isinstance(raw, staticmethod), (
                f"{qualname}: expected staticmethod, got {type(raw)!r}"
            )
            live_fn = raw.__func__
        elif expected_kind == "classmethod":
            assert isinstance(raw, classmethod), (
                f"{qualname}: expected classmethod, got {type(raw)!r}"
            )
            live_fn = raw.__func__
        elif expected_kind == "property":
            assert isinstance(raw, property), f"{qualname}: expected property, got {type(raw)!r}"
            assert raw.fget is not None, f"{qualname}: property has no getter"
            live_fn = raw.fget
        else:
            assert inspect.isfunction(raw), f"{qualname}: expected plain method, got {type(raw)!r}"
            live_fn = raw
        _assert_stub_signature_matches_live(qualname, stub_fn, live_fn)


# --- the shim stubs vs the payload stubs (the mirror) ----------------------------


@pytest.mark.parametrize(
    ("payload_stub", "shim_stub"),
    [(_PAYLOAD_STUB, _SHIM_STUB), (_PAYLOAD_AIO_STUB, _SHIM_AIO_STUB)],
    ids=["package", "aio"],
)
def test_the_shim_stubs_mirror_the_payload_stubs_modulo_the_documented_deltas(
    payload_stub: Path, shim_stub: Path
) -> None:
    """The standalone-mirror doctrine (the shim stub's own header): the
    shim stub is the payload stub's twin, compared node-for-node:
    signature, enum, class, and docstring drift between the two fails
    loudly instead of shipping a base-only stub that documents a different
    API than the payload's. A new delta must be taught to
    :func:`_normalized_nodes` deliberately, never absorbed silently."""
    payload_nodes = _normalized_nodes(payload_stub)
    shim_nodes = _normalized_nodes(shim_stub)
    assert len(payload_nodes) == len(shim_nodes), (
        f"{shim_stub}: the stub pair carries different top-level node counts "
        f"({len(payload_nodes)} vs {len(shim_nodes)})"
    )
    for index, (payload_node, shim_node) in enumerate(zip(payload_nodes, shim_nodes, strict=True)):
        assert payload_node == shim_node, (
            f"{shim_stub}: node {index} diverged from the payload stub "
            f"(payload {payload_node[:200]} vs shim {shim_node[:200]})"
        )


def test_sniff_appears_in_both_package_and_both_aio_stubs() -> None:
    """``sniff`` is part of the surface on both lanes: both package stubs
    declare it, and both aio stubs carry its awaitable twin, because a
    ``sniff(path=...)`` call opens a file and seeks through a container's
    metadata exactly like every other wrapped entry. The runtime side of the
    same rule is pinned by the engines suite's aio gate."""
    for stub in (_PAYLOAD_STUB, _SHIM_STUB, _PAYLOAD_AIO_STUB, _SHIM_AIO_STUB):
        assert "sniff" in _stub_functions(stub), f"{stub}: sniff missing"


# The aio module carries the sync functions' awaitable twins plus the
# async-only handle surface: the class itself and the open_pdf context
# manager (a context manager is not a coroutine function).
_ASYNC_ONLY_AIO_SURFACE = {"AsyncPdfDocument", "open_pdf"}


def test_every_sync_function_has_an_aio_twin() -> None:
    """Derive the required async surface directly from the live sync
    exports rather than trusting ``aio.__all__`` to stay in sync by hand:
    every public function in ``tors_documents.__all__`` must appear as a
    coroutine twin in both ``tors_documents.aio.__all__`` and
    ``tors.documents.aio.__all__``, alongside the async-only handle
    surface's two names."""
    from tors.documents import aio as shim_aio

    sync_functions = {
        name
        for name in tors_documents.__all__
        if inspect.isfunction(getattr(tors_documents, name))
    }
    assert sync_functions, "expected live sync functions on tors_documents"
    expected_aio = sync_functions | _ASYNC_ONLY_AIO_SURFACE
    assert set(payload_aio.__all__) == expected_aio, (
        f"tors_documents.aio.__all__ drifted from the expected async surface: "
        f"missing {sorted(expected_aio - set(payload_aio.__all__))}; "
        f"extra {sorted(set(payload_aio.__all__) - expected_aio)}"
    )
    assert set(shim_aio.__all__) == expected_aio, (
        f"tors.documents.aio.__all__ drifted from the expected async surface: "
        f"missing {sorted(expected_aio - set(shim_aio.__all__))}; "
        f"extra {sorted(set(shim_aio.__all__) - expected_aio)}"
    )
    for mod in (payload_aio, shim_aio):
        for name in sync_functions:
            assert inspect.iscoroutinefunction(getattr(mod, name)), (
                f"{mod.__name__}.{name} must be an async coroutine function"
            )
        assert inspect.isclass(mod.AsyncPdfDocument), (
            f"{mod.__name__}.AsyncPdfDocument must be a class"
        )
        assert callable(mod.open_pdf), (
            f"{mod.__name__}.open_pdf must be the async context manager"
        )


# --- the PageGeometry getter pin --------------------------------------------------


def _stub_class(path: Path, name: str) -> ast.ClassDef:
    """A named class def from a package stub."""
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{path}: no {name} class — the stub is broken")


def test_the_payload_classes_report_the_family_module() -> None:
    """Every type the native module exposes reports the extension module's
    family (`__module__ == '_tors_documents'`, matching NeedsOcrError),
    never pyo3's default `builtins`."""
    from tors_documents import _tors_documents as native

    exposed = {
        name: obj for name, obj in vars(native).items() if isinstance(obj, type)
    }
    assert exposed, "the native module exposes payload types"
    for name, cls in exposed.items():
        assert cls.__module__ == "_tors_documents", (name, cls.__module__)
    # the exception the family is named after agrees
    assert native.NeedsOcrError.__module__ == "_tors_documents"


def test_page_layout_classes_carry_exactly_the_d6_field_lists() -> None:
    """D6's field bar over the six layout classes, stub side: each class
    declares EXACTLY the §5/D6 field list as read-only properties (no
    setters, no writable attributes) in BOTH package stubs, and the live
    classes agree. (The runtime getter pin's stub half — the field bar is
    the frozen-shape contract: a drift here is a breaking shape change to
    a content-hashed downstream.)"""
    field_lists = {
        "PageLayout": [
            "page_index",
            "format",
            "geometry",
            "spans",
            "lines",
            "images",
            "columns",
            "visual_order",
        ],
        "ColumnLayout": [
            "column_count",
            "gutter",
            "left_line_count",
            "right_line_count",
            "vertical_overlap_ratio",
            "crossing_ratio",
        ],
        "TextSpan": [
            "text",
            "bbox",
            "font_size",
            "font_name",
            "is_bold",
            "is_italic",
            "rotation_degrees",
            "is_artifact",
        ],
        "TextLine": ["text", "bbox", "words"],
        "Word": ["text", "bbox"],
        "ImageBox": ["bbox", "width_px", "height_px", "rotation_degrees", "paint_order"],
        "PageTables": ["page_index", "format", "geometry", "tables", "tables_refused"],
        "Table": ["rows", "has_header", "col_count", "bbox"],
        "Row": ["cells", "is_header"],
        "Cell": ["text", "bbox", "colspan", "rowspan"],
    }
    live_classes = {
        "PageLayout": PageLayout,
        "ColumnLayout": ColumnLayout,
        "TextSpan": TextSpan,
        "TextLine": TextLine,
        "Word": Word,
        "ImageBox": ImageBox,
        "PageTables": PageTables,
        "Table": Table,
        "Row": Row,
        "Cell": Cell,
    }
    for stub in (_PAYLOAD_STUB, _SHIM_STUB):
        for name, fields in field_lists.items():
            node = _stub_class(stub, name)
            properties: set[str] = set()
            assignments: list[str] = []
            setters: set[str] = set()
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    decorators = stmt.decorator_list
                    if any(
                        isinstance(dec, ast.Attribute) and dec.attr == "setter"
                        for dec in decorators
                    ):
                        setters.add(stmt.name)
                    elif any(
                        isinstance(dec, ast.Name) and dec.id == "property" for dec in decorators
                    ):
                        properties.add(stmt.name)
                elif isinstance(stmt, ast.AnnAssign):
                    assignments.append(stmt.target.id)
            assert properties == set(fields), f"{stub}: {name} property set drifted: {properties}"
            assert not setters, f"{stub}: {name} grew a setter: {setters}"
            assert not assignments, f"{stub}: {name} has a writable attribute: {assignments}"
    # the live classes agree (the same public names each class exposes)
    for name, fields in field_lists.items():
        live = {n for n in vars(live_classes[name]) if not n.startswith("_")}
        assert live == set(fields), f"{name}: the live getter set drifted: {live}"
    # ColumnLayout has no constructor, so its read-only half needs a page that
    # really carries column evidence (the two-column fixture)
    from documents import generate_pdf_layout_columns

    columns = page_layout(data=generate_pdf_layout_columns())[0].columns
    assert isinstance(columns, ColumnLayout)
    for field in field_lists["ColumnLayout"]:
        getattr(columns, field)
        with pytest.raises(AttributeError):
            setattr(columns, field, None)


def test_page_geometry_getters_are_exactly_the_four_read_only_fields() -> None:
    """The pyclass getter pin (§10's 'every-enum-position test for the
    pyclass getter list', plus T10's rotation domain): the package stubs
    declare EXACTLY {width_pt, height_pt, rotation, crop} as read-only
    properties (no setters, no writable attributes — the native pyclass
    exposes getters only), the live class agrees (the same four public
    names, each readable, each refusing assignment), and rotation stays
    inside {0, 90, 180, 270} across the fixture sweep — every
    engines-corpus kind plus the rotation fixtures, covering each of the
    four positions (a non-right-angle /Rotate reporting 0 included)."""
    from documents import ENGINES_CORPUS, generate_pdf_crop, generate_pdf_rotate

    getters = {"width_pt", "height_pt", "rotation", "crop"}
    for stub in (_PAYLOAD_STUB, _SHIM_STUB):
        node = _stub_class(stub, "PageGeometry")
        properties: set[str] = set()
        assignments: list[str] = []
        setters: set[str] = set()
        for stmt in node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decorators = stmt.decorator_list
                if any(
                    isinstance(dec, ast.Attribute) and dec.attr == "setter"
                    for dec in decorators
                ):
                    setters.add(stmt.name)
                elif any(
                    isinstance(dec, ast.Name) and dec.id == "property" for dec in decorators
                ):
                    properties.add(stmt.name)
            elif isinstance(stmt, ast.AnnAssign):
                assignments.append(stmt.target.id)
        assert properties == getters, f"{stub}: property set drifted: {properties}"
        assert not setters, f"{stub}: a getter grew a setter: {setters}"
        assert not assignments, f"{stub}: a writable attribute appeared: {assignments}"

    # the live class: exactly the four public names, each readable and
    # each refusing assignment (a pyclass getter with no setter)
    (entry,) = page_geometry(data=generate_pdf_crop())
    live = {name for name in type(entry).__dict__ if not name.startswith("_")}
    assert live == getters, f"the live getter set drifted: {live}"
    for name in getters:
        getattr(entry, name)  # readable
        with pytest.raises(AttributeError):
            setattr(entry, name, None)

    # the rotation domain, across the fixture sweep: the whole engines
    # corpus (every office entry is 0; the PDFs' pages are 0) plus the
    # rotation fixtures for each remaining position
    domain = {0, 90, 180, 270}
    seen: set[int] = set()
    for kind in sorted(ENGINES_CORPUS):
        entries = page_geometry(data=ENGINES_CORPUS[kind])
        for geometry in entries:
            if geometry is not None:
                assert geometry.rotation in domain, kind
                seen.add(geometry.rotation)
    for angle in (0, 90, 180, 270):
        (rotated,) = page_geometry(data=generate_pdf_rotate(angle))
        assert rotated.rotation == angle, f"a right-angle /Rotate {angle}"
        seen.add(angle)
    (askew,) = page_geometry(data=generate_pdf_rotate(45))
    assert askew.rotation == 0, "a non-right-angle /Rotate reports 0"
    assert seen == domain, f"the sweep must reach every position: {seen}"


def test_document_structure_classes_carry_exactly_the_field_lists() -> None:
    """The structure payload's frozen-shape contract, stub side (the
    PageTables getter pin's pattern): each payload class declares EXACTLY
    its field list as read-only properties in BOTH package stubs, and the
    live classes agree — live representatives for every payload family,
    including the msg person and attachment, plus the one-of payload
    narrowing (``isinstance(report.payload, ...)``) included. The renamed
    getters (``ref``/``type`` on XlsxCell) are the fields the Python
    surface spells, not the Rust field names."""
    field_lists = {
        "DocumentStructure": ["format", "payload"],
        "DocxStructure": [
            "blocks",
            "sections",
            "section_breaks",
            "footnotes",
            "endnotes",
            "comments",
            "unreadable_parts",
            "entries_truncated",
            "text_truncated",
            "has_macros",
        ],
        "DocxBlock": [
            "index",
            "section",
            "kind",
            "text",
            "level",
            "outline_level",
            "style_id",
            "num_id",
            "ilvl",
            "list_format",
            "start_number",
            "table",
            "links",
            "images",
        ],
        "DocxTable": ["rows", "cols", "col_widths_twips", "cells", "caption"],
        "DocxCell": ["row", "col", "text", "row_span", "col_span"],
        "DocxLink": ["text", "href", "anchor", "fragment", "tooltip"],
        "DocxImage": [
            "relationship_id",
            "file_ext",
            "description",
            "width_pt",
            "height_pt",
            "inline",
            "decorative",
        ],
        "PptxStructure": [
            "slides",
            "has_macros",
            "unreadable_parts",
            "entries_truncated",
            "text_truncated",
        ],
        "PptxSlide": ["index", "name", "hidden", "shapes", "notes", "comments", "damage"],
        "PptxShape": [
            "index",
            "parent",
            "id",
            "kind",
            "name",
            "paragraphs",
            "alt_text",
            "placeholder",
            "placeholder_index",
            "table",
            "image",
            "link",
        ],
        "PptxParagraph": [
            "kind",
            "level",
            "text",
            "list_format",
            "start_number",
            "marker",
            "links",
        ],
        "PptxTable": ["rows", "cols", "first_row_header", "last_row_header", "cells"],
        "PptxCell": [
            "row",
            "col",
            "text",
            "row_span",
            "col_span",
            "h_merge",
            "v_merge",
            "links",
        ],
        "PptxLink": ["text", "href", "anchor", "tooltip"],
        "PptxImage": ["relationship_id", "file_ext", "link_target"],
        "PptxComment": ["author", "text"],
        "OdtStructure": [
            "blocks",
            "footnotes",
            "endnotes",
            "comments",
            "unreadable_parts",
            "entries_truncated",
            "text_truncated",
        ],
        "OdsStructure": [
            "sheets",
            "unreadable_parts",
            "entries_truncated",
            "text_truncated",
        ],
        "OdpStructure": [
            "slides",
            "unreadable_parts",
            "entries_truncated",
            "text_truncated",
        ],
        "OdpSlide": ["index", "name", "blocks", "notes", "comments"],
        "OdfBlock": ["kind", "text", "level", "style_name", "table", "links", "images"],
        "OdfTable": ["name", "rows", "cols", "header_rows", "cells"],
        "OdfCell": [
            "row",
            "col",
            "value",
            "text",
            "formula",
            "row_span",
            "col_span",
            "covered",
            "value_truncated",
            "formula_truncated",
        ],
        "OdfLink": ["text", "href", "title"],
        "OdfImage": ["href", "name", "alt_text"],
        "XlsxStructure": [
            "sheets",
            "chartsheets",
            "defined_names",
            "date1904",
            "unreadable_sheets",
            "unreadable_parts",
            "entries_truncated",
            "text_truncated",
            "number_format_omitted",
        ],
        "XlsxSheet": [
            "name",
            "state",
            "used_range",
            "declared_dimension",
            "max_row",
            "max_col",
            "cells",
            "merged_cells",
            "hyperlinks",
            "comments",
            "formulas_dropped",
            "comments_truncated",
            "damage",
        ],
        "XlsxCell": [
            "ref",
            "row",
            "col",
            "type",
            "value",
            "formula",
            "has_cached_value",
            "raw_serial",
            "number_format_id",
            "number_format",
            "value_truncated",
            "formula_truncated",
        ],
        "XlsxDefinedName": [
            "name",
            "value",
            "local_sheet_id",
            "local_sheet_name",
            "hidden",
            "text_truncated",
        ],
        "XlsxHyperlink": ["cell_ref", "href", "anchor", "tooltip", "text_truncated"],
        "XlsxComment": ["cell_ref", "author", "text", "text_truncated"],
        "HtmlStructure": ["nodes", "entries_truncated"],
        "HtmlNode": [
            "id",
            "parent",
            "children",
            "attributes",
            "kind",
            "text",
            "level",
            "ordered",
            "language",
            "label",
            "src",
            "alt",
            "grid",
            "annotations",
        ],
        "HtmlGrid": ["rows", "cols", "cells"],
        "HtmlGridCell": ["content", "row", "col", "row_span", "col_span", "is_header"],
        "HtmlAnnotation": ["kind", "start", "end", "url", "title"],
        "MsgStructure": [
            "sender",
            "to",
            "cc",
            "bcc",
            "subject",
            "message_class",
            "sent_at",
            "received_at",
            "message_id",
            "in_reply_to",
            "body_format",
            "body_text",
            "body_html",
            "has_rtf",
            "attachments",
            "unreadable_parts",
            "entries_truncated",
        ],
        "MsgPerson": ["name", "address", "address_type"],
        "MsgAttachment": [
            "index",
            "filename",
            "mime_type",
            "content_id",
            "size_bytes",
            "method",
            "is_inline",
        ],
    }
    for stub in (_PAYLOAD_STUB, _SHIM_STUB):
        for name, fields in field_lists.items():
            node = _stub_class(stub, name)
            properties: set[str] = set()
            setters: set[str] = set()
            assignments: list[str] = []
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    decorators = stmt.decorator_list
                    if any(
                        isinstance(dec, ast.Attribute) and dec.attr == "setter"
                        for dec in decorators
                    ):
                        setters.add(stmt.name)
                    elif any(
                        isinstance(dec, ast.Name) and dec.id == "property" for dec in decorators
                    ):
                        properties.add(stmt.name)
                elif isinstance(stmt, ast.AnnAssign):
                    assignments.append(stmt.target.id)
            assert properties == set(fields), f"{stub}: {name} property set drifted: {properties}"
            assert not setters, f"{stub}: {name} grew a setter: {setters}"
            assert not assignments, f"{stub}: {name} has a writable attribute: {assignments}"
    # the live classes agree (the renamed getters are the Python names):
    # one live representative per payload family, resolved through a live
    # report — the docx block, the xlsx sheet, the html node. The
    # deeper-nested entries (DocxTable, DocxCell, XlsxCell, HtmlGrid, …)
    # are the stub-side pin's weight: their field lists above are held in
    # BOTH package stubs, and each family representative pins the live
    # getter mechanics the nested classes share.
    from documents import (
        generate_docx_structure,
        generate_html_structure,
        generate_msg_structure,
        generate_odp_structure,
        generate_ods_structure,
        generate_odt_structure,
        generate_pptx_structure,
        generate_xlsx_shared_text,
        generate_xlsx_structure,
    )

    docx = document_structure(data=generate_docx_structure()).payload
    xlsx = document_structure(data=generate_xlsx_structure()).payload
    xlsx_with_comment = document_structure(data=generate_xlsx_shared_text("hi", 1)).payload
    html = document_structure(data=generate_html_structure()).payload
    msg = document_structure(data=generate_msg_structure()).payload
    pptx = document_structure(data=generate_pptx_structure()).payload
    odt = document_structure(data=generate_odt_structure()).payload
    ods = document_structure(data=generate_ods_structure()).payload
    odp = document_structure(data=generate_odp_structure()).payload
    assert isinstance(msg, MsgStructure), "the .msg fixture serves the msg payload"
    assert isinstance(pptx, PptxStructure), "the pptx fixture serves the pptx payload"
    assert isinstance(odt, OdtStructure), "the odt fixture serves the odt payload"
    assert isinstance(ods, OdsStructure), "the ods fixture serves the ods payload"
    assert isinstance(odp, OdpStructure), "the odp fixture serves the odp payload"
    live_classes = {
        "DocumentStructure": DocumentStructure,
        "DocxStructure": DocxStructure,
        "XlsxStructure": XlsxStructure,
        "PptxStructure": PptxStructure,
        "HtmlStructure": HtmlStructure,
        "DocxBlock": type(docx.blocks[0]),
        "XlsxSheet": type(xlsx.sheets[0]),
        "XlsxCell": type(xlsx.sheets[0].cells[0]),
        "XlsxDefinedName": type(xlsx.defined_names[0]),
        "XlsxHyperlink": type(xlsx.sheets[0].hyperlinks[0]),
        "XlsxComment": type(xlsx_with_comment.sheets[0].comments[0]),
        "HtmlNode": type(html.nodes[0]),
        "MsgStructure": MsgStructure,
        "MsgPerson": type(msg.sender),
        "MsgAttachment": type(msg.attachments[0]),
        "PptxSlide": type(pptx.slides[0]),
        "PptxShape": type(pptx.slides[0].shapes[0]),
        "PptxParagraph": type(pptx.slides[0].shapes[0].paragraphs[0]),
        "PptxComment": type(pptx.slides[0].comments[0]),
        "PptxTable": type(pptx.slides[0].shapes[4].table),
        "PptxCell": type(pptx.slides[0].shapes[4].table.cells[0]),
        "PptxLink": type(pptx.slides[0].shapes[1].paragraphs[2].links[0]),
        "PptxImage": type(pptx.slides[0].shapes[3].image),
        "OdtStructure": OdtStructure,
        "OdsStructure": OdsStructure,
        "OdpStructure": OdpStructure,
        "OdpSlide": type(odp.slides[0]),
        "OdfBlock": type(odt.blocks[0]),
        "OdfTable": type(ods.sheets[0]),
        "OdfCell": type(ods.sheets[0].cells[0]),
        "OdfLink": type(next(block.links[0] for block in odt.blocks if block.links)),
        "OdfImage": type(next(block.images[0] for block in odt.blocks if block.images)),
    }
    for name, fields in field_lists.items():
        live_class = live_classes.get(name)
        if live_class is None:
            # the deeper-nested entries: the stub-side pin above carries
            # them (see the comment block)
            continue
        live = {n for n in vars(live_class) if not n.startswith("_")}
        assert live == set(fields), f"{name}: the live getter set drifted: {live}"

    # The new msg classes' stubs and getter sets are only half the
    # read-only contract: every live property must reject assignment too.
    msg_instances = (msg, msg.sender, msg.attachments[0])
    for instance in msg_instances:
        assert instance is not None
        for field in field_lists[type(instance).__name__]:
            with pytest.raises(AttributeError):
                setattr(instance, field, None)


def test_pdf_classification_and_page_classification_carry_read_only_fields() -> None:
    """``PdfClassification`` and ``PageClassification`` declare exact read-only
    property sets in both package stubs and match the live classes (rejecting
    attribute assignment)."""
    from documents import generate_pdf_mixed

    field_lists = {
        "PdfClassification": [
            "page_count",
            "page_kinds",
            "pages_needing_ocr",
            "has_text",
            "image_only",
            "pages",
        ],
        "PageClassification": [
            "page_index",
            "kind",
            "reason",
            "text_char_count",
            "text_area_ratio",
            "image_area_ratio",
            "invisible_text_ratio",
            "garbled_ratio",
            "vector_path_count",
            "fragmented_word_ratio",
            "consecutive_repeat_ratio",
            "mean_word_length",
            "run_together_ratio",
            "columns",
        ],
    }
    for stub in (_PAYLOAD_STUB, _SHIM_STUB):
        for name, fields in field_lists.items():
            node = _stub_class(stub, name)
            properties: set[str] = set()
            setters: set[str] = set()
            assignments: list[str] = []
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    decorators = stmt.decorator_list
                    if any(
                        isinstance(dec, ast.Attribute) and dec.attr == "setter"
                        for dec in decorators
                    ):
                        setters.add(stmt.name)
                    elif any(
                        isinstance(dec, ast.Name) and dec.id == "property" for dec in decorators
                    ):
                        properties.add(stmt.name)
                elif isinstance(stmt, ast.AnnAssign):
                    assignments.append(stmt.target.id)
            assert properties == set(fields), f"{stub}: {name} property set drifted: {properties}"
            assert not setters, f"{stub}: {name} grew a setter: {setters}"
            assert not assignments, f"{stub}: {name} has a writable attribute: {assignments}"

    cls = pdf_classify(data=generate_pdf_mixed())
    assert isinstance(cls, PdfClassification)
    assert len(cls.pages) == cls.page_count
    page = cls.pages[0]
    assert isinstance(page, PageClassification)

    live_pdf_cls = {n for n in vars(PdfClassification) if not n.startswith("_")}
    assert live_pdf_cls == set(field_lists["PdfClassification"])
    live_page_cls = {n for n in vars(PageClassification) if not n.startswith("_")}
    assert live_page_cls == set(field_lists["PageClassification"])

    for field in field_lists["PdfClassification"]:
        getattr(cls, field)
        with pytest.raises(AttributeError):
            setattr(cls, field, None)
    for field in field_lists["PageClassification"]:
        getattr(page, field)
        with pytest.raises(AttributeError):
            setattr(page, field, None)


def test_page_furniture_classes_carry_read_only_fields_and_methods() -> None:
    """``PageFurniture``, ``FurniturePattern``, and ``FurnitureLine`` declare
    exact read-only property sets (no setters or writable attributes) plus
    ``PageFurniture``'s ``page_lines`` and ``strip`` methods in both package
    stubs, and match the live classes."""
    property_lists = {
        "FurniturePattern": [
            "band",
            "slot",
            "fingerprint",
            "template",
            "sample",
            "pages",
            "coverage",
            "parity",
            "evidence",
        ],
        "FurnitureLine": [
            "page_index",
            "line_index",
            "band",
            "start",
            "end",
            "pattern_index",
        ],
        "PageFurniture": [
            "page_count",
            "non_empty_page_count",
            "patterns",
            "lines",
        ],
    }
    method_lists = {
        "FurniturePattern": [],
        "FurnitureLine": [],
        "PageFurniture": ["page_lines", "strip"],
    }
    live_classes = {
        "FurniturePattern": FurniturePattern,
        "FurnitureLine": FurnitureLine,
        "PageFurniture": PageFurniture,
    }
    for stub in (_PAYLOAD_STUB, _SHIM_STUB):
        for name, fields in property_lists.items():
            node = _stub_class(stub, name)
            properties: set[str] = set()
            methods: set[str] = set()
            setters: set[str] = set()
            assignments: list[str] = []
            for stmt in node.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    decorators = stmt.decorator_list
                    if any(
                        isinstance(dec, ast.Attribute) and dec.attr == "setter"
                        for dec in decorators
                    ):
                        setters.add(stmt.name)
                    elif any(
                        isinstance(dec, ast.Name) and dec.id == "property" for dec in decorators
                    ):
                        properties.add(stmt.name)
                    elif not stmt.name.startswith("_"):
                        methods.add(stmt.name)
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    assignments.append(stmt.target.id)
            assert properties == set(fields), f"{stub}: {name} property set drifted: {properties}"
            assert methods == set(method_lists[name]), (
                f"{stub}: {name} method set drifted: {methods}"
            )
            assert not setters, f"{stub}: {name} grew a setter: {setters}"
            assert not assignments, f"{stub}: {name} has a writable attribute: {assignments}"

    for name, cls in live_classes.items():
        live_public = {n for n in vars(cls) if not n.startswith("_")}
        expected_public = set(property_lists[name]) | set(method_lists[name])
        assert live_public == expected_public, f"{name}: live class surface drifted: {live_public}"

    report = detect_page_furniture(
        [
            "Running Header\nBody alpha\nPage 1\n",
            "Running Header\nBody bravo\nPage 2\n",
            "Running Header\nBody charlie\nPage 3\n",
        ]
    )
    pattern = report.patterns[0]
    line = report.lines[0]
    for instance in (report, pattern, line):
        for field in property_lists[type(instance).__name__]:
            getattr(instance, field)
            with pytest.raises(AttributeError):
                setattr(instance, field, None)
