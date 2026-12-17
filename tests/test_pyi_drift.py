"""The ``__init__.pyi`` drift guard: every name ``tors.__all__`` exports (and
no others) must appear in ``python/tors/__init__.pyi`` — functions and
classes as a ``def``, published constants as an annotated constant entry
(``CHARSET_B62: str`` and kin), never both under one name — and each stub
``def``'s full signature (argument names in order, keyword-only markers,
defaults, and per-parameter/return annotations) must match the live
function.

The stub is the typed surface: a function added to the extension and
re-exported by ``python/tors/__init__.py`` without a stub entry silently ships
untyped; a stale stub entry keeps advertising a function that no longer
exists; and a stub whose signature drifted (a keyword argument added to the
extension but not the stub, a default changed on one side, a parameter that
became keyword-only) ships wrong types; callers' type checkers validate
against the lie. The name-set pin alone (the original guard) catches only the
first two; this module's signature pin catches the third by diffing each stub
``def`` against the live function via ``inspect``.

An overloaded function is several same-named stub ``def``s for one live
callable. The first overload is the one that has to spell the runtime
signature in full (names, kinds, and defaults); every later one may narrow a
parameter by giving it a ``Literal`` type, and only then may it drop that
parameter's runtime default (``decode_auto``'s
``return_encoding: Literal[True]`` is the shape: passing it is what selects
the tuple return). A narrowing overload with a drifted parameter, a changed
default, or a dropped default whose ``Literal`` does not exclude it fails
here.

What ``inspect`` can and cannot see (pyo3's ``text_signature`` carries
names, kinds, and defaults (the pyo3 ``#[pyfunction(signature = ...)]``
declarations in ``src/lib.rs``), but not annotations): names, keyword-only
markers, and defaults are diffed against the live function directly;
annotations (parameters and return) are pinned structurally (every parameter
annotated, every def return-annotated) because the stub is their only home.
Constants have no signature at all, so their pin is structural the same way:
present in the stub, annotated exactly ``str`` (lexical data, a live
``str``) or a name-tuple type (``tuple[str, ...]`` for KEY_FAMILIES,
``tuple[SecretRuleName, ...]`` for the secret presets,
``tuple[PiiRuleName, ...]`` for the ``scrub_pii`` presets) — their content
is contract (byte-exact, in
tests/test_first_invalid_charset.py and tests/test_scrub_pii.py), not
this guard's job, and the stub deliberately does not re-spell it. The
default comparison resolves the stub's literal expressions against the
live default values, so ``True``/``"strict"``/``None`` literals are compared
by value, and any non-literal default in a future stub fails loudly (the
guard does not guess).

The closed-set ``Literal`` aliases in ``tors._types`` ride along in the same
file: each is pinned against the live Rust entry points that take it — every
value the alias advertises must be accepted, and an invalid value's refusal
must name exactly that same set — so a typed parameter's alias and its native
parser cannot drift in either direction.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import tors
import tors.aio

_PYI = Path(__file__).resolve().parent.parent / "python" / "tors" / "__init__.pyi"
_TYPES_PY = Path(__file__).resolve().parent.parent / "python" / "tors" / "_types.py"

# "No default at all", distinct from every legal default value (``None`` is
# a real default: ``deadline_ms: float | None = None``), and from inspect's
# own ``Parameter.empty`` sentinel, unified on both sides of the comparison.
_NO_DEFAULT = object()


def _stub_defs(source: str | None = None) -> dict[str, list[ast.FunctionDef]]:
    """The pyi's top-level ``def`` nodes, by name, plus every top-level
    ``class``'s ``__init__``, keyed by the class's name (not
    ``"__init__"``); ``inspect.signature`` on a class already resolves to
    its constructor signature with ``self`` stripped, so a class is
    compared the exact same way a function is: this just has to find the
    right ast node and strip ``self`` to match that shape. ``source``
    defaults to the shipped pyi; the guard test passes mutated copies of
    the same text.

    A name maps to a *list* because an overloaded function is several
    same-named defs: the list keeps the source order, and the first entry is
    the one carrying the runtime signature's defaults (a narrowing overload
    omits a default it makes required, exactly as ``decode_auto``'s
    ``return_encoding: Literal[True]`` does)."""
    tree = ast.parse(source if source is not None else _PYI.read_text(encoding="utf-8"))
    defs: dict[str, list[ast.FunctionDef]] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            defs.setdefault(node.name, []).append(node)
    typed_dicts = _typed_dict_names(tree)
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        # Protocol and TypedDict classes declared directly in the stub (for
        # example JsonSchemaModel, or any future stub-only TypedDict; the
        # public TypedDicts themselves are re-exported from tors._types) are
        # structural typing shapes rather than runtime-constructible classes,
        # so the __init__ requirement does not apply to them.
        if node.name in typed_dicts:
            continue
        inits = [n for n in node.body if isinstance(n, ast.FunctionDef) and n.name == "__init__"]
        assert len(inits) == 1, f"{node.name}: stub class needs exactly one __init__"
        init = inits[0]
        stripped = ast.FunctionDef(
            name=node.name,
            args=ast.arguments(
                posonlyargs=init.args.posonlyargs,
                args=init.args.args[1:],  # drop `self`
                vararg=init.args.vararg,
                kwonlyargs=init.args.kwonlyargs,
                kw_defaults=init.args.kw_defaults,
                kwarg=init.args.kwarg,
                defaults=init.args.defaults,
            ),
            body=init.body,
            decorator_list=[],
            returns=init.returns,  # __init__'s own `-> None` annotation, carried through as-is
        )
        defs[node.name] = [stripped]
    assert defs, "no top-level defs parsed from the pyi: the guard is broken"
    return defs


def _typed_dict_names(tree: ast.Module) -> set[str]:
    """The tree's type-only class names: every class with a base spelling
    ``TypedDict`` or ``Protocol`` (name or attribute form), plus their
    transitive subclasses, whatever the declaration order. A class with no
    such base — direct or inherited — is never in the set."""
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]

    def _base_name(base: ast.expr) -> str:
        return getattr(base, "id", getattr(base, "attr", ""))

    names: set[str] = set()
    changed = True
    while changed:
        changed = False
        for node in classes:
            if node.name in names:
                continue
            bases = {_base_name(base) for base in node.bases}
            if bases & {"TypedDict", "Protocol"} or bases & names:
                names.add(node.name)
                changed = True
    return names


def _stub_constants(source: str | None = None) -> dict[str, ast.AnnAssign]:
    """The pyi's top-level annotated assignments (the published module
    constants such as ``CHARSET_B62: str``) by name. Value-less by
    assertion: a stub constant carries its type only, never its content
    (the live module is the single spelling of a 62-character alphabet; a
    stub value would be a second place to typo it, and the byte-exact
    pins live in tests/test_first_invalid_charset.py)."""
    tree = ast.parse(source if source is not None else _PYI.read_text(encoding="utf-8"))
    constants: dict[str, ast.AnnAssign] = {}
    for node in tree.body:
        if not isinstance(node, ast.AnnAssign):
            continue
        assert isinstance(node.target, ast.Name), (
            f"{ast.unparse(node.target)}: a stub constant must be a plain "
            "name (the guard does not guess at richer targets)"
        )
        assert node.value is None, (
            f"{node.target.id}: the stub spells a constant's type, not its "
            "content; the live module is the single spelling"
        )
        constants[node.target.id] = node
    return constants


def _stub_params(fn: ast.FunctionDef) -> list[tuple[str, str, Any]]:
    """The stub's parameters as ``(name, kind, default_value)``, kind one of
    the inspect ``_ParameterKind`` spellings, default ``None`` when absent.

    ``Any`` for the default because the value is the ast constant's Python
    value (``True``/``"strict"``/``None``/numbers); a non-constant default
    expression raises: this stub uses literals only, and the guard refuses
    to guess at anything richer.
    """
    a = fn.args
    out: list[tuple[str, str, Any]] = []

    def literal(expr: ast.expr | None, param: str) -> Any:
        if expr is None:
            return _NO_DEFAULT
        if isinstance(expr, ast.Constant):
            return expr.value
        if isinstance(expr, ast.Tuple):
            values: list[Any] = []
            for elt in expr.elts:
                assert isinstance(elt, ast.Constant), (
                    f"{fn.name}: a non-literal tuple default for {param} "
                    f"({ast.unparse(expr)}): the guard compares literal values only; "
                    "teach it the shape first"
                )
                values.append(elt.value)
            return tuple(values)
        raise AssertionError(
            f"{fn.name}: a non-literal default for {param} "
            f"({ast.unparse(expr)}): the guard compares literal values only; "
            "teach it the shape first"
        )

    positional = [*a.posonlyargs, *a.args]
    # a.defaults aligns with the tail of the combined positional list.
    first_defaulted = len(positional) - len(a.defaults)
    for index, arg in enumerate(positional):
        kind = "positional-only" if arg in a.posonlyargs else "positional-or-keyword"
        default = (
            literal(a.defaults[index - first_defaulted], arg.arg)
            if index >= first_defaulted
            else _NO_DEFAULT
        )
        out.append((arg.arg, kind, default))
    if a.vararg is not None:
        out.append((a.vararg.arg, "var-positional", None))
    # a.kw_defaults aligns index-for-index with a.kwonlyargs (None = absent).
    for arg, expr in zip(a.kwonlyargs, a.kw_defaults, strict=True):
        out.append((arg.arg, "keyword-only", literal(expr, arg.arg)))
    if a.kwarg is not None:
        out.append((a.kwarg.arg, "var-keyword", None))
    return out


def _live_params(fn: Callable[..., Any]) -> list[tuple[str, str, Any]]:
    """The live function's parameters in the same ``(name, kind, default)``
    shape, via ``inspect.signature`` (``Parameter.empty`` normalized to
    ``_NO_DEFAULT``)."""
    out: list[tuple[str, str, Any]] = []
    for param in inspect.signature(fn).parameters.values():
        kind = {
            inspect.Parameter.POSITIONAL_ONLY: "positional-only",
            inspect.Parameter.POSITIONAL_OR_KEYWORD: "positional-or-keyword",
            inspect.Parameter.VAR_POSITIONAL: "var-positional",
            inspect.Parameter.KEYWORD_ONLY: "keyword-only",
            inspect.Parameter.VAR_KEYWORD: "var-keyword",
        }[param.kind]
        default = _NO_DEFAULT if param.default is inspect.Parameter.empty else param.default
        out.append((param.name, kind, default))
    return out


def _check_stub_dunder_all(source: str | None = None) -> None:
    stubbed = set(_stub_defs(source)) | set(_stub_constants(source))
    exported = set(tors.__all__)
    assert stubbed == exported, (
        "python/tors/__init__.pyi drifted from tors.__all__: missing from the "
        f"stub: {sorted(exported - stubbed)}; stale in the stub: "
        f"{sorted(stubbed - exported)}: keep the typed surface in lockstep "
        "with the exported one"
    )


def test_every_dunder_all_name_and_no_others_has_a_pyi_entry() -> None:
    """``tors.__all__`` is the runtime truth (what the package re-exports);
    the stub must carry exactly that set: functions and classes as
    top-level ``def``s, published constants as annotated constant entries,
    with no missing entries (a new function or constant that ships untyped)
    and no extra ones (a stub entry for a name that no longer exists)."""
    _check_stub_dunder_all()


def test_literal_aliases_cover_the_runtime_closed_sets() -> None:
    """Rule aliases match the exported runtime tuples and the preset alias
    covers its two spellings. The aliases are defined once in ``tors._types``
    and re-exported by both ``tors`` and ``tors/__init__.pyi``."""
    from typing import get_args

    assert set(get_args(tors.SecretRuleName)) == set(tors.SECRET_RULES_ALL)
    assert set(get_args(tors.SecretRulePreset)) == {"default", "all"}
    assert set(get_args(tors.LogRuleName)) == set(tors.LOG_RULES_ALL)
    assert set(get_args(tors.LogRulePreset)) == {"default", "all"}
    assert set(get_args(tors.PiiRuleName)) == set(tors.PII_RULES_ALL)


def _advertised_choices(message: str) -> set[str]:
    """The choice names a ``valid choices are: a, b, c`` refusal advertises."""
    return {
        choice.strip()
        for choice in message.split("valid choices are: ", 1)[1].split(",")
    }


def _advertised_one_of(message: str) -> set[str]:
    """The choice names a ``must be one of ('a', 'b'), not 'x'`` refusal
    advertises: the single-quoted list inside the parentheses."""
    prefix = "must be one of ("
    start = message.index(prefix) + len(prefix)
    end = message.index("), not ", start)
    return set(ast.literal_eval(f"({message[start:end]})"))


def test_word_filter_literal_covers_the_runtime_closed_set() -> None:
    """Every advertised `WordFilter` is accepted by all five word entry points
    (the sync list, iterator, and count spellings plus the two `tors.aio`
    twins), and each one's invalid-filter refusal reports exactly the
    advertised set: the alias, both stubs, and the native parser share one
    closed set, so a filter added on one side alone fails here."""
    from typing import get_args

    published = set(get_args(tors.WordFilter))
    assert published, "WordFilter advertises no filters"

    entry_points = (
        ("word_bounds", lambda **kw: tors.word_bounds("one two", **kw)),
        ("word_bounds_iter", lambda **kw: list(tors.word_bounds_iter("one two", **kw))),
        ("word_count", lambda **kw: tors.word_count("one two", **kw)),
        ("aio.word_bounds", lambda **kw: asyncio.run(tors.aio.word_bounds("one two", **kw))),
        ("aio.word_count", lambda **kw: asyncio.run(tors.aio.word_count("one two", **kw))),
    )
    for name, call in entry_points:
        for spelling in sorted(published):
            assert call(filter=spelling), (
                f"{name} returns nothing for the advertised filter {spelling!r}"
            )
        with pytest.raises(ValueError, match="must be one of") as exc_info:
            call(filter="__invalid__")
        reported = _advertised_one_of(str(exc_info.value))
        assert reported == published, (
            f"{name} reports {sorted(reported)} while WordFilter advertises "
            f"{sorted(published)}: keep the alias and the Rust parser in lockstep"
        )


def test_duplicate_policy_literal_covers_the_runtime_closed_set() -> None:
    """Every advertised `DuplicatePolicy` is accepted by all four IR metrics,
    and each metric's invalid-policy error reports exactly the advertised set."""
    from typing import get_args

    published = set(get_args(tors.DuplicatePolicy))
    assert published, "DuplicatePolicy advertises no policies"

    # One call shape per metric, both halves of the pin reading the same
    # arity: recall_at_k/precision_at_k take a required positional k, the
    # other two do not.
    metrics = (
        ("mrr", lambda **kw: tors.mrr(["a"], {"a"}, **kw)),
        ("recall_at_k", lambda **kw: tors.recall_at_k(["a"], {"a"}, 1, **kw)),
        ("precision_at_k", lambda **kw: tors.precision_at_k(["a"], {"a"}, 1, **kw)),
        ("ndcg_at_k", lambda **kw: tors.ndcg_at_k(["a"], {"a"}, **kw)),
    )
    for name, call in metrics:
        for policy in published:
            assert isinstance(call(duplicates=policy), float)
        with pytest.raises(ValueError, match="valid choices are:") as exc_info:
            call(duplicates="__invalid__")
        reported = _advertised_choices(str(exc_info.value))
        assert reported == published, (
            f"{name} reports {sorted(reported)} while DuplicatePolicy advertises "
            f"{sorted(published)}: keep the alias and the Rust parser in lockstep"
        )


def test_content_hash_spec_literal_covers_the_runtime_closed_set() -> None:
    """Every advertised `ContentHashSpec` is accepted by both `content_hash`
    spellings (the sync function and its `tors.aio` twin), and an unknown
    spec's refusal reports exactly the advertised set: the alias, the stub,
    and the native parser share one closed set, so a spec added on one side
    alone fails here."""
    from typing import get_args

    published = set(get_args(tors.ContentHashSpec))
    assert published, "ContentHashSpec advertises no specs"

    entry_points = (
        ("content_hash", lambda **kw: tors.content_hash({"a": 1}, **kw)),
        ("aio.content_hash", lambda **kw: asyncio.run(tors.aio.content_hash({"a": 1}, **kw))),
    )
    for name, call in entry_points:
        for spelling in sorted(published):
            digest = call(spec=spelling)
            assert isinstance(digest, str) and len(digest) == 64, (
                f"{name} returns no digest for the advertised spec {spelling!r}"
            )
        with pytest.raises(ValueError, match="must be one of") as exc_info:
            call(spec="__invalid__")
        reported = _advertised_one_of(str(exc_info.value))
        assert reported == published, (
            f"{name} reports {sorted(reported)} while ContentHashSpec advertises "
            f"{sorted(published)}: keep the alias and the Rust parser in lockstep"
        )


def test_stemmer_language_literal_covers_the_runtime_closed_set() -> None:
    """Every advertised `StemmerLanguage` is accepted by `tf_idf`,
    `bm25_rank`, and `apply_pipeline`, and an invalid stemmer's error reports
    exactly the advertised set."""
    from typing import get_args

    published = set(get_args(tors.StemmerLanguage))
    assert published, "StemmerLanguage advertises no languages"

    stemmers = (
        ("tf_idf", lambda **kw: tors.tf_idf(["sampling sampled"], **kw)),
        ("bm25_rank", lambda **kw: tors.bm25_rank("sampled", ["sampling sampled"], **kw)),
        ("apply_pipeline", lambda **kw: tors.apply_pipeline(["sampling sampled"], **kw)),
    )
    for name, call in stemmers:
        for language in published:
            assert isinstance(call(stemmer=language), list)
        with pytest.raises(ValueError, match="valid choices are:") as exc_info:
            call(stemmer="__invalid__")
        reported = _advertised_choices(str(exc_info.value))
        assert reported == published, (
            f"{name} reports {sorted(reported)} while StemmerLanguage advertises "
            f"{sorted(published)}: keep the alias and the Rust parser in lockstep"
        )


def test_redactor_vocabulary_literals_cover_the_runtime_closed_sets() -> None:
    """Every advertised `Rule.*`/`Seg.*` `Literal` alias matches the runtime
    closed set its rule field accepts, and the refusal for an invalid spelling
    names exactly the advertised set.

    One alias per Rust `NAMES` tuple (`Anchor`, `QuoteMode`, `Validator`,
    `Boundary`, `Charset`), so a spelling added on one side alone fails here.
    """
    from typing import get_args

    def prefix(**fields: object) -> tors.CompiledRedactor:
        return tors.CompiledRedactor(
            [tors.Rule.prefix("p", ["sk-"], min_tail=1, **fields)]  # type: ignore[arg-type]
        )

    def kv(**fields: object) -> tors.CompiledRedactor:
        return tors.CompiledRedactor(
            [tors.Rule.kv("k", ["password"], **fields)]  # type: ignore[arg-type]
        )

    aliases = (
        ("RedactorCharsetName", lambda name: prefix(tail_charset=name)),
        ("RedactorBoundaryName", lambda name: prefix(left_boundary=name)),
        ("RedactorValidator", lambda name: kv(validator=name)),
        ("RedactorAnchor", lambda name: kv(anchors=[name])),
        ("RedactorQuoteMode", lambda name: kv(quote_modes=[name])),
    )
    for alias_name, build in aliases:
        published = set(get_args(getattr(tors, alias_name)))
        assert published, f"{alias_name} advertises no spellings"
        for spelling in sorted(published):
            assert isinstance(build(spelling), tors.CompiledRedactor), (
                f"{alias_name} advertises {spelling!r}, which its rule field refuses"
            )
        with pytest.raises(ValueError, match="must be one of") as exc_info:
            build("__invalid__")
        reported = _advertised_one_of(str(exc_info.value))
        assert reported == published, (
            f"{alias_name} reports {sorted(reported)} while the alias advertises "
            f"{sorted(published)}: keep the alias and the Rust parser in lockstep"
        )


def test_redactor_match_mode_literal_covers_the_runtime_closed_set() -> None:
    """Every advertised `RedactorMatchMode` compiles through both
    `CompiledKeyMatcher(match_mode=...)` and `Rule.kv(key_match=...)`, and
    each path's invalid-mode error reports exactly the advertised set."""
    from typing import get_args

    published = set(get_args(tors.RedactorMatchMode))
    assert published, "RedactorMatchMode advertises no modes"

    for mode in published:
        assert isinstance(
            tors.CompiledKeyMatcher(["api_key"], match_mode=mode), tors.CompiledKeyMatcher
        )
        assert isinstance(
            tors.CompiledRedactor([tors.Rule.kv("api_key", ["api_key"], key_match=mode)]),
            tors.CompiledRedactor,
        )

    refusals = (
        (
            "CompiledKeyMatcher",
            lambda: tors.CompiledKeyMatcher(["api_key"], match_mode="__invalid__"),
        ),
        (
            "CompiledRedactor(Rule.kv(...))",
            lambda: tors.CompiledRedactor(
                [tors.Rule.kv("api_key", ["api_key"], key_match="__invalid__")]
            ),
        ),
    )
    for name, build in refusals:
        with pytest.raises(ValueError, match="must be one of") as exc_info:
            build()
        reported = _advertised_one_of(str(exc_info.value))
        assert reported == published, (
            f"{name} reports {sorted(reported)} while RedactorMatchMode advertises "
            f"{sorted(published)}: keep the alias and the Rust parser in lockstep"
        )


def test_key_case_fold_literal_covers_the_runtime_closed_set() -> None:
    """Every advertised `KeyCaseFold` spelling is accepted by both
    `CompiledKeyMatcher` and `CompiledPatterns(case_insensitive=True, ...)`,
    and each entry point's refusal names exactly the advertised set: the
    alias, the stub, and the Rust parsers share one closed set, so a spelling
    added on one side alone fails here."""
    from typing import get_args

    published = set(get_args(tors.KeyCaseFold))
    assert published == {"ascii", "unicode"}
    for spelling in published:
        assert tors.CompiledKeyMatcher(["api"], case_fold=spelling).is_sensitive("API") is True
        assert (
            tors.CompiledPatterns(["api"], case_insensitive=True, case_fold=spelling).contains(
                "API"
            )
            is True
        )

    refusals = (
        (
            "CompiledKeyMatcher",
            "refused",
            lambda: tors.CompiledKeyMatcher(["api"], case_fold="__invalid__"),  # type: ignore[arg-type]
        ),
        (
            "CompiledPatterns",
            None,
            lambda: tors.CompiledPatterns(
                ["api"],
                case_insensitive=True,
                case_fold="__invalid__",  # type: ignore[arg-type]
            ),
        ),
    )
    for name, expected_kind, build in refusals:
        with pytest.raises(ValueError, match="must be one of") as exc_info:
            build()
        assert getattr(exc_info.value, "kind", None) == expected_kind
        reported = _advertised_one_of(str(exc_info.value))
        assert reported == published, (
            f"{name} reports {sorted(reported)} while KeyCaseFold "
            f"advertises {sorted(published)}: keep the alias and the Rust parser "
            "in lockstep"
        )


def test_limit_exceeded_action_literal_covers_the_runtime_closed_set() -> None:
    """Every advertised `LimitExceededAction` spelling is accepted by
    `CompiledRedactor` and by all three standalone scrubbers, and each entry
    point's invalid-action error reports exactly the advertised set: the alias,
    the stubs, and every parser share one closed vocabulary, so a spelling
    added on one side alone fails here."""
    from typing import get_args

    published = set(get_args(tors.LimitExceededAction))
    assert published == {"throw", "redact"}
    for spelling in sorted(published):
        assert len(tors.CompiledRedactor([], max_input_chars=0, on_limit_exceeded=spelling)) == 0
        assert tors.scrub_log_text("", max_input_chars=0, on_limit_exceeded=spelling) == ""
        assert tors.scrub_pii("", max_input_chars=0, on_limit_exceeded=spelling) == ""
        assert tors.scrub_secrets("", max_input_chars=0, on_limit_exceeded=spelling) == ""

    refusals = (
        (
            "CompiledRedactor",
            lambda: tors.CompiledRedactor(
                [], on_limit_exceeded="__invalid__"  # type: ignore[arg-type]
            ),
        ),
        (
            "scrub_log_text",
            lambda: tors.scrub_log_text(
                "text", on_limit_exceeded="__invalid__"  # type: ignore[arg-type]
            ),
        ),
        (
            "scrub_pii",
            lambda: tors.scrub_pii(
                "text", on_limit_exceeded="__invalid__"  # type: ignore[arg-type]
            ),
        ),
        (
            "scrub_secrets",
            lambda: tors.scrub_secrets(
                "text", on_limit_exceeded="__invalid__"  # type: ignore[arg-type]
            ),
        ),
    )
    for name, build in refusals:
        with pytest.raises(ValueError, match="must be one of") as exc_info:
            build()
        assert getattr(exc_info.value, "kind", None) == "refused"
        reported = _advertised_one_of(str(exc_info.value))
        assert reported == published, (
            f"{name} reports {sorted(reported)} while LimitExceededAction "
            f"advertises {sorted(published)}: keep the alias and the Rust parser "
            "in lockstep"
        )


def test_key_matcher_limit_exceeded_action_literal_covers_the_runtime_closed_set() -> None:
    """Every advertised `KeyMatcherLimitExceededAction` spelling is accepted by
    `CompiledKeyMatcher`, and its invalid-action refusal reports exactly the
    advertised set: the alias, the stub, and the native parser share one closed
    vocabulary, and it is distinct from the redactor's `LimitExceededAction`."""
    from typing import get_args

    published = set(get_args(tors.KeyMatcherLimitExceededAction))
    assert published == {"throw", "match"}
    for spelling in sorted(published):
        assert len(tors.CompiledKeyMatcher(["token"], on_limit_exceeded=spelling)) == 1

    with pytest.raises(ValueError, match="must be one of") as exc_info:
        tors.CompiledKeyMatcher(
            ["token"], on_limit_exceeded="__invalid__"  # type: ignore[arg-type]
        )
    assert getattr(exc_info.value, "kind", None) == "refused"
    reported = _advertised_one_of(str(exc_info.value))
    assert reported == published, (
        f"CompiledKeyMatcher reports {sorted(reported)} while "
        f"KeyMatcherLimitExceededAction advertises {sorted(published)}: keep the "
        "alias and the Rust parser in lockstep"
    )


def test_fold_mode_literals_cover_their_runtime_closed_sets() -> None:
    """Every advertised `FoldWithOffsetsMode` folds through
    `fold_with_offsets` (sync and `tors.aio` twin), every advertised `FoldMode`
    folds through `CompiledRedactor.scrub_folded`,
    `CompiledRedactor.contains_folded`, `CompiledRedactor.find_spans_folded`,
    and `CompiledRedactor.matched_labels_folded`, and each entry point's
    invalid-mode error reports exactly the set its own alias advertises.

    The fold's set is the redactor's plus the search-only `compact_alnum`, which
    deletes punctuation and whitespace and therefore has no meaning for the
    redactor's folded lanes."""
    from typing import get_args

    fold_published = set(get_args(tors.FoldWithOffsetsMode))
    redactor_published = set(get_args(tors.FoldMode))
    assert fold_published, "FoldWithOffsetsMode advertises no modes"
    assert redactor_published, "FoldMode advertises no modes"
    assert redactor_published < fold_published, (
        "every redactor fold mode must also be a fold mode: "
        f"{sorted(redactor_published - fold_published)}"
    )
    assert fold_published - redactor_published == {"compact_alnum"}, (
        "the fold's extra mode is exactly the search-only compact_alnum, not "
        f"{sorted(fold_published - redactor_published)}"
    )

    text = "sk-abcdef"
    redactor = tors.CompiledRedactor([tors.Rule.prefix("token", ["sk-"], min_tail=4)])
    for mode in fold_published:
        assert isinstance(tors.fold_with_offsets(text, mode=mode), tors.FoldedText)
        assert isinstance(asyncio.run(tors.aio.fold_with_offsets(text, mode=mode)), tors.FoldedText)
    for mode in redactor_published:
        assert isinstance(redactor.scrub_folded(text, mode=mode), str)
        assert redactor.contains_folded(text, mode=mode) is True
        assert isinstance(redactor.find_spans_folded(text, mode=mode), list)
        assert isinstance(redactor.matched_labels_folded(text, mode=mode), list)

    folded_entry_points = (
        (
            "fold_with_offsets",
            fold_published,
            lambda: tors.fold_with_offsets(text, mode="__invalid__"),
        ),
        (
            "aio.fold_with_offsets",
            fold_published,
            lambda: asyncio.run(tors.aio.fold_with_offsets(text, mode="__invalid__")),
        ),
        (
            "scrub_folded",
            redactor_published,
            lambda: redactor.scrub_folded(text, mode="__invalid__"),
        ),
        (
            "contains_folded",
            redactor_published,
            lambda: redactor.contains_folded(text, mode="__invalid__"),
        ),
        (
            "find_spans_folded",
            redactor_published,
            lambda: redactor.find_spans_folded(text, mode="__invalid__"),
        ),
        (
            "matched_labels_folded",
            redactor_published,
            lambda: redactor.matched_labels_folded(text, mode="__invalid__"),
        ),
    )
    for name, published, call in folded_entry_points:
        with pytest.raises(ValueError, match="must be one of") as exc_info:
            call()
        reported = _advertised_one_of(str(exc_info.value))
        assert reported == published, (
            f"{name} reports {sorted(reported)} while its mode alias advertises "
            f"{sorted(published)}: keep the alias and the Rust parser in lockstep"
        )


def _check_stub_partition(source: str | None = None) -> None:
    shadowed = set(_stub_defs(source)) & set(_stub_constants(source))
    assert not shadowed, (
        "python/tors/__init__.pyi name shadowing: "
        f"{sorted(shadowed)} is spelled as both a def and an annotated "
        "constant; the def would escape the signature pin via the "
        "constants path; a published name is one or the other, never "
        "both: delete one of the two entries"
    )


def test_no_stub_name_is_both_a_def_and_a_constant() -> None:
    """The partition pin: a stub name is a ``def`` (function or class) or
    an annotated constant, never both. A name spelled both ways is the
    shadowing defect, and it slips past both other pins: the name-set
    test unions defs and constants (the name appears either way, so the
    duplicate is invisible), and the signature test's constants
    continue-path exempts the same-named ``def`` from signature checking.
    The stub's grammar has no dual form; neither may the guard tolerate one."""
    _check_stub_partition()


def _constant_shape(annotation: ast.expr, name: str) -> str:
    """The stub's constant type spelling: ``str`` (lexical data) or the
    closed name-tuple shapes used by KEY_FAMILIES and the rule presets —
    anything else fails loudly; teach the guard the shape first, the same doctrine
    as the non-literal-default refusal."""
    if isinstance(annotation, ast.Name) and annotation.id == "str":
        return "str"
    if (
        isinstance(annotation, ast.Subscript)
        and isinstance(annotation.value, ast.Name)
        and annotation.value.id == "tuple"
        and isinstance(annotation.slice, ast.Tuple)
        and len(annotation.slice.elts) == 2
        and isinstance(annotation.slice.elts[0], ast.Name)
        and annotation.slice.elts[0].id in {"str", "SecretRuleName", "LogRuleName", "PiiRuleName"}
        and isinstance(annotation.slice.elts[1], ast.Constant)
        and annotation.slice.elts[1].value is Ellipsis
    ):
        return f"tuple[{annotation.slice.elts[0].id}, ...]"
    raise AssertionError(
        f"{name}: the stub's constant annotation must be str or an accepted "
        f"name-tuple type (got {ast.unparse(annotation)}); teach the guard "
        "the shape before publishing other constant types"
    )


def _check_constant(name: str, annotation: ast.expr, live: Any) -> None:
    """The constants pin in one place (the signature test below and axis 7
    of the teeth test share it): the annotation's shape must match the live
    value — ``str`` is lexical data, ``tuple[str, ...]`` a tuple of ``str``."""
    shape = _constant_shape(annotation, name)
    if shape == "str":
        assert isinstance(live, str), (
            f"{name}: a published constant is lexical data: the live "
            f"value must be str, not {type(live).__name__}"
        )
    else:
        assert isinstance(live, tuple) and all(isinstance(v, str) for v in live), (
            f"{name}: a published name tuple must be a tuple of str, not "
            f"{type(live).__name__}"
        )


# Runtime-only implementation attributes on Python and PyO3 classes that are
# not part of the typed method surface (`__init__` is verified separately via
# `_stub_defs` and `_check_stub_signatures`).
_RUNTIME_ONLY_DUNDERS = frozenset({
    "__dict__",
    "__doc__",
    "__firstlineno__",
    "__init__",
    "__module__",
    "__new__",
    "__static_attributes__",
    "__weakref__",
})


def _assert_signature_matches(
    label: str,
    stub_fn: ast.FunctionDef,
    live_params: list[tuple[str, str, Any]],
) -> None:
    """Assert a normalized stub ``FunctionDef`` matches ``live_params`` on
    parameter names, kinds, defaults, and full parameter/return annotations."""
    stub_params = _stub_params(stub_fn)
    assert [p[:2] for p in stub_params] == [p[:2] for p in live_params], (
        f"{label}: the stub's parameters (names in order, keyword-only "
        f"markers) drifted from the live callable: stub "
        f"{[p[:2] for p in stub_params]} vs live "
        f"{[p[:2] for p in live_params]}"
    )
    for (stub_name, _, stub_default), (_, _, live_default) in zip(
        stub_params, live_params, strict=True
    ):
        assert stub_default == live_default, (
            f"{label}: default for {stub_name} drifted: stub "
            f"{stub_default!r} vs live {live_default!r}"
        )
    _assert_fully_annotated(label, stub_fn)


def _literal_values(annotation: ast.expr | None) -> set[Any] | None:
    """The constants a ``Literal[...]`` annotation spells, or ``None`` for any
    other annotation (the guard refuses a non-constant member rather than
    guessing at it)."""
    if (
        isinstance(annotation, ast.Subscript)
        and isinstance(annotation.value, ast.Name)
        and annotation.value.id == "Literal"
    ):
        members = (
            annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else [annotation.slice]
        )
        values: set[Any] = set()
        for member in members:
            assert isinstance(member, ast.Constant), (
                f"Literal member {ast.unparse(member)} is not a constant: teach the guard the shape"
            )
            values.add(member.value)
        return values
    return None


def _assert_overload_narrows(
    label: str,
    stub_fn: ast.FunctionDef,
    live_params: list[tuple[str, str, Any]],
) -> None:
    """Assert one narrowing overload of an overloaded function is legal
    against the live callable: the same parameter names, kinds, and
    keyword-only markers; every default it spells equal to the runtime's; and
    a default it drops only on a parameter whose ``Literal`` annotation
    excludes that runtime default, the one way making a defaulted parameter
    required is truthful. The first overload carries the runtime signature in
    full and is checked by ``_assert_signature_matches``."""
    stub_params = _stub_params(stub_fn)
    assert [p[:2] for p in stub_params] == [p[:2] for p in live_params], (
        f"{label}: an overload's parameters (names in order, keyword-only "
        f"markers) drifted from the live callable: stub "
        f"{[p[:2] for p in stub_params]} vs live {[p[:2] for p in live_params]}"
    )
    annotations = {
        arg.arg: arg.annotation
        for arg in [*stub_fn.args.posonlyargs, *stub_fn.args.args, *stub_fn.args.kwonlyargs]
    }
    for (param, _, stub_default), (_, _, live_default) in zip(
        stub_params, live_params, strict=True
    ):
        if stub_default is not _NO_DEFAULT:
            assert stub_default == live_default, (
                f"{label}: default for {param} drifted: stub {stub_default!r} "
                f"vs live {live_default!r}"
            )
            continue
        if live_default is _NO_DEFAULT:
            continue
        literal = _literal_values(annotations.get(param))
        assert literal is not None and live_default not in literal, (
            f"{label}: parameter {param} drops the runtime default {live_default!r} "
            "without a Literal annotation that excludes it: an overload may only make "
            "a defaulted parameter required by narrowing its type"
        )
    _assert_fully_annotated(label, stub_fn)


def _check_stub_signatures(source: str | None = None) -> None:
    stubs = _stub_defs(source)
    constants = _stub_constants(source)
    for name in tors.__all__:
        assert name in stubs or name in constants, (
            f"{name}: missing from the stub (the name-set test)"
        )
        if name in constants:
            _check_constant(name, constants[name].annotation, getattr(tors, name))
            continue
        live_params = _live_params(getattr(tors, name))
        overloads = stubs[name]
        _assert_signature_matches(name, overloads[0], live_params)
        for index, narrowing in enumerate(overloads[1:], start=2):
            _assert_overload_narrows(f"{name} overload {index}", narrowing, live_params)


def test_every_stub_signature_matches_the_live_function() -> None:
    """The full-signature pin: for every exported function, the stub's
    parameter names in order, keyword-only markers, and literal defaults must
    equal the live function's (``inspect`` over the pyo3 text signature; the
    ``#[pyfunction]`` declaration in ``src/lib.rs``), and the stub must be
    fully annotated (every parameter, plus the return). An overloaded
    function's first overload carries that full runtime signature; its later
    overloads must spell the same parameters and may only narrow a parameter
    into a ``Literal`` that excludes the runtime default it drops. A drift on
    any axis fails naming the function and the axis. Published constants have
    no signature: their pin is presence (the name-set test) plus the
    shape-matched live value (``str`` lexical data, the declared name-tuple
    types); a future constant of another type must teach this guard its shape
    first, the same doctrine as the non-literal-default refusal."""
    _check_stub_signatures()


def _strip_first_arg(fn: ast.FunctionDef, expected: str, label: str) -> ast.FunctionDef:
    """Return a copy of ``fn`` with its leading ``self``/``cls`` parameter removed."""
    posonly = list(fn.args.posonlyargs)
    regular = list(fn.args.args)
    if posonly:
        first = posonly.pop(0)
    elif regular:
        first = regular.pop(0)
    else:
        raise AssertionError(f"{label}: expected leading {expected!r} parameter")
    assert first.arg == expected, f"{label}: expected leading {expected!r}, got {first.arg!r}"
    return ast.FunctionDef(
        name=fn.name,
        args=ast.arguments(
            posonlyargs=posonly,
            args=regular,
            vararg=fn.args.vararg,
            kwonlyargs=fn.args.kwonlyargs,
            kw_defaults=fn.args.kw_defaults,
            kwarg=fn.args.kwarg,
            defaults=fn.args.defaults,
        ),
        body=fn.body,
        decorator_list=[],
        returns=fn.returns,
    )


def _assert_fully_annotated(label: str, fn: ast.FunctionDef) -> None:
    unannotated = [
        arg.arg
        for arg in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
        if arg.annotation is None
    ] + (["*args"] if fn.args.vararg and fn.args.vararg.annotation is None else [])
    unannotated += ["**kwargs"] if fn.args.kwarg and fn.args.kwarg.annotation is None else []
    assert not unannotated, (
        f"{label}: the stub ships untyped parameters {unannotated}: "
        "the typed surface must be fully annotated"
    )
    assert fn.returns is not None, (
        f"{label}: the stub has no return annotation: the typed surface must be fully annotated"
    )


def _check_stub_class_members(source: str | None = None) -> None:
    """Verify every non-TypedDict/non-Protocol stub class's members against its live class."""
    tree = ast.parse(source if source is not None else _PYI.read_text(encoding="utf-8"))
    type_only = _typed_dict_names(tree)
    checked_classes = 0

    for node in tree.body:
        if not isinstance(node, ast.ClassDef) or node.name in type_only:
            continue
        checked_classes += 1
        live_cls = getattr(tors, node.name)
        live_vars = vars(live_cls)

        stub_members: dict[str, ast.FunctionDef] = {}
        for item in node.body:
            if isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant):
                continue
            if isinstance(item, ast.Pass):
                continue
            assert isinstance(item, ast.FunctionDef), (
                f"{node.name}: unsupported stub class body item {type(item).__name__}: "
                "teach _check_stub_class_members how to verify it"
            )
            assert item.name not in stub_members, (
                f"{node.name}.{item.name}: duplicate stub member definition"
            )
            stub_members[item.name] = item

        stub_public = {name for name in stub_members if not name.startswith("_")}
        live_public = {name for name in live_vars if not name.startswith("_")}
        assert stub_public == live_public, (
            f"{node.name}: stub public members drifted from live class: "
            f"missing from stub: {sorted(live_public - stub_public)}; "
            f"stale in stub: {sorted(stub_public - live_public)}"
        )

        stub_dunders = {
            name
            for name in stub_members
            if name.startswith("__") and name.endswith("__") and name not in _RUNTIME_ONLY_DUNDERS
        }
        live_dunders = {
            name
            for name in live_vars
            if name.startswith("__") and name.endswith("__") and name not in _RUNTIME_ONLY_DUNDERS
        }
        assert stub_dunders == live_dunders, (
            f"{node.name}: stub dunders drifted from live class: "
            f"missing from stub: {sorted(live_dunders - stub_dunders)}; "
            f"stale in stub: {sorted(stub_dunders - live_dunders)}"
        )

        for member_name, fn in stub_members.items():
            if member_name == "__init__":
                continue
            label = f"{node.name}.{member_name}"
            assert member_name in live_vars, (
                f"{label}: stub member does not exist on live class {node.name}"
            )
            raw = live_vars[member_name]
            decorators: set[str] = set()
            for dec in fn.decorator_list:
                assert isinstance(dec, ast.Name) and dec.id in {
                    "property",
                    "staticmethod",
                    "classmethod",
                }, f"{label}: unsupported decorator {ast.unparse(dec)}"
                decorators.add(dec.id)

            if "property" in decorators:
                assert isinstance(raw, property) or inspect.isgetsetdescriptor(raw), (
                    f"{label}: stub declares @property, but live member is {type(raw).__name__}"
                )
                stripped = _strip_first_arg(fn, "self", label)
                assert not _stub_params(stripped), f"{label}: @property must take only self"
                assert fn.returns is not None, f"{label}: @property has no return annotation"
                continue

            if "staticmethod" in decorators:
                assert isinstance(raw, staticmethod), (
                    f"{label}: stub declares @staticmethod, but live member is {type(raw).__name__}"
                )
                normalized_fn = fn
                live_params = _live_params(raw.__func__)
            elif "classmethod" in decorators:
                assert isinstance(raw, classmethod), (
                    f"{label}: stub declares @classmethod, but live member is {type(raw).__name__}"
                )
                normalized_fn = _strip_first_arg(fn, "cls", label)
                live_params = _live_params(raw.__func__)
                if live_params and live_params[0][0] in {"cls", "$cls"}:
                    live_params = live_params[1:]
            else:
                assert not isinstance(raw, (property, staticmethod, classmethod)) and not (
                    inspect.isgetsetdescriptor(raw)
                ), (
                    f"{label}: stub declares instance method, "
                    f"but live member is {type(raw).__name__}"
                )
                normalized_fn = _strip_first_arg(fn, "self", label)
                live_params = _live_params(raw)
                if live_params and live_params[0][0] in {"self", "$self"}:
                    live_params = live_params[1:]

            _assert_signature_matches(label, normalized_fn, live_params)

    assert checked_classes > 0, "no stub classes verified: the class-member guard is broken"


def test_every_stub_class_member_matches_the_live_class() -> None:
    """Every non-TypedDict/non-Protocol class in ``python/tors/__init__.pyi``
    must match its live class across public member names, property/static/
    classmethod/instance decorators, non-exempt dunders, parameter names/kinds/
    defaults, and full annotations."""
    _check_stub_class_members()


def test_the_guard_itself_catches_each_drift_axis() -> None:
    """The guard's teeth, proven: mutating a copy of the pyi text on each
    axis (missing keyword argument, changed default, lost keyword-only marker,
    dropped parameter or return annotation, vanished constant entry, def
    shadowing a constant entry, mistyped tuple constant, dropped class method,
    mutated class tuple default, deleted dunder, dropped class annotation)
    must make the real guard helper raise ``AssertionError``. Runs against an
    in-memory mutated parse; the shipped pyi is untouched."""
    base = _PYI.read_text(encoding="utf-8")

    # The shipped b64_decode signature spans one parameter per line (ruff's
    # 100-column wrap), so each axis derives a single-axis mutant from that
    # block; the block is asserted present so a future reformat fails here,
    # not silently vacuous.
    shipped = (
        "def b64_decode(\n"
        "    s: str,\n"
        "    *,\n"
        "    validate: bool = True,\n"
        "    urlsafe: bool = False,\n"
        "    padding: bool = True,\n"
        "    strict_padding_bits: bool = False,\n"
        ") -> bytes: ..."
    )
    assert shipped in base, "the b64_decode stub signature moved: fix the guard test"

    # Axis 1: the keyword argument vanishes from the stub.
    missing_kwarg = base.replace(
        shipped,
        shipped.replace("    strict_padding_bits: bool = False,\n", "", 1),
        1,
    )
    assert missing_kwarg != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="b64_decode"):
        _check_stub_signatures(missing_kwarg)

    # Axis 2: the default changes on the stub side.
    changed_default = base.replace(
        shipped,
        shipped.replace("    padding: bool = True,\n", "    padding: bool = False,\n", 1),
        1,
    )
    assert changed_default != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="default for padding drifted"):
        _check_stub_signatures(changed_default)

    # Axis 3: the parameter loses its keyword-only marker.
    lost_marker = base.replace(
        shipped,
        shipped.replace("    *,\n", "", 1),
        1,
    )
    assert lost_marker != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="b64_decode"):
        _check_stub_signatures(lost_marker)

    # Axis 4: a parameter or return annotation is dropped.
    unannotated_param = base.replace(
        shipped,
        shipped.replace("    s: str,\n", "    s,\n", 1),
        1,
    )
    assert unannotated_param != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="untyped parameters"):
        _check_stub_signatures(unannotated_param)

    unannotated_return = base.replace(
        shipped,
        shipped.replace(") -> bytes: ...", "): ...", 1),
        1,
    )
    assert unannotated_return != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="no return annotation"):
        _check_stub_signatures(unannotated_return)

    # Axis 5: a published constant's stub entry vanishes.
    missing_constant = base.replace("CHARSET_B62: str\n", "", 1)
    assert missing_constant != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="CHARSET_B62"):
        _check_stub_dunder_all(missing_constant)

    # Axis 6: a def shadows a published constant's entry.
    shadowed_constant = base + "\ndef CHARSET_B62(x: int) -> int: ...\n"
    assert shadowed_constant != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="CHARSET_B62"):
        _check_stub_partition(shadowed_constant)

    # Axis 7: a name tuple's annotation is mistyped as str.
    mistyped_tuple = base.replace("KEY_FAMILIES: tuple[str, ...]\n", "KEY_FAMILIES: str\n", 1)
    assert mistyped_tuple != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="KEY_FAMILIES"):
        _check_stub_signatures(mistyped_tuple)

    # Axis 8: a public class method vanishes from the stub.
    dropped_method = base.replace("    def is_sensitive(self, key: str) -> bool: ...\n", "", 1)
    assert dropped_method != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="is_sensitive"):
        _check_stub_class_members(dropped_method)

    # Axis 9: a class method's default mutates on the stub side (including
    # tuple defaults on Rule.kv).
    mutated_class_default = base.replace(
        'anchors: Sequence[RedactorAnchor] = ("query", "conninfo"),',
        'anchors: Sequence[RedactorAnchor] = ("query",),',
        1,
    )
    assert mutated_class_default != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="anchors"):
        _check_stub_class_members(mutated_class_default)

    # Axis 10: a non-exempt dunder vanishes from a stub class.
    dropped_len = base.replace(
        "    def __len__(self) -> int: ...\n    def __repr__(self) -> str: ...\n    def scrub(",
        "    def __repr__(self) -> str: ...\n    def scrub(",
        1,
    )
    assert dropped_len != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="__len__"):
        _check_stub_class_members(dropped_len)

    dropped_repr = base.replace(
        "    def __len__(self) -> int: ...\n    def __repr__(self) -> str: ...\n\nclass Seg:",
        "    def __len__(self) -> int: ...\n\nclass Seg:",
        1,
    )
    assert dropped_repr != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="__repr__"):
        _check_stub_class_members(dropped_repr)

    # Axis 11: a class method's parameter annotation is dropped.
    unannotated_method = base.replace(
        "    def is_sensitive(self, key: str) -> bool: ...\n",
        "    def is_sensitive(self, key) -> bool: ...\n",
        1,
    )
    assert unannotated_method != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="untyped parameters"):
        _check_stub_class_members(unannotated_method)

    # Axis 12: a narrowing overload's parameter drifts from the live callable.
    drifted_overload_param = base.replace(
        "    return_encoding: Literal[True],\n",
        "    return_encoding2: Literal[True],\n",
        1,
    )
    assert drifted_overload_param != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="decode_auto overload 2"):
        _check_stub_signatures(drifted_overload_param)

    # Axis 13: a narrowing overload drops a runtime default its Literal does
    # not exclude (the overload is only allowed to require a parameter whose
    # annotation rules the default out).
    second_overload = (
        "@overload\ndef decode_auto(\n"
        "    raw: bytes,\n"
        "    *,\n"
        '    errors: Literal["strict", "replace"] = "strict",\n'
        "    tld: str | None = None,\n"
        "    return_encoding: Literal[True],\n"
        ") -> tuple[str, str]: ..."
    )
    assert base.count(second_overload) == 1, "the mutation anchor moved: fix the guard test"
    dropped_default = base.replace(
        second_overload,
        second_overload.replace(' = "strict",\n    tld', ',\n    tld', 1),
        1,
    )
    assert dropped_default != base, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="drops the runtime default"):
        _check_stub_signatures(dropped_default)


def test_folded_text_stub_attributes_are_read_only() -> None:
    tree = ast.parse(_PYI.read_text(encoding="utf-8"))
    folded = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "FoldedText"
    )
    for name in ("original", "text", "origins", "origin_ends"):
        attributes = [
            node
            for node in folded.body
            if isinstance(node, ast.FunctionDef) and node.name == name
        ]
        assert len(attributes) == 1, (
            f"FoldedText.{name} must have one property and no setter/deleter"
        )
        assert any(
            isinstance(decorator, ast.Name) and decorator.id == "property"
            for decorator in attributes[0].decorator_list
        ), f"FoldedText.{name} must be a read-only property"


def test_folded_text_stub_constructor_cannot_return() -> None:
    tree = ast.parse(_PYI.read_text(encoding="utf-8"))
    folded = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "FoldedText"
    )
    init = next(
        node
        for node in folded.body
        if isinstance(node, ast.FunctionDef) and node.name == "__init__"
    )
    assert isinstance(init.returns, ast.Name) and init.returns.id == "NoReturn"


def test_inherited_typeddict_is_exempt_from_the_init_requirement() -> None:
    """The guard's TypedDict exemption, by behavior on the real pyi text:
    appending a TypedDict that INHERITS another TypedDict must parse
    without the ``__init__`` demand (it is a type-only declaration like
    its base, and the class name is never in the runtime's value surface
    the defs dict feeds), while appending a plain value class without
    ``__init__`` must still fail."""
    base = _PYI.read_text(encoding="utf-8")

    inherited = base + (
        "\nclass _BaseReport(TypedDict):\n    ok: bool\n"
        "\nclass _ExtendedReport(_BaseReport):\n    extra: int\n"
    )
    defs = _stub_defs(inherited)
    assert "_ExtendedReport" not in defs
    assert "_BaseReport" not in defs

    value_class = base + "\nclass NotATypedDict:\n    pass\n"
    try:
        _stub_defs(value_class)
    except AssertionError as e:
        assert "NotATypedDict" in str(e)
    else:
        raise AssertionError("a plain value class without __init__ was accepted")


def _declared_type_names(source: str | None = None) -> tuple[set[str], set[str]]:
    """Derive ``(public_names, private_names)`` directly from the top-level
    declarations in ``python/tors/_types.py`` (excluding imports and the module
    docstring) so adding a new alias or TypedDict updates the expected set
    automatically instead of requiring hand-maintained lists."""
    tree = ast.parse(source if source is not None else _TYPES_PY.read_text(encoding="utf-8"))
    declared: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        if (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            continue
        if isinstance(node, ast.ClassDef):
            declared.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                assert isinstance(target, ast.Name), (
                    f"tors._types: unsupported assignment target {ast.unparse(target)}"
                )
                declared.add(target.id)
        elif isinstance(node, ast.AnnAssign):
            assert isinstance(node.target, ast.Name), (
                f"tors._types: unsupported annotated target {ast.unparse(node.target)}"
            )
            declared.add(node.target.id)
        elif isinstance(node, ast.TypeAlias):
            declared.add(node.name.id)
        else:
            raise AssertionError(
                f"tors._types: unexpected top-level statement {type(node).__name__}: "
                "teach _declared_type_names how to classify it"
            )
    public = {name for name in declared if not name.startswith("_")}
    private = {
        name
        for name in declared
        if name.startswith("_") and not (name.startswith("__") and name.endswith("__"))
    }
    return public, private


def _stub_type_reexports(source: str | None = None) -> set[str]:
    """Return every symbol explicitly re-exported from ``._types`` in
    ``python/tors/__init__.pyi`` using PEP 484 ``X as X`` spelling."""
    tree = ast.parse(source if source is not None else _PYI.read_text(encoding="utf-8"))
    reexports: set[str] = set()
    for node in tree.body:
        if not (isinstance(node, ast.ImportFrom) and node.level == 1 and node.module == "_types"):
            continue
        for alias in node.names:
            assert alias.name != "*", (
                "python/tors/__init__.pyi must not wildcard-reexport from ._types"
            )
            assert alias.asname == alias.name, (
                f"python/tors/__init__.pyi: {alias.name} must use explicit PEP 484 "
                f"re-export spelling `{alias.name} as {alias.name}`"
            )
            reexports.add(alias.name)
    return reexports


def _assert_stub_reexports_match_types(
    types_source: str | None = None,
    stub_source: str | None = None,
) -> tuple[set[str], set[str]]:
    """Assert ``__init__.pyi`` explicitly re-exports every public declaration in ``_types.py``."""
    public_types, private_types = _declared_type_names(types_source)
    assert public_types, "no public type declarations parsed from tors._types"
    assert private_types, "no private helpers parsed from tors._types"

    stub_reexports = _stub_type_reexports(stub_source)
    assert stub_reexports == public_types, (
        "python/tors/__init__.pyi re-exports from ._types drifted from tors._types: "
        f"missing from stub: {sorted(public_types - stub_reexports)}; "
        f"stale in stub: {sorted(stub_reexports - public_types)}"
    )
    return public_types, private_types


def test_promised_runtime_types_are_importable_from_tors() -> None:
    """Every public type alias and TypedDict defined in ``tors._types`` must
    be explicitly re-exported by both runtime ``tors`` (with ``is`` identity,
    outside ``tors.__all__``) and ``python/tors/__init__.pyi``, while internal
    ``_``-prefixed helpers remain private to ``tors._types``."""
    import tors._types as _types

    public_types, private_types = _assert_stub_reexports_match_types()

    exported = set(tors.__all__)
    missing_runtime = sorted(name for name in public_types if not hasattr(tors, name))
    assert not missing_runtime, (
        f"public types declared in tors._types missing from runtime tors: {missing_runtime}"
    )
    for name in sorted(public_types):
        runtime_value = getattr(tors, name)
        source_value = getattr(_types, name)
        assert runtime_value is source_value, (
            f"tors.{name} is not identical to tors._types.{name}"
        )
        assert name not in exported, f"{name} is a type-only export and must stay out of __all__"

    for private_name in sorted(private_types):
        assert hasattr(_types, private_name), (
            f"tors._types is missing private helper {private_name}"
        )
        assert not hasattr(tors, private_name), f"{private_name} must remain internal to _types"


def test_type_reexport_guard_catches_unexported_additions_and_implicit_imports() -> None:
    """Adding a new public alias to ``tors._types`` without updating
    ``__init__.pyi`` (or importing it without PEP 484 ``as X`` spelling) must
    fail the derived membership check."""
    base_types = _TYPES_PY.read_text(encoding="utf-8")
    base_pyi = _PYI.read_text(encoding="utf-8")

    with pytest.raises(AssertionError, match="PairScore"):
        _assert_stub_reexports_match_types(
            base_types + "\nPairScore = tuple[int, float]\n_InternalScratch = int\n",
            base_pyi,
        )

    _, private_with_helpers = _assert_stub_reexports_match_types(
        base_types + "\n_InternalScratch = int\n__all__ = []\n",
        base_pyi,
    )
    assert "_InternalScratch" in private_with_helpers
    assert "__all__" not in private_with_helpers

    implicit_reexport = base_pyi.replace("Span as Span", "Span", 1)
    assert implicit_reexport != base_pyi, "the mutation did not apply: fix the guard test"
    with pytest.raises(AssertionError, match="Span as Span"):
        _assert_stub_reexports_match_types(base_types, implicit_reexport)
