"""Regenerate ``python/tors/aio.pyi`` from ``python/tors/__init__.pyi``.

The async facade's signatures are the sync signatures with ``async def``
in place of ``def`` and the same return annotation (an ``async def``
function's annotation is what awaiting it resolves to, not
``Awaitable[T]``; that describes the coroutine object itself, not its
result); deriving the stub from the sync stub keeps the two from
drifting apart, and ``tests/test_aio.py`` fails loudly if the committed
artifact is stale (regenerate with this script as part of the same
change that touches the sync stub).

Only the curated large-input functions named in ``tors.aio._WRAPPED``
are translated (see ``tors/aio.py``'s module docstring for why the rest
of ``tors`` intentionally has no async twin: most functions are cheap
enough that a thread hop would cost more than the call itself). Only the
signatures travel: the extraction is each function's decorators plus its
``def`` lines (``lines[first_line - 1 : node.end_lineno]``, where
``first_line`` is the earliest decorator line), so the sync stub's
comments stay in the sync stub and the generated ``aio.pyi`` carries no
comments at all. A decorator has to travel with its ``def``: dropping
``@overload`` would turn an overload set into two same-named ``async def``
declarations, which is a redefinition, not an overload (ruff's F811 and
pyright both reject it). The count this module reports is distinct
function names, not ``def`` nodes, so one overload set counts once.

The translated text is piped through ``ruff format`` (the repo's
formatter, a dev-group dependency, invoked as ``python -m ruff``)
before it is returned or written: the emitted artifact is
ruff-format-clean by construction, so the committed stub, the
generator, and the formatter can never disagree about style: the
freshness gate in ``tests/test_aio.py`` compares this function's output
against the committed file, and both sides are the formatted spelling.
"""

from __future__ import annotations

import ast
import re
import subprocess
import sys
from pathlib import Path

SYNC_STUB = Path(__file__).resolve().parent.parent / "python" / "tors" / "__init__.pyi"
ASYNC_STUB = Path(__file__).resolve().parent.parent / "python" / "tors" / "aio.pyi"


def _ruff_format(text: str) -> str:
    """Run ``ruff format`` over ``text`` as if it were ``aio.pyi``.

    ``--stdin-filename`` makes ruff apply the ``.pyi`` spacing rules (zero
    blank lines between top-level defs) and the project's ``pyproject.toml``
    config, so the output is exactly what formatting the committed file in
    place would produce. Raises ``RuntimeError`` rather than emitting an
    unformatted stub if ruff is missing or refuses the input: a stale or
    malformed artifact must never be written silently.
    """
    # Fixed argv, no shell, the repo's own formatter — then the repo's
    # own check --fix (the import-sort fixer merges the multi-line
    # `from tors import` header the type-layer import emits): the
    # emitted artifact must be CHECK-clean, not merely format-clean —
    # the freshness pin compares against exactly this pipeline.
    proc = subprocess.run(
        [sys.executable, "-m", "ruff", "format", "--stdin-filename", str(ASYNC_STUB), "-"],
        input=text,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"ruff format failed (rc={proc.returncode}) while generating {ASYNC_STUB}: "
            f"{proc.stderr.strip()}"
        )
    fixed = subprocess.run(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--fix",
            "--stdin-filename",
            str(ASYNC_STUB),
            "-",
        ],
        input=proc.stdout,
        capture_output=True,
        text=True,
        check=False,
    )
    if fixed.returncode != 0:
        raise RuntimeError(
            f"ruff check --fix failed (rc={fixed.returncode}) while generating "
            f"{ASYNC_STUB}: {fixed.stderr.strip()}"
        )
    return fixed.stdout


def _spells_name(node: ast.FunctionDef, name: str) -> bool:
    """Whether one sync stub signature's annotations spell a given bare
    name (``Any``, ``Hashable``).

    Walks the annotation subtrees (parameters, type-parameter bounds, and
    return) only: a comment or docstring elsewhere in the source may name the
    type in prose, and the header must import a name exactly when a signature
    needs it (an unused import in the stub is as stale as a missing one).
    """
    args = node.args
    annotations = [
        *(arg.annotation for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]),
        args.vararg.annotation if args.vararg else None,
        args.kwarg.annotation if args.kwarg else None,
        *(tp.bound for tp in node.type_params if isinstance(tp, ast.TypeVar)),
        node.returns,
    ]
    for annotation in annotations:
        if annotation is None:
            continue
        for sub in ast.walk(annotation):
            if (isinstance(sub, ast.Name) and sub.id == name) or (
                isinstance(sub, ast.Attribute) and sub.attr == name
            ):
                return True
    return False


def _spells_any(node: ast.FunctionDef) -> bool:
    return _spells_name(node, "Any")


def _is_overload(node: ast.FunctionDef) -> bool:
    """Whether one sync stub def is a ``@overload`` declaration (bare name or
    ``typing.overload``): its decorator line has to travel with the ``def``."""
    return any(
        (isinstance(decorator, ast.Name) and decorator.id == "overload")
        or (isinstance(decorator, ast.Attribute) and decorator.attr == "overload")
        for decorator in node.decorator_list
    )


def _first_source_line(node: ast.FunctionDef) -> int:
    """The ``def`` line, or the earliest decorator line when the def is
    decorated (``ast`` reports ``lineno`` at the ``def`` itself)."""
    return min([node.lineno, *(decorator.lineno for decorator in node.decorator_list)])


def _translate(source: str, wrapped: frozenset[str]) -> tuple[str, int]:
    tree = ast.parse(source)
    lines = source.split("\n")
    # The body is collected first so the import header can react to it:
    # `Any` travels only when a translated signature actually spells it
    # (the repair family's `dict[str, Any] | bool | JsonSchemaModel` schema
    # annotations); an unused import in the stub is as stale as a missing
    # one, and ruff's F401/F821 gates read this file.
    body: list[str] = []
    translated_names: set[str] = set()
    needs_any = False
    needs_hashable = False
    needs_overload = False
    used_type_names: set[str] = set()

    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or node.name not in wrapped:
            continue
        first_line = _first_source_line(node)
        chunk = "\n".join(lines[first_line - 1 : node.end_lineno]).rstrip()
        chunk = re.sub(
            rf"(?m)^def {re.escape(node.name)}\b", f"async def {node.name}", chunk, count=1
        )
        body.append(chunk)
        body.append("")
        body.append("")
        translated_names.add(node.name)
        needs_any = needs_any or _spells_any(node)
        needs_hashable = needs_hashable or _spells_name(node, "Hashable")
        needs_overload = needs_overload or _is_overload(node)
        # The sync stub's type-layer names (the public aliases, TypedDicts,
        # and protocols re-exported by ``__init__.pyi``): a translated
        # signature that spells one must import it — the generated stub is a
        # standalone module, and ruff's F821 gate reads it. Word-boundary
        # match: a name must appear as ITSELF, not as a substring of another
        # identifier.

        for type_name in (
            "CandidatePairs",
            "DuplicatePolicy",
            "JSONValue",
            "JsonSchemaModel",
            "Span",
            "ScrubPiiReport",
            "ScrubSecretsReport",
            "SecretRuleName",
            "SecretRulePreset",
            "LogRuleName",
            "LogRulePreset",
            "PiiRuleName",
            "LimitExceededAction",
            "RepairAction",
            "DedupResult",
            "FoldMode",
            "FoldWithOffsetsMode",
            "FoldedText",
            "GroundingResult",
            "SentenceGrounding",
            "ChunkQuality",
            "ContentHashSpec",
            "MarkdownChunk",
            "GroundingReport",
            "TokenAlignment",
            "WordFilter",
        ):
            if re.search(rf"\b{type_name}\b", chunk):
                used_type_names.add(type_name)
    # The collections.abc names travel only when a translated signature
    # spells them (the same freshness rule as Any below: an unused
    # import in the stub is as stale as a missing one); the scan runs
    # inline in the header build below.
    typing_names = (["Any"] if needs_any else []) + ["Literal"]
    if needs_overload:
        typing_names.append("overload")
    header = [
        '"""The awaitable spellings of tors\'s large-input functions (see',
        "``tors/aio.py`` for which functions and why only these). Signatures",
        "mirror ``__init__.pyi`` exactly, ``async def`` in place of ``def`` and",
        "the bare resolved type in place of the return annotation (an",
        "``async def`` function's annotation is what awaiting it resolves to,",
        "not ``Awaitable[T]``, which describes the coroutine object itself,",
        "not its result). This stub is generated by ``tools/gen_aio_stub.py``",
        "and checked against the sync stub by ``tests/test_aio.py``.",
        '"""',
        "",
        "from collections.abc import "
        + ", ".join(
            sorted(
                {
                    "Sequence",
                    *(["Hashable"] if needs_hashable else []),
                    *{
                        name
                        for name in ("Callable", "Iterable", "Iterator", "Mapping", "Sequence")
                        if re.search(rf"\b{name}\b", "\n".join(body))
                    },
                }
            )
        ),
        f"from typing import {', '.join(typing_names)}",
        "",
        "from tors import CompiledLemmaDict, StemmerLanguage",
    ]
    if used_type_names:
        # Sorted after the two always-imported names: the import is
        # emitted only when a translated signature spells one, so the
        # stub carries no unused type import (F401's gate reads it).
        header.append(
            f"from tors import {', '.join(sorted(used_type_names))}"
        )
    header.append("")
    out: list[str] = header
    out.extend(body)
    raw = "\n".join(out).rstrip("\n") + "\n"
    return _ruff_format(raw), len(translated_names)


def main() -> None:
    from tors.aio import _WRAPPED

    source = SYNC_STUB.read_text(encoding="utf-8")
    text, count = _translate(source, frozenset(_WRAPPED))
    ASYNC_STUB.write_text(text, encoding="utf-8")
    print(f"written {ASYNC_STUB}: {count} async signatures")


if __name__ == "__main__":
    main()
