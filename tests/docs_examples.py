"""Extract and execute the Python examples embedded in the project's Markdown docs.

The docs are the source of truth for their worked examples: each fenced
``python`` block in README.md and docs/** is parsed, its documented output
comments are turned into assertions, and the block is executed against the
built binding.  A docs edit that makes an example stale therefore fails pytest
instead of silently drifting.

The parser understands the conventions the docs already use:

* a value comment directly after an expression or assignment
  (``tors.normalize(...)`` followed by ``# "line one\\n\\nline two"``);
* an inline value comment on the expression line (``tors.grapheme_count(...)
  # 3``);
* a documented exception (``# ValueError: ...`` or a ``Traceback`` block);
* ``print(...)`` followed by its expected line.

Comments are Python-shaped but carry prose explanations (after ``: ...``,
``  (... )``, ``-- ...``), line wrapping, and occasional ``...``
abbreviations.  The matcher parses the longest expected-value prefix, evaluates
enum/class symbols from the public tors surface, and treats ``...`` as an
explicit wildcard only where the docs use it to abbreviate an output.
"""

from __future__ import annotations

import ast
import asyncio
import builtins
import datetime
import hashlib
import importlib
import io
import re
import tokenize
import uuid
from collections.abc import Mapping
from contextlib import redirect_stdout
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

_EXPECTED_NAMES = frozenset({"RFC_4122"})
_EXPECTED_CALL_NAMES = frozenset(
    {
        "datetime.datetime",
        "FurniturePattern",
        "PageGeometry",
        "PageTables",
        "PdfClassification",
        "PdfFormField",
        "PdfOutlineItem",
        "ValueError",
        "TypeError",
    }
)
_EXPECTED_ATTRIBUTE_ROOTS = frozenset({"Format", "PageKind", "Backend", "datetime"})

_EXCEPTION_HEAD = re.compile(
    r"^\s*((?:[A-Za-z_][A-Za-z0-9_]*\.)*"
    r"(?:[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Warning|Interrupt)|Error))"
    r"\s*:\s*(.*)$",
    re.S,
)
_TRACEBACK_HEAD = "Traceback (most recent call last):"


@dataclass(frozen=True)
class DocBlock:
    """One fenced Python block from a Markdown document."""

    source: str
    line: int  # 1-based line number of the first code line
    index: int  # 0-based block index within the source file
    code: str

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.code.encode("utf-8")).hexdigest()[:16]

    @property
    def block_id(self) -> str:
        return f"{self.source}:{self.line}"


def iter_python_blocks(root: Path = ROOT) -> list[DocBlock]:
    """Return every fenced ``python`` block in README.md and docs/**."""
    files = [root / "README.md", *sorted((root / "docs").rglob("*.md"))]
    blocks: list[DocBlock] = []
    for path in files:
        lines = path.read_text(encoding="utf-8").splitlines()
        relative = path.relative_to(root).as_posix()
        index = 0
        cursor = 0
        while cursor < len(lines):
            stripped = lines[cursor].lstrip()
            if stripped.rstrip() == "```python":
                indent = lines[cursor][: len(lines[cursor]) - len(stripped)]
                open_line = cursor + 1
                cursor += 1
                body: list[str] = []
                while cursor < len(lines) and lines[cursor].strip() != "```":
                    line = lines[cursor]
                    if indent and line.startswith(indent):
                        line = line[len(indent) :]
                    body.append(line)
                    cursor += 1
                if cursor >= len(lines):
                    raise ValueError(
                        f"{relative}:{open_line}: unterminated python fence"
                    )
                blocks.append(
                    DocBlock(
                        source=relative,
                        line=open_line + 1,
                        index=index,
                        code="\n".join(body),
                    )
                )
                index += 1
            cursor += 1
    return blocks


# ---------------------------------------------------------------------------
# Expected output parsing


@dataclass(frozen=True)
class ValueExpectation:
    line: int
    source: str  # expected expression text (trimmed prefix)
    node: ast.expr | None  # None when the output is a raw repr-style abbreviation
    raw_text: str


@dataclass(frozen=True)
class ExceptionExpectation:
    line: int
    type_name: str
    message: str
    raw_text: str


@dataclass(frozen=True)
class PrintExpectation:
    line: int
    text: str
    raw_text: str


Expectation = ValueExpectation | ExceptionExpectation | PrintExpectation


@dataclass
class _Comment:
    line: int
    col: int
    text: str


def _comments(code: str) -> tuple[dict[int, _Comment], dict[int, _Comment]]:
    """Map line -> comment for comment-only lines and inline comments."""
    only: dict[int, _Comment] = {}
    inline: dict[int, _Comment] = {}
    source_lines = code.splitlines()
    tokens = tokenize.generate_tokens(io.StringIO(code).readline)
    for token in tokens:
        if token.type != tokenize.COMMENT:
            continue
        row = token.start[0]
        col = token.start[1]
        before = source_lines[row - 1][:col] if row <= len(source_lines) else ""
        comment = _Comment(line=row, col=col, text=token.string)
        if before.strip() == "":
            only[row] = comment
        else:
            inline[row] = comment
    return only, inline


def _strip_comment(text: str) -> str:
    text = text.lstrip()
    if text.startswith("#"):
        text = text[1:]
        if text.startswith(" "):
            text = text[1:]
    return text


def _preprocess_ellipsis_dicts(text: str) -> str:
    """Make ``{"a": 1, ...}`` parseable as an explicit extra-keys wildcard."""
    return re.sub(r",\s*\.\.\.\s*(?=})", ", '__ELLIPSIS__': None", text)


def _is_expected_shape(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        return isinstance(node.operand, ast.Constant) and isinstance(
            node.operand.value, (int, float)
        )
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_is_expected_shape(elt) for elt in node.elts)
    if isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values, strict=True):
            if key is None:
                return False
            if isinstance(key, ast.Constant) and key.value is Ellipsis:
                continue
            if not _is_expected_shape(key) or not _is_expected_shape(value):
                return False
        return True
    if isinstance(node, ast.Name):
        return node.id in _EXPECTED_NAMES
    if isinstance(node, ast.Attribute):
        root: ast.expr = node
        while isinstance(root, ast.Attribute):
            root = root.value
        return isinstance(root, ast.Name) and root.id in _EXPECTED_ATTRIBUTE_ROOTS
    if isinstance(node, ast.Call):
        func = node.func
        name = func.id if isinstance(func, ast.Name) else None
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            name = f"{func.value.id}.{func.attr}"
        if name not in _EXPECTED_CALL_NAMES:
            return False
        return all(_is_expected_shape(arg) for arg in node.args) and all(
            kw.arg is not None and _is_expected_shape(kw.value) for kw in node.keywords
        )
    return False


def _candidate_ends(text: str) -> list[int]:
    candidates = [len(text)]
    candidates.extend(
        index
        for index, char in enumerate(text)
        if char in " \n\t:;,(-\u2014" and index > 0
    )
    return sorted(candidates, reverse=True)


def _parse_value_prefix(text: str) -> tuple[str, ast.expr] | None:
    """Find the longest expected-value expression prefix of ``text``."""
    seen: set[str] = set()
    for end in _candidate_ends(text):
        candidate = text[:end].rstrip()
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        if candidate.endswith((",", ";", ":")):
            continue
        try:
            expression = ast.parse(candidate, mode="eval").body
        except SyntaxError:
            prepared = _preprocess_ellipsis_dicts(candidate)
            if prepared == candidate:
                continue
            try:
                expression = ast.parse(prepared, mode="eval").body
            except SyntaxError:
                continue
        if _is_expected_shape(expression):
            return candidate, expression
    return None


def _raw_expected_prefix(text: str) -> str | None:
    stripped = text.lstrip()
    for name in _EXPECTED_CALL_NAMES:
        prefix = f"{name}("
        if not stripped.startswith(prefix):
            continue
        depth = 0
        for index, char in enumerate(stripped[len(name) :], start=len(name)):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return stripped[: index + 1].strip()
        return stripped.strip()
    return None


def _join_comment_lines(lines: list[str]) -> str:
    pieces = [_strip_comment(line) for line in lines]
    combined = pieces[0]
    for piece in pieces[1:]:
        if piece.startswith(" ") or combined.endswith(" "):
            combined += piece
        else:
            combined += " " + piece
    return combined


def _is_unrecognized_output_node(node: ast.AST) -> bool:
    return isinstance(node, (ast.BinOp, ast.Call, ast.Attribute)) or (
        isinstance(node, ast.Name) and node.id.isupper()
    )


def _is_complete_unrecognized_output_expression(text: str) -> bool:
    parsed = _parse_value_prefix(text)
    if parsed is not None:
        source, _node = parsed
        if text[len(source) :].lstrip().startswith("--"):
            return False
    try:
        expression = ast.parse(text, mode="eval").body
    except SyntaxError:
        return False
    if _is_expected_shape(expression):
        return False
    return any(_is_unrecognized_output_node(node) for node in ast.walk(expression))


def _parse_group(lines: list[str], line_number: int) -> Expectation | None:
    text = _join_comment_lines(lines)
    head = text.lstrip()
    if head.startswith(_TRACEBACK_HEAD):
        remainder = head[len(_TRACEBACK_HEAD) :].strip()
        match = _EXCEPTION_HEAD.match(remainder)
        if match is not None:
            return ExceptionExpectation(
                line=line_number,
                type_name=match.group(1),
                message=" ".join(match.group(2).split()),
                raw_text=text,
            )
        return None
    match = _EXCEPTION_HEAD.match(head)
    if match is not None and "\n" not in match.group(1):
        message = " ".join(match.group(2).split())
        return ExceptionExpectation(
            line=line_number,
            type_name=match.group(1),
            message=message,
            raw_text=text,
        )
    parsed = _parse_value_prefix(text)
    if parsed is not None and not _is_complete_unrecognized_output_expression(text):
        source, node = parsed
        return ValueExpectation(
            line=line_number, source=source, node=node, raw_text=text
        )
    raw = _raw_expected_prefix(text)
    if raw is not None and not _is_complete_unrecognized_output_expression(text):
        return ValueExpectation(line=line_number, source=raw, node=None, raw_text=text)
    return None


def _is_numeric_output(node: ast.expr) -> bool:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        node = node.operand
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, (int, float))
        and not isinstance(node.value, bool)
    )


def _parse_inline(text: str, line_number: int) -> Expectation | None:
    stripped = _strip_comment(text).strip()
    if not stripped or stripped == _TRACEBACK_HEAD:
        return None
    match = _EXCEPTION_HEAD.match(stripped)
    if match is not None and "\n" not in match.group(1):
        return ExceptionExpectation(
            line=line_number,
            type_name=match.group(1),
            message=" ".join(match.group(2).split()),
            raw_text=text,
        )
    parsed = _parse_value_prefix(stripped)
    if parsed is None or _is_complete_unrecognized_output_expression(stripped):
        return None
    source, node = parsed
    remainder = stripped[len(source) :].lstrip()
    if (
        remainder
        and not remainder.startswith((":", ";", ",", "(", "--", "\u2014", "->"))
        and _is_numeric_output(node)
    ):
        return None
    return ValueExpectation(line=line_number, source=source, node=node, raw_text=text)


def _is_unrecognized_output_expression(text: str) -> bool:
    for end in _candidate_ends(text):
        candidate = text[:end].rstrip()
        if not candidate:
            continue
        try:
            expression = ast.parse(candidate, mode="eval").body
        except SyntaxError:
            continue
        nodes = list(ast.walk(expression))
        # A call-shaped prefix is an output even with a free-form explanation,
        # except for big-O complexity notation. Attribute-only prefixes may be
        # prose, such as ``image.data is ...``.
        is_complexity = (
            isinstance(expression, ast.Call)
            and isinstance(expression.func, ast.Name)
            and expression.func.id == "O"
        )
        if is_complexity:
            return False
        if any(isinstance(node, ast.Call) for node in nodes):
            return True
        remainder = text[len(candidate) :].lstrip()
        if remainder and not remainder.startswith(
            (":", ";", ",", "(", "--", "\u2014", "->")
        ):
            continue
        return any(_is_unrecognized_output_node(node) for node in nodes)
    return False


# ---------------------------------------------------------------------------
# Expected value matching


def _normalize_space(text: str) -> str:
    return " ".join(text.split())


def _source_of(value: Any) -> str:
    """Render a runtime value the way the docs spell it in output comments."""
    if isinstance(value, Enum):
        return f"{type(value).__name__}.{value.name}"
    if isinstance(value, tuple):
        items = ", ".join(_source_of(item) for item in value)
        if len(value) == 1:
            items += ","
        return f"({items})"
    if isinstance(value, list):
        return "[" + ", ".join(_source_of(item) for item in value) + "]"
    if isinstance(value, dict):
        items = ", ".join(
            f"{_source_of(key)}: {_source_of(item)}" for key, item in value.items()
        )
        return "{" + items + "}"
    if isinstance(value, (set, frozenset)):
        return "{" + ", ".join(sorted(_source_of(item) for item in value)) + "}"
    return repr(value)


def _pattern_match(pattern: str, actual: str) -> bool:
    if "..." not in pattern:
        return pattern == actual
    parts = pattern.split("...")
    if not actual.startswith(parts[0]):
        return False
    position = len(parts[0])
    for part in parts[1:-1]:
        found = actual.find(part, position)
        if found < 0:
            return False
        position = found + len(part)
    tail = parts[-1]
    return actual.endswith(tail) and len(actual) - len(tail) >= position


def _message_pattern_match(pattern: str, actual: str) -> bool:
    """Match a documented exception message, honoring ``...`` abbreviations."""
    if "..." not in pattern:
        return pattern == actual
    position = 0
    for segment in pattern.split("..."):
        segment = segment.strip()
        if not segment:
            continue
        found = actual.find(segment, position)
        if found < 0:
            return False
        position = found + len(segment)
    return True


def _expected_environment(namespace: Mapping[str, Any]) -> dict[str, Any]:
    import tors
    import tors.documents

    environment: dict[str, Any] = {}
    for module in (tors, tors.documents):
        for name in dir(module):
            if name.startswith("_"):
                continue
            environment[name] = getattr(module, name)
    environment.update(
        {
            name: getattr(uuid, name)
            for name in dir(uuid)
            if not name.startswith("_")
        }
    )
    environment["datetime"] = datetime
    environment["uuid"] = uuid
    environment["tors"] = tors
    environment.update(namespace)
    return environment


def _eval_expected(node: ast.expr, environment: Mapping[str, Any]) -> tuple[bool, Any]:
    try:
        expression = ast.Expression(body=node)
        ast.fix_missing_locations(expression)
        return True, eval(compile(expression, "<docs-expected>", "eval"), dict(environment))
    except Exception:  # noqa: BLE001  # expected-expression evaluation falls back to repr
        return False, None


def _sequence_matches(
    items: list[ast.expr],
    actual: tuple[Any, ...] | list[Any],
    environment: Mapping[str, Any],
    expected_source: str,
) -> bool:
    # Track every actual position reachable after each expected item. An
    # ellipsis expands that set to every later position, including zero items.
    positions = {0}
    for item in items:
        if isinstance(item, ast.Constant) and item.value is Ellipsis:
            positions = set(range(min(positions), len(actual) + 1))
            continue
        positions = {
            position + 1
            for position in positions
            if position < len(actual)
            and _node_matches(item, actual[position], environment, expected_source)
        }
        if not positions:
            return False
    return len(actual) in positions


def _node_matches(
    node: ast.expr,
    actual: Any,
    environment: Mapping[str, Any],
    expected_source: str,
) -> bool:
    if isinstance(node, ast.Constant):
        expected = node.value
        if expected is Ellipsis:
            return True
        if isinstance(expected, str) and isinstance(actual, str):
            return _pattern_match(expected, actual)
        if isinstance(expected, bool) or isinstance(actual, bool):
            return type(actual) is type(expected) and actual == expected
        if isinstance(expected, bytes) or isinstance(actual, bytes):
            return type(actual) is type(expected) and actual == expected
        if isinstance(expected, (int, float)) or isinstance(actual, (int, float)):
            return type(actual) is type(expected) and actual == expected
        return bool(actual == expected)
    if isinstance(node, ast.UnaryOp):
        ok, expected = _eval_expected(node, environment)
        return ok and type(actual) is type(expected) and actual == expected
    if isinstance(node, ast.Tuple):
        return isinstance(actual, tuple) and _sequence_matches(
            list(node.elts), actual, environment, expected_source
        )
    if isinstance(node, ast.List):
        return isinstance(actual, list) and _sequence_matches(
            list(node.elts), actual, environment, expected_source
        )
    if isinstance(node, ast.Set):
        if not isinstance(actual, set):
            return False
        extra_allowed = any(
            isinstance(item, ast.Constant) and item.value is Ellipsis
            for item in node.elts
        )
        items = [
            item
            for item in node.elts
            if not (isinstance(item, ast.Constant) and item.value is Ellipsis)
        ]
        if len(actual) < len(items) or (not extra_allowed and len(actual) != len(items)):
            return False
        remaining = list(actual)
        for item in items:
            for index, candidate in enumerate(remaining):
                if _node_matches(item, candidate, environment, expected_source):
                    remaining.pop(index)
                    break
            else:
                return False
        return extra_allowed or not remaining
    if isinstance(node, ast.Dict):
        if not isinstance(actual, dict):
            return False
        extra_allowed = False
        for key_node, value_node in zip(node.keys, node.values, strict=True):
            if key_node is None:
                return False
            if isinstance(key_node, ast.Constant) and key_node.value is Ellipsis:
                extra_allowed = True
                continue
            if (
                isinstance(key_node, ast.Constant)
                and key_node.value == "__ELLIPSIS__"
                and isinstance(value_node, ast.Constant)
                and value_node.value is None
            ):
                extra_allowed = True
                continue
            if not isinstance(key_node, ast.Constant):
                ok, expected_key = _eval_expected(key_node, environment)
                if not ok:
                    return False
                key_node = ast.Constant(value=expected_key)
            expected_key = key_node.value
            if expected_key not in actual:
                return False
            if not _node_matches(
                value_node, actual[expected_key], environment, expected_source
            ):
                return False
        if not extra_allowed:
            expected_keys = len(node.keys)
            if len(actual) != expected_keys:
                return False
        return True
    if isinstance(node, ast.Attribute):
        ok, expected = _eval_expected(node, environment)
        return ok and actual is expected or (ok and actual == expected)
    if isinstance(node, ast.Name):
        ok, expected = _eval_expected(node, environment)
        return ok and actual == expected
    if isinstance(node, ast.Call):
        func = node.func
        func_name = (
            f"{func.value.id}.{func.attr}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
            else func.id
            if isinstance(func, ast.Name)
            else ""
        )
        if func_name == "datetime.datetime":
            ok, expected = _eval_expected(node, environment)
            return ok and actual == expected
        actual_source = _source_of(actual)
        try:
            actual_node = ast.parse(actual_source, mode="eval").body
        except SyntaxError:
            actual_node = None
        if isinstance(actual_node, ast.Call):
            return ast.unparse(node) == ast.unparse(actual_node)
        normalized_expected = _normalize_space(expected_source)
        normalized_actual = _normalize_space(actual_source)
        return _pattern_match(normalized_expected, normalized_actual)
    ok, expected = _eval_expected(node, environment)
    return ok and actual == expected


def _value_matches(
    expectation: ValueExpectation,
    actual: Any,
    environment: Mapping[str, Any],
) -> bool:
    if isinstance(actual, BaseException):
        if expectation.node is not None and isinstance(expectation.node, ast.Call):
            ok, expected = _eval_expected(expectation.node, environment)
            if ok and isinstance(expected, BaseException):
                return type(actual) is type(expected) and _message_pattern_match(
                    _normalize_space(str(expected)), _normalize_space(str(actual))
                )
        normalized_expected = _normalize_space(expectation.source)
        normalized_actual = _normalize_space(repr(actual))
        return _pattern_match(normalized_expected, normalized_actual)
    if expectation.node is not None:
        return _node_matches(
            expectation.node, actual, environment, expectation.source
        )
    normalized_expected = _normalize_space(expectation.source)
    normalized_actual = _normalize_space(_source_of(actual))
    return _pattern_match(normalized_expected, normalized_actual)


def _resolve_exception_type(
    type_name: str, namespace: Mapping[str, Any]
) -> type[BaseException]:
    if "." in type_name:
        module_name, attribute = type_name.rsplit(".", 1)
        try:
            candidate: Any = importlib.import_module(module_name)
            resolved = getattr(candidate, attribute)
        except (ImportError, AttributeError):
            resolved = getattr(builtins, type_name, None)
    else:
        resolved = namespace.get(type_name, getattr(builtins, type_name, None))
    if isinstance(resolved, type) and issubclass(resolved, BaseException):
        return resolved
    raise AssertionError(f"unknown expected exception type: {type_name}")


def _exception_matches(
    expectation: ExceptionExpectation,
    error: BaseException,
    namespace: Mapping[str, Any],
) -> tuple[bool, str]:
    expected_type = _resolve_exception_type(expectation.type_name, namespace)
    if not isinstance(error, expected_type):
        return False, (
            f"expected {expectation.type_name}, raised "
            f"{type(error).__module__}.{type(error).__qualname__}: {error}"
        )
    actual_message = _normalize_space(str(error))
    expected_message = _normalize_space(expectation.message)
    if not _message_pattern_match(expected_message, actual_message):
        return False, f"message mismatch: expected {expectation.message!r}, got {str(error)!r}"
    return True, ""


# ---------------------------------------------------------------------------
# Block transformation and execution


@dataclass
class _Execution:
    block: DocBlock
    namespace: dict[str, Any]
    expectations: list[Expectation] = field(default_factory=list)
    checks: int = 0
    expressions: dict[int, str] = field(default_factory=dict)
    checked: set[int] = field(default_factory=set)

    def add_expectation(self, expectation: Expectation, expression: str) -> int:
        index = len(self.expectations)
        self.expectations.append(expectation)
        self.expressions[index] = expression
        return index

    def _record_check(self, index: int) -> None:
        self.checks += 1
        self.checked.add(index)

    def finish(self) -> int:
        unchecked = [
            (index, expectation)
            for index, expectation in enumerate(self.expectations)
            if index not in self.checked
        ]
        if unchecked:
            details = "\n".join(
                f"  code line {self.block.line + expectation.line - 1} "
                f"for `{self.expressions.get(index, '')}`: "
                f"{expectation.raw_text.strip()!r}"
                for index, expectation in unchecked
            )
            raise AssertionError(
                f"{self.block.block_id}: documented output was never checked "
                f"because its statement did not run:\n{details}"
            )
        return self.checks

    def check_value(self, actual: Any, index: int) -> None:
        expectation = self.expectations[index]
        if not isinstance(expectation, ValueExpectation):
            raise AssertionError("internal: expected a value expectation")
        environment = _expected_environment(self.namespace)
        if not _value_matches(expectation, actual, environment):
            preceding = self.expressions.get(index, "")
            raise AssertionError(
                f"{self.block.block_id}: output mismatch at code line "
                f"{self.block.line + expectation.line - 1} for `{preceding}`\n"
                f"  documented: {expectation.raw_text.strip()!r}\n"
                f"  actual:     {_source_of(actual)!r}"
            )
        self._record_check(index)

    def check_print(self, call: Any, index: int) -> None:
        expectation = self.expectations[index]
        if not isinstance(expectation, PrintExpectation):
            raise AssertionError("internal: expected a print expectation")
        output = io.StringIO()
        with redirect_stdout(output):
            call()
        actual_text = output.getvalue()
        if actual_text.endswith("\n"):
            actual_text = actual_text[:-1]
        if not _pattern_match(
            _normalize_space(expectation.text), _normalize_space(actual_text)
        ):
            raise AssertionError(
                f"{self.block.block_id}: printed output mismatch at code line "
                f"{self.block.line + expectation.line - 1}\n"
                f"  documented: {expectation.raw_text.strip()!r}\n"
                f"  actual:     {actual_text.strip()!r}"
            )
        self._record_check(index)

    def check_raises(self, call: Any, index: int) -> None:
        expectation = self.expectations[index]
        if not isinstance(expectation, ExceptionExpectation):
            raise AssertionError("internal: expected an exception expectation")
        try:
            call()
        except Exception as error:  # noqa: BLE001  # compared against the documented type
            matches, reason = _exception_matches(expectation, error, self.namespace)
            if not matches:
                raise AssertionError(
                    f"{self.block.block_id}: exception mismatch at code line "
                    f"{self.block.line + expectation.line - 1}\n"
                    f"  documented: {expectation.raw_text.strip()!r}\n"
                    f"  {reason}"
                ) from error
            self._record_check(index)
            return
        raise AssertionError(
            f"{self.block.block_id}: expected {expectation.type_name} at code line "
            f"{self.block.line + expectation.line - 1} for "
            f"`{self.expressions.get(index, '')}` but nothing was raised"
        )


def _expression_source(block: DocBlock, node: ast.AST) -> str:
    lines = block.code.splitlines()
    start = getattr(node, "lineno", 1)
    end = getattr(node, "end_lineno", start)
    if start == end:
        return lines[start - 1].strip()
    return " ".join(line.strip() for line in lines[start - 1 : end])


def _displayable_statement(stmt: ast.stmt) -> bool:
    return isinstance(stmt, (ast.Expr, ast.Assign, ast.AugAssign, ast.AnnAssign))


def _target_expression(target: ast.expr) -> ast.expr:
    if isinstance(target, ast.Name):
        return ast.Name(id=target.id, ctx=ast.Load())
    if isinstance(target, ast.Attribute):
        return ast.Attribute(value=target.value, attr=target.attr, ctx=ast.Load())
    if isinstance(target, ast.Subscript):
        return ast.Subscript(value=target.value, slice=target.slice, ctx=ast.Load())
    if isinstance(target, (ast.Tuple, ast.List)):
        return ast.Tuple(
            elts=[_target_expression(elt) for elt in target.elts], ctx=ast.Load()
        )
    raise TypeError(f"unsupported assignment target: {type(target).__name__}")


def _location_of(node: ast.AST, template: ast.AST) -> ast.AST:
    return ast.copy_location(node, template)


class _BlockTransformer:
    def __init__(self, execution: _Execution) -> None:
        self.execution = execution
        self.block = execution.block
        self.only_comments, self.inline_comments = _comments(self.block.code)

    def expected_for(self, stmt: ast.stmt) -> Expectation | None:
        if not _displayable_statement(stmt):
            return None
        end = getattr(stmt, "end_lineno", None)
        if end is None:
            return None
        group_lines: list[str] = []
        line = end + 1
        while line in self.only_comments:
            group_lines.append(self.only_comments[line].text)
            line += 1
        is_print = (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, ast.Name)
            and stmt.value.func.id == "print"
        )
        if group_lines:
            if is_print:
                raw_text = _join_comment_lines(group_lines)
                return PrintExpectation(
                    line=end + 1,
                    text=raw_text.strip(),
                    raw_text=raw_text,
                )
            expected = _parse_group(group_lines, end + 1)
            if expected is not None:
                return expected
            text = _join_comment_lines(group_lines)
            if _is_unrecognized_output_expression(text):
                raise AssertionError(
                    f"{self.block.block_id}: unrecognized documented output at "
                    f"code line {self.block.line + end}: {text!r}"
                )
        inline = self.inline_comments.get(end)
        if inline is not None:
            if is_print:
                raw_text = _strip_comment(inline.text).strip()
                if raw_text:
                    return PrintExpectation(
                        line=end,
                        text=raw_text,
                        raw_text=raw_text,
                    )
            expected = _parse_inline(inline.text, end)
            if expected is not None:
                return expected
            text = _strip_comment(inline.text).strip()
            if _is_unrecognized_output_expression(text):
                raise AssertionError(
                    f"{self.block.block_id}: unrecognized documented output at "
                    f"code line {self.block.line + end - 1}: {text!r}"
                )
        return None

    def transform_block(self, module: ast.Module) -> ast.Module:
        module.body = self._transform_statements(module.body)
        return module

    def _transform_statements(self, statements: list[ast.stmt]) -> list[ast.stmt]:
        transformed: list[ast.stmt] = []
        for stmt in statements:
            self._transform_compound(stmt)
            expected = self.expected_for(stmt)
            if expected is None:
                transformed.append(stmt)
                continue
            transformed.extend(self._replace_statement(stmt, expected))
        return transformed

    def _transform_compound(self, stmt: ast.stmt) -> None:
        for field_name in ("body", "orelse", "finalbody"):
            body = getattr(stmt, field_name, None)
            if isinstance(body, list):
                setattr(stmt, field_name, self._transform_statements(body))
        if isinstance(stmt, ast.Try):
            for handler in stmt.handlers:
                handler.body = self._transform_statements(handler.body)
        if isinstance(stmt, ast.Match):
            for case in stmt.cases:
                case.body = self._transform_statements(case.body)

    def _call(self, helper: str, args: list[ast.expr], template: ast.AST) -> ast.stmt:
        call = ast.Call(
            func=ast.Name(id=helper, ctx=ast.Load()),
            args=args,
            keywords=[],
        )
        return _location_of(ast.Expr(value=call), template)

    def _replace_statement(
        self, stmt: ast.stmt, expected: Expectation
    ) -> list[ast.stmt]:
        expression_source = _expression_source(self.block, stmt)
        if isinstance(expected, ExceptionExpectation):
            if not isinstance(stmt, ast.Expr):
                raise AssertionError(
                    f"{self.block.block_id}: expected-exception comment on a "
                    f"non-expression statement at code line "
                    f"{self.block.line + expected.line - 1}"
                )
            index = self.execution.add_expectation(expected, expression_source)
            lambda_node = ast.Lambda(
                args=ast.arguments(
                    posonlyargs=[],
                    args=[],
                    kwonlyargs=[],
                    kw_defaults=[],
                    defaults=[],
                ),
                body=stmt.value,
            )
            return [
                self._call(
                    "__docs_check_raises__",
                    [lambda_node, ast.Constant(value=index)],
                    stmt,
                )
            ]
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, ast.Name)
            and stmt.value.func.id == "print"
            and isinstance(expected, PrintExpectation)
        ):
            index = self.execution.add_expectation(expected, expression_source)
            lambda_node = ast.Lambda(
                args=ast.arguments(
                    posonlyargs=[],
                    args=[],
                    kwonlyargs=[],
                    kw_defaults=[],
                    defaults=[],
                ),
                body=stmt.value,
            )
            return [
                self._call(
                    "__docs_check_print__",
                    [lambda_node, ast.Constant(value=index)],
                    stmt,
                )
            ]
        if not isinstance(expected, ValueExpectation):
            return [stmt]
        index = self.execution.add_expectation(expected, expression_source)
        check_index = ast.Constant(value=index)
        if isinstance(stmt, ast.Expr):
            return [
                self._call(
                    "__docs_check_value__",
                    [stmt.value, check_index],
                    stmt,
                )
            ]
        if isinstance(stmt, (ast.Assign, ast.AugAssign)):
            target = stmt.targets[0] if isinstance(stmt, ast.Assign) else stmt.target
            actual = _target_expression(target)
            check = self._call(
                "__docs_check_value__", [actual, check_index], stmt
            )
            return [stmt, check]
        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is None:
                actual = _target_expression(stmt.target)
                return [
                    self._call(
                        "__docs_check_value__", [actual, check_index], stmt
                    )
                ]
            actual = _target_expression(stmt.target)
            check = self._call(
                "__docs_check_value__", [actual, check_index], stmt
            )
            return [stmt, check]
        return [stmt]


def execute_block(block: DocBlock, namespace: dict[str, Any]) -> int:
    """Execute one block in ``namespace`` and verify its documented outputs.

    Returns the number of documented assertions checked.
    """
    try:
        tree = ast.parse(block.code, filename=f"{block.source}:{block.line}")
    except SyntaxError as error:
        raise AssertionError(
            f"{block.block_id}: python block is not parseable: {error}"
        ) from error
    execution = _Execution(block=block, namespace=namespace)
    try:
        transformed = _BlockTransformer(execution).transform_block(tree)
        ast.fix_missing_locations(transformed)
    except SyntaxError as error:
        raise AssertionError(
            f"{block.block_id}: python block is not parseable: {error}"
        ) from error
    namespace.setdefault("__name__", "docs_example")
    previous = {
        name: namespace.get(name)
        for name in (
            "__docs_check_value__",
            "__docs_check_print__",
            "__docs_check_raises__",
        )
    }
    namespace["__docs_check_value__"] = execution.check_value
    namespace["__docs_check_print__"] = execution.check_print
    namespace["__docs_check_raises__"] = execution.check_raises
    try:
        code = compile(
            transformed,
            f"{block.source}:{block.line}",
            "exec",
            flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT,
        )
        result = eval(code, namespace, namespace)
        if asyncio.iscoroutine(result):
            asyncio.run(result)
    finally:
        for name, value in previous.items():
            if value is None:
                namespace.pop(name, None)
            else:
                namespace[name] = value
    return execution.finish()


def is_declaration_block(block: DocBlock) -> bool:
    """Whether a block is an API signature/type declaration, not an example."""
    try:
        tree = ast.parse(block.code)
    except SyntaxError:
        return False
    return _is_declaration_tree(tree)


def _is_declaration_tree(tree: ast.Module) -> bool:
    if not tree.body:
        return True
    return all(_is_declaration_statement(stmt) for stmt in tree.body)


def _is_declaration_statement(stmt: ast.stmt) -> bool:
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return _is_signature_body(stmt.body)
    if isinstance(stmt, ast.ClassDef):
        return all(
            _is_declaration_statement(child)
            or isinstance(child, (ast.Assign, ast.AnnAssign))
            and _is_enum_class(stmt)
            for child in stmt.body
        )
    if isinstance(stmt, ast.AnnAssign):
        return stmt.value is None
    if isinstance(stmt, ast.Import | ast.ImportFrom):
        return False
    return False


def _is_signature_body(body: list[ast.stmt]) -> bool:
    statements = [
        stmt
        for stmt in body
        if not (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        )
    ]
    if len(statements) != 1:
        return False
    only = statements[0]
    if isinstance(only, ast.Pass):
        return True
    return (
        isinstance(only, ast.Expr)
        and isinstance(only.value, ast.Constant)
        and only.value.value is Ellipsis
    )


def _is_enum_class(node: ast.ClassDef) -> bool:
    return any(
        (isinstance(base, ast.Name) and base.id in {"Enum", "StrEnum", "IntEnum"})
        or (
            isinstance(base, ast.Attribute)
            and base.attr in {"Enum", "StrEnum", "IntEnum"}
        )
        for base in node.bases
    )
