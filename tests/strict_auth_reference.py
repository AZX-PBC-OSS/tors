"""Cohesive strict-auth punctuation, container-bracket, and wrapper-JSON oracle helpers.

Imported and re-exported by ``tests/reference.py``. Kept cache-free for bracket
structure so any stale-cache or swap bug in the live Rust scanner fails
differential parity.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Final, Literal, NamedTuple

_QuoteFrame = tuple[bool, str]

Role = Literal["initial", "after_resolved_prefix"]


class _StrictFrameContext(NamedTuple):
    frame_start: int
    role: Role
    comma_blocks_eq: bool


class _FrameRunScanState:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.stack: list[tuple[int, int]] | None = None
        self.amp_count = 0
        self.all_closers_matched = True
        self.saw_matched_closer = False
        self.saw_comma = False


_ROLE_INITIAL: Final[Role] = "initial"
_ROLE_AFTER_RESOLVED_PREFIX: Final[Role] = "after_resolved_prefix"
_BRACKET_CLEAN = 0
_BRACKET_AFTER_CLOSED_ITEM = 1
_BRACKET_DIRTY = 2
_QUOTE_BARRIER = (-1, 0)
_BRACKET_OPENERS = {"(": 0, "[": 1, "{": 2, "<": 3}
_BRACKET_CLOSERS = {")": 0, "]": 1, "}": 2, ">": 3}
_BRACKET_VALID_LEFT = frozenset("\r\n \t=:,;([{<\"'")


def _skip_hspace(text: str, i: int) -> int:
    """``[ \t]*`` forward: the horizontal whitespace these grammars allow
    (never a newline, so no arm crosses a line)."""
    while i < len(text) and text[i] in " \t":
        i += 1
    return i


def _skip_json_ws(text: str, i: int, allow_escaped_ws: bool) -> int:
    """Horizontal whitespace plus, when ``allow_escaped_ws`` is set, the
    two-byte repr whitespace escapes (``\\n``, ``\\r``, ``\\t``) that flattened
    pretty JSON uses between tokens inside a repr-wrapped record."""
    n = len(text)
    while i < n:
        if text[i] in " \t":
            i += 1
        elif (
            allow_escaped_ws
            and text[i] == "\\"
            and i + 1 < n
            and text[i + 1] in "nrt"
        ):
            i += 2
        else:
            break
    return i


def _skip_serialized_json_ws(text: str, i: int, arity: int) -> int:
    """Skip JSON whitespace whose escapes may belong to outer serializers."""
    n = len(text)
    while i < n:
        if text[i] in " \t":
            i += 1
            continue
        if text[i] != "\\":
            break
        run_start = i
        while i < n and text[i] == "\\":
            i += 1
        slashes = i - run_start
        outer_escape = slashes <= arity or (
            arity > 0 and slashes > 0 and slashes & (slashes - 1) == 0
        )
        if outer_escape and text[i : i + 1] in ("n", "r", "t"):
            i += 1
            continue
        return run_start
    return i


def _has_odd_preceding_backslashes_since(text: str, pos: int, floor: int = 0) -> bool:
    """Whether ``pos`` is preceded (down to ``floor``) by an odd run of
    backslashes."""
    count = 0
    i = pos
    while i > floor and text[i - 1] == "\\":
        count += 1
        i -= 1
    return count % 2 == 1


def _quote_frame_at(text: str, index: int) -> tuple[_QuoteFrame, int] | None:
    """The quote frame starting at ``index`` and the characters it spans: a
    plain ``"``/``'`` (length 1) or a singly escaped ``\\"``/``\\'`` (length 2).
    A double-escaped ``\\\\"`` returns ``None``."""
    if index >= len(text):
        return None
    if text[index] in "\"'":
        return ((False, text[index]), 1)
    if text[index] == "\\" and index + 1 < len(text) and text[index + 1] in "\"'":
        return ((True, text[index + 1]), 2)
    return None


def _quote_frame_before(
    text: str, at: int, floor: int = 0
) -> tuple[_QuoteFrame, int] | None:
    """The quote frame ending at ``at`` (bounded below by ``floor``) and the
    characters it spans: plain (length 1) for even preceding backslashes
    (including ``\\\\"``) or escaped (length 2) for odd preceding backslashes
    (such as ``\\"`` or ``\\\\\\"``)."""
    if at <= floor or text[at - 1] not in "\"'":
        return None
    if _has_odd_preceding_backslashes_since(text, at - 1, floor):
        return ((True, text[at - 1]), 2)
    return ((False, text[at - 1]), 1)


def _skip_quote_frame(text: str, i: int) -> int:
    """An optional quote frame ``(?:\\?["'])?`` after a key or separator: the
    index past it."""
    frame = _quote_frame_at(text, i)
    return i if frame is None else i + frame[1]


def _json_escape_end(text: str, pos: int, quote: str, limit: int) -> int | None:
    """End of one JSON or Python-repr escape after its backslash."""
    if pos >= limit:
        return None
    char = text[pos]
    if quote == '"':
        simple = char in "\"'\\/bfnrt"
    else:
        simple = char in '"\'\\/abfnrtv'
    if simple:
        return pos + 1
    if quote == "'" and char in "01234567":
        end = pos + 1
        while end < limit and end < pos + 3 and text[end] in "01234567":
            end += 1
        return end
    if char == "u":
        digits = 4
    elif quote == "'" and char == "x":
        digits = 2
    elif quote == "'" and char == "U":
        digits = 8
    else:
        return None
    end = pos + 1 + digits
    if end > limit or any(
        char not in "0123456789abcdefABCDEF" for char in text[pos + 1 : end]
    ):
        return None
    return end


def _json_string_content_is_valid(text: str, start: int, end: int, quote: str) -> bool:
    """Whether closed JSON/repr string content has valid controls/escapes."""
    i = start
    while i < end:
        char = text[i]
        if ord(char) < 0x20:
            return False
        if char != "\\":
            i += 1
            continue
        next_pos = _json_escape_end(text, i + 1, quote, end)
        if next_pos is None:
            return False
        i = next_pos
    return True


def _json_number_end(text: str, pos: int) -> int | None:
    n = len(text)
    i = pos
    if i < n and text[i] == "-":
        i += 1
    if i >= n:
        return None
    if text[i] == "0":
        i += 1
    elif "1" <= text[i] <= "9":
        i += 1
        while i < n and text[i].isdigit():
            i += 1
    else:
        return None
    if i < n and text[i] == ".":
        i += 1
        if i >= n or not text[i].isdigit():
            return None
        while i < n and text[i].isdigit():
            i += 1
    if i < n and text[i] in "eE":
        j = i + 1
        if j < n and text[j] in "+-":
            j += 1
        if j >= n or not text[j].isdigit():
            return None
        while j < n and text[j].isdigit():
            j += 1
        i = j
    return i


def _bracket_dirty_top(stack: list[tuple[int, int]]) -> None:
    if not stack:
        return
    kind, state = stack[-1]
    if kind >= 0 and state != _BRACKET_DIRTY:
        stack[-1] = (kind, _BRACKET_DIRTY)


def _bracket_mark_after_closed_item(stack: list[tuple[int, int]]) -> None:
    if not stack:
        return
    kind, state = stack[-1]
    if kind < 0:
        return
    if state == _BRACKET_CLEAN:
        stack[-1] = (kind, _BRACKET_AFTER_CLOSED_ITEM)
    elif state == _BRACKET_AFTER_CLOSED_ITEM:
        stack[-1] = (kind, _BRACKET_DIRTY)


def _bracket_rearm_clean(stack: list[tuple[int, int]]) -> None:
    if stack:
        kind, state = stack[-1]
        if kind in (0, 1, 2) and state == _BRACKET_AFTER_CLOSED_ITEM:
            stack[-1] = (kind, _BRACKET_CLEAN)
            return
    _bracket_dirty_top(stack)


def _line_container_stack_at(text: str, target: int) -> list[tuple[int, int]]:
    """Pure rescan from the preceding line break to ``target``, mirroring the
    live bracket tracker's 3-state opener stack and quote barriers without
    copying its snapshot index."""
    line_start = 0
    for idx in range(min(target, len(text)) - 1, -1, -1):
        if text[idx] in "\r\n":
            line_start = idx + 1
            break
    stack: list[tuple[int, int]] = []
    outer_quote: tuple[str, bool, int] | None = None
    inner_escaped_quote: tuple[str, int] | None = None
    i = line_start
    while i < target:
        ch = text[i]
        if ch in "\r\n":
            stack.clear()
            outer_quote = None
            inner_escaped_quote = None
            i += 1
            continue
        if outer_quote is not None:
            oq, escaped, depth = outer_quote
            if not escaped:
                if ch == "\\":
                    if i + 1 < len(text) and text[i + 1] == "\\":
                        if i + 2 > target:
                            return list(stack)
                        _bracket_dirty_top(stack)
                        i += 2
                        continue
                    if i + 1 < len(text) and text[i + 1] == oq:
                        if i + 2 > target:
                            return list(stack)
                        apostrophe = (
                            oq == "'"
                            and i > 0
                            and text[i - 1].isascii()
                            and text[i - 1].isalnum()
                        )
                        if (
                            inner_escaped_quote is not None
                            and inner_escaped_quote[0] == oq
                        ):
                            inner_depth = inner_escaped_quote[1]
                            del stack[inner_depth:]
                            inner_escaped_quote = None
                            _bracket_mark_after_closed_item(stack)
                            i += 2
                            continue
                        if inner_escaped_quote is None and not apostrophe:
                            inner_depth = len(stack)
                            stack.append(_QUOTE_BARRIER)
                            inner_escaped_quote = (oq, inner_depth)
                            i += 2
                            continue
                        _bracket_dirty_top(stack)
                        i += 2
                        continue
                elif ch == oq:
                    del stack[depth:]
                    outer_quote = None
                    inner_escaped_quote = None
                    _bracket_mark_after_closed_item(stack)
                    i += 1
                    continue
            elif ch == "\\":
                if (
                    i + 2 < len(text)
                    and text[i + 1] == "\\"
                    and text[i + 2] == oq
                ):
                    if i + 3 > target:
                        return list(stack)
                    _bracket_dirty_top(stack)
                    i += 3
                    continue
                if i + 1 < len(text) and text[i + 1] == oq:
                    if i + 2 > target:
                        return list(stack)
                    del stack[depth:]
                    outer_quote = None
                    inner_escaped_quote = None
                    _bracket_mark_after_closed_item(stack)
                    i += 2
                    continue
        elif ch == "\\":
            if i + 1 < len(text) and text[i + 1] in "\"'":
                if i + 2 > target:
                    return list(stack)
                q = text[i + 1]
                apostrophe = (
                    q == "'"
                    and i > 0
                    and text[i - 1].isascii()
                    and text[i - 1].isalnum()
                )
                if apostrophe:
                    _bracket_dirty_top(stack)
                else:
                    depth = len(stack)
                    stack.append(_QUOTE_BARRIER)
                    outer_quote = (q, True, depth)
                i += 2
                continue
        elif ch in "\"'":
            q = ch
            apostrophe = (
                q == "'"
                and i > 0
                and text[i - 1].isascii()
                and text[i - 1].isalnum()
            )
            if apostrophe:
                _bracket_dirty_top(stack)
            else:
                depth = len(stack)
                stack.append(_QUOTE_BARRIER)
                outer_quote = (q, False, depth)
            i += 1
            continue
        if ch in _BRACKET_OPENERS:
            valid = i == 0 or text[i - 1] in _BRACKET_VALID_LEFT
            if valid:
                stack.append((_BRACKET_OPENERS[ch], _BRACKET_CLEAN))
            else:
                _bracket_dirty_top(stack)
            i += 1
            continue
        if ch in _BRACKET_CLOSERS:
            kind = _BRACKET_CLOSERS[ch]
            if stack and stack[-1][0] == kind:
                stack.pop()
                _bracket_mark_after_closed_item(stack)
            else:
                _bracket_dirty_top(stack)
            i += 1
            continue
        if ch == ",":
            _bracket_rearm_clean(stack)
            i += 1
            continue
        if ch in " \t":
            i += 1
            continue
        _bracket_dirty_top(stack)
        i += 1
    return stack


def _following_quoted_key_value_start(text: str, key_start: int) -> int | None:
    """If ``key_start`` opens a quoted field name followed by ``:``, return the
    offset of the value after the colon."""
    found: int | None = None

    def accept(value: int) -> bool:
        nonlocal found
        found = value
        return True

    _following_quoted_key_value_starts(text, key_start, accept)
    return found


class _FollowingQuotedKeyScan:
    """Iterator over the plausible value offsets after a quoted key's closing
    frame. ``key_start`` sits after the opening quote."""

    def __init__(
        self, text: str, key_start: int, allow_escaped_ws: bool = False
    ) -> None:
        self.text = text
        self.allow_escaped_ws = allow_escaped_ws
        opening = _quote_frame_before(text, key_start)
        if opening is None:
            self.valid = False
            self.escaped = False
            self.quote = ""
            self.i = key_start
            self.finished = True
            return
        (self.escaped, self.quote), _ = opening
        self.valid = True
        self.i = key_start
        self.finished = False

    def next_value(self) -> int | None:
        if not self.valid or self.finished:
            return None
        text = self.text
        n = len(text)
        i = self.i
        while i < n:
            if ord(text[i]) < 0x20:
                self.i = i
                self.finished = True
                return None
            if text[i] == self.quote:
                self.finished = True
                if not self.escaped:
                    colon = _skip_json_ws(text, i + 1, self.allow_escaped_ws)
                    if text[colon : colon + 1] == ":":
                        self.i = i + 1
                        return _skip_json_ws(text, colon + 1, self.allow_escaped_ws)
                self.i = i + 1
                return None
            if text[i] != "\\":
                i += 1
                continue
            run_start = i
            while i < n and text[i] == "\\":
                i += 1
            if i >= n:
                self.i = i
                self.finished = True
                return None
            if text[i] != self.quote:
                if (i - run_start) % 2 == 1:
                    end = _json_escape_end(text, i, self.quote, n)
                    if end is None:
                        self.i = i
                        self.finished = True
                        return None
                    i = end
                continue
            slashes = i - run_start
            closes = (
                slashes % 2 == 0
                if not self.escaped
                else slashes % 4 == 1
            )
            i += 1
            if closes:
                if slashes == 1 and self.escaped:
                    self.finished = True
                colon = _skip_json_ws(text, i, self.allow_escaped_ws)
                if text[colon : colon + 1] == ":":
                    self.i = i
                    return _skip_json_ws(text, colon + 1, self.allow_escaped_ws)
                if self.finished:
                    self.i = i
                    return None
        self.i = i
        self.finished = True
        return None


def _following_quoted_key_value_starts(
    text: str,
    key_start: int,
    accept: Callable[[int], bool],
    *,
    allow_escaped_ws: bool = False,
) -> bool:
    """Try each plausible quoted-key closer after ``key_start`` (the offset
    after the opening quote), calling ``accept`` with the value offset after its
    colon and continuing when it declines."""
    scan = _FollowingQuotedKeyScan(text, key_start, allow_escaped_ws)
    while True:
        value = scan.next_value()
        if value is None:
            return False
        if accept(value):
            return True


def _immediate_empty_quote_pair_at(
    text: str, start: int
) -> tuple[tuple[str, str], int, int] | None:
    """Return an adjacent empty-quote pair at one serializer escape depth."""
    quote_pos = start
    while quote_pos < len(text) and text[quote_pos] == "\\":
        quote_pos += 1
    slashes = quote_pos - start
    if quote_pos >= len(text) or text[quote_pos] not in "\"'":
        return None
    marker = text[start : quote_pos + 1]
    second = quote_pos + 1
    closer_end = second + len(marker)
    if text[second:closer_end] != marker:
        return None
    if slashes == 0:
        kind = "quoted"
    elif slashes == 1:
        kind = "escaped_quoted"
    else:
        kind = "double_escaped_quoted"
    return (kind, text[quote_pos]), 2 * len(marker), closer_end


def _wrapper_arity(
    text: str, frame_start: int, wrapper: _QuoteFrame
) -> tuple[str, int] | None:
    """The wrapper delimiter's quote and backslash arity."""
    escaped, quote = wrapper
    if not escaped:
        return quote, 0
    quote_pos = frame_start - 1
    if quote_pos < 0 or text[quote_pos] != quote:
        return None
    start = quote_pos
    while start > 0 and text[start - 1] == "\\":
        start -= 1
    return quote, quote_pos - start


def _wrapper_scan_limit(text: str, from_pos: int) -> int:
    n = len(text)
    at = min(from_pos, n)
    while at < n and text[at] not in "\r\n":
        at += 1
    return at


def _starts_with_wrapper_delimiter(
    text: str, at: int, quote: str, slashes: int
) -> bool:
    pos = at
    seen = 0
    n = len(text)
    while pos < n and text[pos] == "\\":
        seen += 1
        pos += 1
        if seen > slashes:
            return False
    return seen == slashes and pos < n and text[pos] == quote


def _wrapper_marker_at(text: str, at: int, quote: str, arity: int) -> int | None:
    if not _starts_with_wrapper_delimiter(text, at, quote, arity):
        return None
    return at + arity


def _json_unicode_code_unit(text: str, pos: int) -> tuple[int, int] | None:
    if pos >= len(text) or text[pos] != "u":
        return None
    digits = text[pos + 1 : pos + 5]
    if len(digits) != 4 or any(
        char not in "0123456789abcdefABCDEF" for char in digits
    ):
        return None
    return int(digits, 16), pos + 5


def _wrapper_outer_unicode_escape_end(
    text: str, pos: int, quote: str, slashes: int, arity: int
) -> int | None:
    """End an outer Unicode escape only when it decodes to inert raw text."""
    if slashes > arity:
        return None
    parsed = _json_unicode_code_unit(text, pos)
    if parsed is None:
        return None
    first, end = parsed
    if first < 0x20 or first in (ord(quote), ord("\\")):
        return None
    if 0xD800 <= first <= 0xDBFF:
        next_pos = end + slashes
        if text[end:next_pos] != "\\" * slashes:
            return None
        parsed = _json_unicode_code_unit(text, next_pos)
        if parsed is None:
            return None
        second, end = parsed
        return end if 0xDC00 <= second <= 0xDFFF else None
    if 0xDC00 <= first <= 0xDFFF:
        return None
    return end


def _wrapper_json_string_end_with_stride(
    text: str, at: int, quote: str, arity: int, stride: int
) -> int | None:
    """End of one validated JSON string at an exact arity and escape stride."""
    open_quote = _wrapper_marker_at(text, at, quote, arity)
    if open_quote is None:
        return None
    unit = stride
    i = open_quote + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ord(ch) < 0x20:
            return None
        if ch == quote:
            return i + 1 if arity == 0 else None
        if ch != "\\":
            i += 1
            continue
        run_start = i
        while i < n and text[i] == "\\":
            i += 1
        slashes = i - run_start
        if i >= n or ord(text[i]) < 0x20:
            return None
        if text[i] == quote:
            if slashes < arity or (slashes - arity) % unit != 0:
                return None
            inner_slashes = (slashes - arity) // unit
            if inner_slashes % 2 == 0:
                return i + 1
            i += 1
            continue
        if text[i] == "u":
            escape_end = _wrapper_outer_unicode_escape_end(
                text, i, quote, slashes, arity
            )
            if escape_end is not None:
                i = escape_end
                continue
        if stride == arity + 2 and slashes == 1 and quote == '"' and text[i] == "'":
            # Python repr escapes its outer single quote even though JSON
            # leaves apostrophes alone; this is not an inner escape level.
            i += 1
            continue
        if slashes % unit != 0:
            return None
        if (slashes // unit) % 2 == 1:
            escape_end = _json_escape_end(text, i, quote, n)
            if escape_end is None:
                return None
            i = escape_end
    return None


def _wrapper_json_string_end(
    text: str, at: int, quote: str, arity: int
) -> int | None:
    """End of one ordinarily JSON-nested string at the wrapper's arity."""
    return _wrapper_json_string_end_with_stride(text, at, quote, arity, arity + 1)


def _wrapper_json_value_end_with_stride(
    text: str, at: int, quote: str, arity: int, stride: int
) -> int | None:
    """End of one JSON value at an exact arity and escape stride."""
    stack: list[str] = []
    i = at
    state = "value"
    n = len(text)
    while True:
        i = _skip_serialized_json_ws(text, i, arity)
        if state == "value":
            if i >= n:
                return None
            if text[i] == "{":
                stack.append("{")
                i += 1
                state = "key_or_close"
                continue
            if text[i] == "[":
                stack.append("[")
                i += 1
                state = "value_or_close"
                continue
            open_quote = _wrapper_marker_at(text, i, quote, arity)
            if open_quote is not None:
                string_end = _wrapper_json_string_end_with_stride(
                    text, i, quote, arity, stride
                )
                if string_end is None:
                    return None
                i = string_end
            else:
                end = None
                for literal in ("true", "false", "null"):
                    if text.startswith(literal, i):
                        end = i + len(literal)
                        break
                if end is None:
                    end = _json_number_end(text, i)
                if end is None:
                    return None
                i = end
            if not stack:
                return i
            state = "comma_or_close"
            continue
        if state == "value_or_close":
            if i < n and text[i] == "]":
                stack.pop()
                i += 1
                if not stack:
                    return i
                state = "comma_or_close"
            else:
                state = "value"
            continue
        if state == "key_or_close":
            if i < n and text[i] == "}":
                stack.pop()
                i += 1
                if not stack:
                    return i
                state = "comma_or_close"
            else:
                state = "key"
            continue
        if state == "key":
            key_end = _wrapper_json_string_end_with_stride(
                text, i, quote, arity, stride
            )
            if key_end is None:
                return None
            colon = _skip_serialized_json_ws(text, key_end, arity)
            if not text.startswith(":", colon):
                return None
            i = colon + 1
            state = "value"
            continue
        if state == "comma_or_close":
            current = text[i] if i < n else None
            if stack[-1] == "[" and current == ",":
                i += 1
                state = "value"
                continue
            if stack[-1] == "{" and current == ",":
                i += 1
                state = "key"
                continue
            if (stack[-1] == "[" and current == "]") or (
                stack[-1] == "{" and current == "}"
            ):
                stack.pop()
                i += 1
                if not stack:
                    return i
                continue
            return None
        raise AssertionError("wrapper JSON scanner state")


def _wrapper_json_value_end(
    text: str, at: int, quote: str, arity: int
) -> int | None:
    """End of one ordinarily JSON-nested value at the wrapper's arity."""
    return _wrapper_json_value_end_with_stride(text, at, quote, arity, arity + 1)


def _wrapper_json_object_tail_end_with_stride(
    text: str, at: int, quote: str, arity: int, stride: int
) -> int | None:
    value_start = at
    while True:
        value_end = _wrapper_json_value_end_with_stride(
            text, value_start, quote, arity, stride
        )
        if value_end is None:
            return None
        after = _skip_serialized_json_ws(text, value_end, arity)
        if after >= len(text) or text[after] in "\r\n":
            return after
        if text[after] in "}])":
            return after + 1
        if text[after] != ",":
            return None
        key_start = _skip_serialized_json_ws(text, after + 1, arity)
        key_end = _wrapper_json_string_end_with_stride(
            text, key_start, quote, arity, stride
        )
        if key_end is None:
            return None
        colon = _skip_serialized_json_ws(text, key_end, arity)
        if not text.startswith(":", colon):
            return None
        value_start = _skip_serialized_json_ws(text, colon + 1, arity)


def _wrapper_json_object_tail_end(
    text: str, at: int, quote: str, arity: int
) -> int | None:
    return _wrapper_json_object_tail_end_with_stride(
        text, at, quote, arity, arity + 1
    )


def _wrapper_json_array_tail_end_with_stride(
    text: str, at: int, quote: str, arity: int, stride: int
) -> int | None:
    """End of a same-arity JSON array's remaining values and first closer."""
    value_start = at
    while True:
        value_end = _wrapper_json_value_end_with_stride(
            text, value_start, quote, arity, stride
        )
        if value_end is None:
            return None
        after = _skip_serialized_json_ws(text, value_end, arity)
        if after >= len(text) or text[after] in "\r\n":
            return after
        if text[after] in "}])":
            return after + 1
        if text[after] != ",":
            return None
        value_start = _skip_serialized_json_ws(text, after + 1, arity)


def _wrapper_json_outer_closer_at(
    text: str, quote_pos: int, quote: str, arity: int
) -> bool:
    if arity == 0:
        return False
    n = len(text)
    after = quote_pos + 1
    crossed_closers = False
    while True:
        if after >= n or text[after] in "\r\n":
            return True
        if text[after] == ",":
            next_start = _skip_serialized_json_ws(text, after + 1, arity)
            original_arity = arity
            member_arity: int | None
            if crossed_closers:
                key_quote = next_start
                while key_quote < n and text[key_quote] == "\\":
                    key_quote += 1
                if key_quote >= n or text[key_quote] != quote:
                    member_arity = None
                else:
                    key_arity = key_quote - next_start
                    member_arity = key_arity if key_arity <= arity else None
            else:
                member_arity = arity
            member_end: tuple[int, int] | None = None
            if member_arity is not None:
                key_end = _wrapper_json_string_end(
                    text, next_start, quote, member_arity
                )
                if key_end is not None:
                    colon = _skip_serialized_json_ws(text, key_end, member_arity)
                    if text.startswith(":", colon):
                        value_start = _skip_serialized_json_ws(
                            text, colon + 1, member_arity
                        )
                        end = _wrapper_json_object_tail_end(
                            text, value_start, quote, member_arity
                        )
                        if end is not None:
                            member_end = (member_arity, end)
            if (
                member_end is not None
                and member_end[1] > 0
                and text[member_end[1] - 1] in "])"
            ):
                member_end = None
            if member_end is not None:
                arity, end = member_end
                if end > 0 and text[end - 1] == "}":
                    crossed_closers = True
                after = _skip_serialized_json_ws(text, end, arity)
                continue
            else:
                end = _wrapper_json_array_tail_end_with_stride(
                    text,
                    next_start,
                    quote,
                    original_arity,
                    original_arity + 1,
                )
                if end is None:
                    return False
                if end > 0 and text[end - 1] in "}])":
                    crossed_closers = True
                after = _skip_serialized_json_ws(text, end, arity)
                continue
        elif text[after] in "}])":
            crossed_closers = True
            while after < n and text[after] in "}])":
                after += 1
            after = _skip_serialized_json_ws(text, after, arity)
            continue
        if after >= n or text[after] in "\r\n":
            return True
        run_end = after
        while run_end < n and text[run_end] == "\\":
            run_end += 1
        if run_end >= n or text[run_end] != quote:
            return False
        next_arity = run_end - after
        if next_arity >= arity:
            return False
        after = run_end + 1
        arity = next_arity
        crossed_closers = False
