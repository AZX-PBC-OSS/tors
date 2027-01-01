"""Ergonomic builders for :class:`tors.CompiledRedactor`'s direct mapping
schema.

The constructor takes plain mappings — the portable, JSON-shaped spec a
config file or a database row can carry. These three namespaces are the
typed convenience layer over that schema for code that builds rules
inline: each builder returns exactly the mapping the constructor accepts,
so a rule built with ``Rule.prefix(...)`` and the identical literal dict
are interchangeable (the parity is pinned by ``tests/test_redactor_builders.py``).

They are pure data constructors: no rule validation happens here, and the
engine compiles (and refuses) every spec at construction time, so a
mistake surfaces with the same ``ValueError`` from either spelling.
Sequence arguments are the one boundary the builders guard themselves:
a bare ``str`` raises ``TypeError`` rather than becoming one-letter
phrases, and copying uses the engine's bounded, length-independent walk.

Example::

    from tors import CompiledRedactor, Rule, Seg, Replace

    redactor = CompiledRedactor([
        Rule.prefix("hold_token", ["sk-", "pk-", "rk-"], min_tail=7,
                    tail_charset="token_dot"),
        Rule.prefix("sk", ["sk-"], min_tail=4,
                    replace=Replace.mask_capture()),
    ])
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Literal

from tors._types import (
    KeyCaseFold,
    RedactorAnchor,
    RedactorBoundaryName,
    RedactorCharsetName,
    RedactorMatchMode,
    RedactorQuoteMode,
    RedactorValidator,
)

# The native boundary's config-sequence backstop. Builders copy through the
# same bound so an unbounded input cannot hang before compilation.
_MAX_SEQUENCE_ITEMS = 100_000


def _sequence[T](value: Sequence[T], param: str) -> list[T]:
    """Copy a builder's sequence parameter, refusing a bare ``str``/``bytes``.

    ``str`` satisfies ``Sequence[str]`` structurally, so ``list("Bearer")``
    is ``['B', 'e', 'a', 'r', 'e', 'r']``: without the guard the builder
    would emit a rule whose phrases — or prefixes, keys, anchors — are
    single characters, which scans different text than the caller meant.
    The engine refuses that exact value with a ``TypeError`` when it arrives
    in the direct mapping schema, so the builders must refuse it too or the
    two spellings stop being interchangeable.
    """
    if isinstance(value, (str, bytes)):
        raise TypeError(
            f"{param} must be a sequence of strings, not a bare "
            f"{type(value).__name__}: wrap it in a list ({param}=[{value!r}])"
        )
    # ``list(value)`` trusts ``__len__`` as an allocation hint; a hostile or
    # broken sequence can turn that into MemoryError before the engine's
    # bounded walker sees it. Append through iteration under the same cap.
    out: list[T] = []
    for item in value:
        out.append(item)
        if len(out) > _MAX_SEQUENCE_ITEMS:
            raise ValueError(
                f"CompiledRedactor() {param} sequence yielded too many items: "
                "refusing an unbounded batch"
            )
    return out


def _url_list(value: Sequence[str] | None, param: str) -> list[str] | None:
    """Copy a ``url`` rule's list field, passing an explicit ``None`` through.

    The engine refuses ``None`` for ``schemes`` and ``allow_hosts``: neither
    field may read it as "omitted", because omission selects a documented
    default (the ``http``/``https`` pair, no host exemptions) and a ``None``
    that arrived from a failed lookup must be reported instead of quietly
    becoming that policy. Handing the caller's value over unchanged keeps the
    builder and the literal mapping identical, and the engine's ``ValueError``
    names the field.
    """
    if value is None:
        return None
    return _sequence(value, param)


class Seg:
    """Builders for one ``segment``/``context`` value segment."""

    @staticmethod
    def literal(
        value: str,
        *,
        case_insensitive: bool = False,
        capture: bool = False,
    ) -> dict[str, Any]:
        """A fixed string."""
        return {
            "kind": "literal",
            "value": value,
            "case_insensitive": case_insensitive,
            "capture": capture,
        }

    @staticmethod
    def run(
        charset: RedactorCharsetName | dict[str, Any],
        *,
        min: int = 1,
        max: int | None = None,
        maximal: bool = True,
        capture: bool = False,
    ) -> dict[str, Any]:
        """A run of characters from ``charset``.

        ``maximal=True`` consumes the whole run (up to ``max``);
        ``maximal=False`` consumes exactly ``min``, which is what makes a
        fixed-width field deterministic.
        """
        return {
            "kind": "run",
            "charset": charset,
            "min": min,
            "max": max,
            "maximal": maximal,
            "capture": capture,
        }

    @staticmethod
    def digits(min: int, max: int | None = None, *, capture: bool = False) -> dict[str, Any]:
        """A decimal digit run: sugar for ``Seg.run("digits", ...)``.

        Note the sugar's own rule: passing ``max`` makes the run FIXED-WIDTH
        at ``min`` (``maximal=False``), so ``Seg.digits(6, 10)`` means
        "exactly six digits", not "six to ten". For a maximal run capped at
        ``max`` spell ``Seg.run("digits", min=6, max=10)``.
        """
        return Seg.run("digits", min=min, max=max, maximal=max is None, capture=capture)

    @staticmethod
    def delimited(
        delim: str,
        charset: RedactorCharsetName | dict[str, Any],
        *,
        min_parts: int = 1,
        max_parts: int | None = None,
        min_part_len: int = 1,
        max_part_len: int | None = None,
        trailing_delim: bool = False,
        capture: bool = False,
    ) -> dict[str, Any]:
        """``part (delim part)*`` with an optional trailing delimiter."""
        return {
            "kind": "delimited",
            "delim": delim,
            "charset": charset,
            "min_parts": min_parts,
            "max_parts": max_parts,
            "min_part_len": min_part_len,
            "max_part_len": max_part_len,
            "trailing_delim": trailing_delim,
            "capture": capture,
        }

    @staticmethod
    def repeat(
        item: dict[str, Any],
        *,
        min: int,
        max: int,
        sep: str | None = None,
        capture: bool = False,
    ) -> dict[str, Any]:
        """A bounded repetition of ``item`` separated by ``sep``."""
        return {
            "kind": "repeat",
            "item": item,
            "min": min,
            "max": max,
            "sep": sep,
            "capture": capture,
        }


class Replace:
    """Builders for one rule's ``replace`` descriptor."""

    @staticmethod
    def literal(value: str) -> dict[str, Any]:
        """Replace the match with a fixed string."""
        return {"mode": "literal", "value": value}

    @staticmethod
    def template(template: str) -> dict[str, Any]:
        """Replace the match with a template over ``{label}`` and ``{rule}``."""
        return {"mode": "template", "template": template}

    @staticmethod
    def token(prefix: str | None = None) -> dict[str, Any]:
        """Replace the match with ``<prefix>~<sha256 prefix>``."""
        return {"mode": "token", "prefix": prefix}

    @staticmethod
    def drop() -> dict[str, Any]:
        """Delete the match."""
        return {"mode": "drop"}

    @staticmethod
    def mask_capture(mask: str = "***") -> dict[str, Any]:
        """Preserve the match's frame and replace only its captured value."""
        return {"mode": "mask_capture", "mask": mask}


class Rule:
    """Builders for one rule mapping, one per rule kind."""

    @staticmethod
    def builtin(
        name: str,
        builtin: str,
        *,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """One built-in rule atomically: ``log:<rule>``, ``secret:<rule>``
        or ``pii:<rule>``, or one of the namespace presets ``"log:default"``,
        ``"log:all"``, ``"secret:default"``, ``"secret:all"``,
        ``"pii:default"``, ``"pii:structured"``, and ``"pii:all"``.

        A preset selects a whole rule family (the exported
        ``LOG_RULES_*``/``SECRET_RULES_*``/``PII_RULES_*`` set) as ONE rule, so
        it counts once against the 256-rule budget, names every match with this
        rule's ``name`` and ``label``, and applies this rule's allowlists and
        replacement to each match. Invented aliases such as ``"log:none"`` or
        the bare ``"default"`` are refused with ``ValueError``.

        The two allowlists and their case folding apply to the built-in rule's
        own matches; on ``"log:api_key_headers"`` and
        ``"log:auth_headers_strict"``, ``allow_exact`` matches the whole
        candidate atomically while ``allow_prefixes`` splits bare comma-OWS
        list elements only when a prefix matches the whole candidate from its
        start (a later-element-only prefix fails closed and masks whole).
        Leading shape decides atomicity: bare-first comma-OWS lists split so
        each non-exempt element is judged and counted separately, whereas
        quoted values, frame-led bare values, and leading ``#auth-param`` lists
        stay one atomic candidate. On every ``log:*`` builtin lane, allowlists
        judge each emitted candidate span of a serialized multi-value header
        array (credential-only for known-scheme auth lanes, element content for
        whole-element lanes; a prose element or bare-led comma list can emit
        more than one span).
        A built-in rule carries no ``validator``: the engine compiles the
        built-in rule set and refuses a spec that sets one.
        """
        return {
            "kind": "builtin",
            "name": name,
            "builtin": builtin,
            **_allowlist(
                allow_prefixes=allow_prefixes,
                allow_exact=allow_exact,
                allow_case_insensitive=allow_case_insensitive,
            ),
            **_common(label=label, priority=priority, stage=stage, replace=replace),
        }

    @staticmethod
    def prefix(
        name: str,
        prefixes: Sequence[str],
        *,
        min_tail: int = 8,
        max_tail: int | None = None,
        maximal: bool = True,
        tail_charset: RedactorCharsetName | dict[str, Any] = "token",
        case_insensitive: bool = False,
        left_boundary: RedactorBoundaryName | dict[str, Any] = "token",
        right_boundary: RedactorBoundaryName | dict[str, Any] = "none",
        escape_carveouts: bool = False,
        validator: RedactorValidator | None = None,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """A marker/prefix plus a charset-bounded tail."""
        return {
            "kind": "prefix",
            "name": name,
            "prefixes": _sequence(prefixes, "prefixes"),
            "min_tail": min_tail,
            "max_tail": max_tail,
            "maximal": maximal,
            "tail_charset": tail_charset,
            "case_insensitive": case_insensitive,
            "left_boundary": left_boundary,
            "right_boundary": right_boundary,
            "escape_carveouts": escape_carveouts,
            **_policy(
                validator=validator,
                allow_prefixes=allow_prefixes,
                allow_exact=allow_exact,
                allow_case_insensitive=allow_case_insensitive,
                label=label,
                priority=priority,
                stage=stage,
                replace=replace,
            ),
        }

    @staticmethod
    def segment(
        name: str,
        segments: Sequence[dict[str, Any]],
        *,
        case_insensitive: bool = False,
        left_boundary: RedactorBoundaryName | dict[str, Any] = "word",
        right_boundary: RedactorBoundaryName | dict[str, Any] = "word",
        validator: RedactorValidator | None = None,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """A bounded segment sequence."""
        return {
            "kind": "segment",
            "name": name,
            "segments": _sequence(segments, "segments"),
            "case_insensitive": case_insensitive,
            "left_boundary": left_boundary,
            "right_boundary": right_boundary,
            **_policy(
                validator=validator,
                allow_prefixes=allow_prefixes,
                allow_exact=allow_exact,
                allow_case_insensitive=allow_case_insensitive,
                label=label,
                priority=priority,
                stage=stage,
                replace=replace,
            ),
        }

    @staticmethod
    def context(
        name: str,
        phrases: Sequence[str],
        value_segments: Sequence[dict[str, Any]],
        *,
        sep_chars: str = " \t:#-.",
        max_sep_bytes: int = 8,
        case_insensitive: bool = True,
        left_boundary: RedactorBoundaryName | dict[str, Any] = "word",
        right_boundary: RedactorBoundaryName | dict[str, Any] = "word",
        redact_target: Literal["value", "full"] = "value",
        validator: RedactorValidator | None = None,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """A trigger phrase, a horizontal separator, and a value."""
        return {
            "kind": "context",
            "name": name,
            "phrases": _sequence(phrases, "phrases"),
            "value_segments": _sequence(value_segments, "value_segments"),
            "sep_chars": sep_chars,
            "max_sep_bytes": max_sep_bytes,
            "case_insensitive": case_insensitive,
            "left_boundary": left_boundary,
            "right_boundary": right_boundary,
            "redact_target": redact_target,
            **_policy(
                validator=validator,
                allow_prefixes=allow_prefixes,
                allow_exact=allow_exact,
                allow_case_insensitive=allow_case_insensitive,
                label=label,
                priority=priority,
                stage=stage,
                replace=replace,
            ),
        }

    @staticmethod
    def literals(
        name: str,
        literals: Sequence[str],
        *,
        case_insensitive: bool = False,
        left_boundary: RedactorBoundaryName | dict[str, Any] = "none",
        right_boundary: RedactorBoundaryName | dict[str, Any] = "none",
        validator: RedactorValidator | None = None,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """A runtime set of literal strings, matched by one automaton.

        The literal set is matched as written, with the same boundaries,
        allowlists, validator, staging, and replacement semantics as every
        other rule kind. ``case_insensitive`` folds ASCII letters only, like
        the allowlists' flag; explicit ``None`` is refused rather than
        defaulted.
        """
        return {
            "kind": "literals",
            "name": name,
            "literals": _sequence(literals, "literals"),
            "case_insensitive": case_insensitive,
            "left_boundary": left_boundary,
            "right_boundary": right_boundary,
            **_policy(
                validator=validator,
                allow_prefixes=allow_prefixes,
                allow_exact=allow_exact,
                allow_case_insensitive=allow_case_insensitive,
                label=label,
                priority=priority,
                stage=stage,
                replace=replace,
            ),
        }

    @staticmethod
    def kv(
        name: str,
        keys: Sequence[str],
        *,
        key_match: RedactorMatchMode = "exact",
        separators: str = "._-",
        anchors: Sequence[RedactorAnchor] = ("query", "conninfo"),
        allow_spaces: bool = False,
        quote_modes: Sequence[RedactorQuoteMode] = ("single", "double", "unquoted"),
        case_insensitive: bool = True,
        split_camel_case: bool = False,
        separator_equivalence: bool = False,
        case_fold: KeyCaseFold = "ascii",
        preserve_key: bool = True,
        validator: RedactorValidator | None = None,
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """A ``key = value`` shape over ``=``/``:`` delimiters.

        ``split_camel_case``, ``separator_equivalence``, and ``case_fold`` use
        ``CompiledKeyMatcher``'s validation and canonicalization rules, asked
        which registered key ends at a delimiter. Because ``key_match``
        defaults to ``"exact"``, ``separator_equivalence=True`` matches
        whole-key separator substitutions (``api-key``, ``api.key`` for a
        registered ``api_key``); a preceding ``.``, ``_``, or ``-`` byte stays
        inside the exact-mode key word, so prefix-separated spellings such as
        ``x-api-key`` or ``x.api.key`` require ``key_match="segment"``. For
        legacy compatibility, ``segment`` matching with ASCII folding and no
        ``separator_equivalence`` reads the left-boundary ``separators``
        literally.

        An exempt ``kv`` match skips its entire value span, and an unquoted
        value runs until ASCII whitespace (space, ``\\t``, ``\\n``, ``\\r``),
        ``&``, ``;``, ``,``, ``"``, or ``'`` (not ``:`` or ``=``), so
        ``allow_prefixes=["vault:"]`` on ``password=vault:x:api_key=secret``
        exempts the entire run without re-examining the nested
        ``api_key=secret`` pair inside that rule. Prefer ``allow_exact`` or
        separate rules when untrusted ``:``/``=``-adjacent text can follow an
        allowlisted prefix.
        """
        return {
            "kind": "kv",
            "name": name,
            "keys": _sequence(keys, "keys"),
            "key_match": key_match,
            "separators": separators,
            "anchors": _sequence(anchors, "anchors"),
            "allow_spaces": allow_spaces,
            "quote_modes": _sequence(quote_modes, "quote_modes"),
            "case_insensitive": case_insensitive,
            "split_camel_case": split_camel_case,
            "separator_equivalence": separator_equivalence,
            "case_fold": case_fold,
            "preserve_key": preserve_key,
            **_policy(
                validator=validator,
                allow_prefixes=allow_prefixes,
                allow_exact=allow_exact,
                allow_case_insensitive=allow_case_insensitive,
                label=label,
                priority=priority,
                stage=stage,
                replace=replace,
            ),
        }

    @staticmethod
    def url(
        name: str,
        *,
        schemes: Sequence[str] = ("http", "https"),
        allow_hosts: Sequence[str] = (),
        allow_prefixes: Sequence[str] = (),
        allow_exact: Sequence[str] = (),
        allow_case_insensitive: bool = False,
        label: str | None = None,
        priority: int = 0,
        stage: int = 0,
        replace: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """A whole RFC 3986 ASCII URL token whose scheme is in ``schemes``.

        The match is the whole URL from the scheme's first byte through its
        path, query, and fragment, so a URL is redacted or exempted as one
        token. ``schemes`` holds ``1..=32`` RFC 3986 scheme spellings (at most
        64 ASCII bytes each), matched ASCII-case-insensitively. Both list
        fields must be omitted to take their defaults; an explicit ``None`` is
        refused rather than read as one of them.

        ``allow_hosts`` names up to 128 hosts whose URL tokens stay in the
        clear: an exact hostname (case-insensitive, one optional trailing
        FQDN dot normalized), an IPv4 or IPv6 address compared by address value, or a
        leading ``*.domain`` wildcard matching one or more subdomain labels
        and never the bare domain. A URL carrying userinfo is never exempt,
        and a folded scan judges the host on the original text, so neither
        credentials nor an invisible character can borrow an exemption.

        There is no capture and no generic validator to apply to a whole URL,
        so a ``validator``, a ``capture`` field, or
        ``Replace.mask_capture()`` is refused at compile time. Use
        ``allow_exact`` for one reviewed credentialed URL.
        """
        return {
            "kind": "url",
            "name": name,
            "schemes": _url_list(schemes, "schemes"),
            "allow_hosts": _url_list(allow_hosts, "allow_hosts"),
            **_allowlist(
                allow_prefixes=allow_prefixes,
                allow_exact=allow_exact,
                allow_case_insensitive=allow_case_insensitive,
            ),
            **_common(label=label, priority=priority, stage=stage, replace=replace),
        }


def _common(
    *,
    label: str | None,
    priority: int,
    stage: int,
    replace: str | Mapping[str, Any] | None,
) -> dict[str, Any]:
    return {
        "label": label,
        "priority": priority,
        "stage": stage,
        "replace": replace,
    }


def _allowlist(
    *,
    allow_prefixes: Sequence[str],
    allow_exact: Sequence[str],
    allow_case_insensitive: bool,
) -> dict[str, Any]:
    return {
        "allow_prefixes": _sequence(allow_prefixes, "allow_prefixes"),
        "allow_exact": _sequence(allow_exact, "allow_exact"),
        "allow_case_insensitive": allow_case_insensitive,
    }


def _policy(
    *,
    validator: str | None,
    allow_prefixes: Sequence[str],
    allow_exact: Sequence[str],
    allow_case_insensitive: bool,
    label: str | None,
    priority: int,
    stage: int,
    replace: str | Mapping[str, Any] | None,
) -> dict[str, Any]:
    return {
        "validator": validator,
        **_allowlist(
            allow_prefixes=allow_prefixes,
            allow_exact=allow_exact,
            allow_case_insensitive=allow_case_insensitive,
        ),
        **_common(label=label, priority=priority, stage=stage, replace=replace),
    }
