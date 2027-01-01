"""Fail-closed rule specs: malformed configurations are refused, never guessed.

Pinned by observable output: invalid spec dicts, nested capture flags,
non-mapping rules and non-sequence arguments, surrogate refusal in config
specs, literals specs failing closed, literals charged before
deduplication, compile budgets enforced with nested repeat items sharing the
rules segment budget, a lying ``__len__`` sequence walked safely, and the
builder sequence copy sharing the unbounded batch backstop.
"""

from __future__ import annotations

import pytest

import tors

# --- fail-closed specs -----------------------------------------------------


@pytest.mark.parametrize(
    "rule",
    [
        # mask_capture on a rule with no capture
        {"kind": "builtin", "name": "x", "builtin": "log:jwt_tokens",
         "replace": {"mode": "mask_capture"}},
        {"kind": "segment", "name": "x", "segments": [{"kind": "literal", "value": "a"}],
         "replace": {"mode": "mask_capture"}},
        # validator on a builtin rule
        {"kind": "builtin", "name": "x", "builtin": "log:jwt_tokens", "validator": "has_digit"},
        # two capturing segments
        {"kind": "segment", "name": "x",
         "segments": [{"kind": "literal", "value": "a", "capture": True},
                      {"kind": "literal", "value": "b", "capture": True}]},
        {"kind": "context", "name": "x", "phrases": ["id"],
         "value_segments": [{"kind": "literal", "value": "a", "capture": True},
                            {"kind": "literal", "value": "b", "capture": True}]},
        # a newline in the context separator
        {"kind": "context", "name": "x", "phrases": ["a"],
         "value_segments": [{"kind": "run", "charset": "token", "min": 1}],
         "sep_chars": " \n"},
        # an unknown template placeholder
        {"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1,
         "replace": {"mode": "template", "template": "{nope}"}},
        # empty literals / names / keys / prefixes
        {"kind": "segment", "name": "x", "segments": [{"kind": "literal", "value": ""}]},
        {"kind": "prefix", "name": "", "prefixes": ["a"], "min_tail": 1},
        {"kind": "prefix", "name": "x", "prefixes": [""], "min_tail": 1},
        {"kind": "kv", "name": "x", "keys": [""]},
        {"kind": "context", "name": "x", "phrases": [""],
         "value_segments": [{"kind": "run", "charset": "token", "min": 1}]},
        # self-contradictory segment bounds
        {"kind": "segment", "name": "x", "segments": [
            {"kind": "delimited", "delim": "/", "charset": "alnum",
             "min_parts": 3, "max_parts": 2}]},
        {"kind": "segment", "name": "x", "segments": [
            {"kind": "delimited", "delim": "/", "charset": "alnum",
             "min_part_len": 4, "max_part_len": 2}]},
        {"kind": "segment", "name": "x", "segments": [
            {"kind": "run", "charset": "digits", "min": 4, "max": 2}]},
        # a kv key match that needs separators without any
        {"kind": "kv", "name": "x", "keys": ["a"], "key_match": "segment", "separators": ""},
        # separators that are not ASCII
        {"kind": "kv", "name": "x", "keys": ["a"], "key_match": "segment", "separators": "é"},
        {"kind": "kv", "name": "x", "keys": ["a"], "separators": "." * 33},
        # an unknown charset / boundary / segment kind / replace mode
        {"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1,
         "tail_charset": "nope"},
        {"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1,
         "left_boundary": "nope"},
        {"kind": "segment", "name": "x", "segments": [{"kind": "nope"}]},
        {"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1,
         "replace": {"mode": "nope"}},
        # an unknown field (a typo would otherwise be a silently missing rule)
        {"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": 1,
         "allow_prefix": ["safe"]},
        # `kv` key-matching options outside the mode they belong to
        {"kind": "kv", "name": "x", "keys": ["password"], "key_match": "exact",
         "split_camel_case": True},
        {"kind": "kv", "name": "x", "keys": ["password"], "key_match": "substring",
         "separator_equivalence": True},
        {"kind": "kv", "name": "x", "keys": ["password"], "case_fold": "unicode",
         "case_insensitive": False},
        # neither a prefix nor a tail
        {"kind": "prefix", "name": "x", "prefixes": [], "min_tail": 1},
    ],
)
def test_invalid_specs_fail_closed(rule: dict[str, object]) -> None:
    with pytest.raises((ValueError, TypeError)):
        tors.CompiledRedactor([rule])


@pytest.mark.parametrize("outer_capture", [False, True], ids=["inner-only", "inner-and-outer"])
def test_nested_capture_flags_fail_closed(outer_capture: bool) -> None:
    rule = {
        "kind": "segment",
        "name": "nested",
        "segments": [
            {
                "kind": "repeat",
                "item": {"kind": "literal", "value": "a", "capture": True},
                "min": 1,
                "max": 1,
                "capture": outer_capture,
            }
        ],
        "replace": tors.Replace.mask_capture(),
    }

    # A Repeat has one capture span for the whole repetition. An item-level
    # flag is ambiguous and must not be silently ignored (or collapse into
    # the outer capture when both are set).
    with pytest.raises(ValueError, match="capture"):
        tors.CompiledRedactor([rule])


def test_non_mapping_rules_and_non_sequence_arguments_are_refused() -> None:
    with pytest.raises(TypeError):
        tors.CompiledRedactor(["not a mapping"])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        tors.CompiledRedactor([{"kind": "prefix", "name": "x", "prefixes": "sk-", "min_tail": 1}])
    with pytest.raises(TypeError):
        tors.CompiledRedactor(
            [{"kind": "prefix", "name": "x", "prefixes": ["a"], "min_tail": "1"}]
        )


def test_surrogates_in_config_specs_are_still_refused() -> None:
    # Text is total over lone surrogates; CONFIG is not. Every string a rule
    # spec carries (and the constructor's own salt/default_replace) is a
    # plain UTF-8 extraction, so a lone surrogate refuses the whole call at
    # the argument boundary — never a silently mangled rule.
    surrogate = "\ud800"
    specs = [
        {"kind": "prefix", "name": surrogate, "prefixes": ["sk-"], "min_tail": 4},
        {"kind": "prefix", "name": "x", "prefixes": [surrogate], "min_tail": 4},
        {"kind": "prefix", "name": "x", "prefixes": ["sk-"], "min_tail": 4, "validator": surrogate},
        {"kind": "segment", "name": "x", "segments": [{"kind": "literal", "value": surrogate}]},
        {"kind": "literals", "name": "x", "literals": [surrogate]},
        {"kind": "prefix", "name": "x", "prefixes": ["sk-"], "min_tail": 4, "replace": surrogate},
        {
            "kind": "prefix",
            "name": "x",
            "prefixes": ["sk-"],
            "min_tail": 4,
            "tail_charset": surrogate,
        },
        {
            "kind": "prefix",
            "name": "x",
            "prefixes": ["sk-"],
            "min_tail": 4,
            "left_boundary": surrogate,
        },
    ]
    for spec in specs:
        with pytest.raises(UnicodeEncodeError):
            tors.CompiledRedactor([spec])
    with pytest.raises(UnicodeEncodeError):
        tors.CompiledRedactor([], salt=surrogate)
    with pytest.raises(UnicodeEncodeError):
        tors.CompiledRedactor([], default_replace=surrogate)
    with pytest.raises(UnicodeEncodeError):
        tors.CompiledKeyMatcher([surrogate])
    with pytest.raises(UnicodeEncodeError):
        tors.CompiledRedactor(
            [{"kind": "prefix", "name": "x", "prefixes": ["sk-"], surrogate: "x"}]
        )


def test_literals_specs_fail_closed() -> None:
    for spec in [
        {"kind": "literals", "name": "known", "literals": []},
        {"kind": "literals", "name": "known", "literals": ["a", ""]},
        {"kind": "literals", "name": "known", "literals": None},
    ]:
        with pytest.raises(ValueError):
            tors.CompiledRedactor([spec])
    # An explicit null for the case flag is a config error, not a default:
    # silently reading it as False would stop matching a differently-cased
    # literal.
    with pytest.raises(TypeError, match="case_insensitive must be a bool"):
        tors.CompiledRedactor(
            [{"kind": "literals", "name": "known", "literals": ["a"], "case_insensitive": None}]
        )
    # The set is not a bare string: `list("abc")` would be three one-letter
    # literals.
    with pytest.raises(TypeError):
        tors.CompiledRedactor([{"kind": "literals", "name": "known", "literals": "abc"}])
    # No capture, so a capture-preserving replacement is refused.
    with pytest.raises(ValueError, match="mask_capture"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "literals",
                    "name": "known",
                    "literals": ["a"],
                    "replace": {"mode": "mask_capture"},
                }
            ]
        )


def test_literals_are_charged_before_deduplication() -> None:
    long = "a" * 40_000
    with pytest.raises(ValueError, match="budget"):
        tors.CompiledRedactor([tors.Rule.literals("known", [long, long])])
    single = tors.CompiledRedactor([tors.Rule.literals("known", [long])])
    assert single.scrub(long) == "***"


def test_compile_budgets_are_enforced() -> None:
    def prefix(index: int, **extra: object) -> dict[str, object]:
        rule: dict[str, object] = {
            "kind": "prefix",
            "name": f"r{index}",
            "prefixes": ["sk-"],
            "min_tail": 4,
        }
        rule.update(extra)
        return rule

    with pytest.raises(ValueError, match="at most 256"):
        tors.CompiledRedactor([prefix(index) for index in range(257)])
    with pytest.raises(ValueError, match="budget"):
        tors.CompiledRedactor(
            [prefix(index, replace={"mode": "literal", "value": "x" * 2048}) for index in range(40)]
        )
    with pytest.raises(ValueError, match="segments"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "segment",
                    "name": "x",
                    "segments": [{"kind": "literal", "value": "a"}] * 17,
                }
            ]
        )
    with pytest.raises(ValueError, match="max_sep_bytes"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "context",
                    "name": "x",
                    "phrases": ["a"],
                    "value_segments": [{"kind": "run", "charset": "token", "min": 1}],
                    "max_sep_bytes": 33,
                }
            ]
        )
    with pytest.raises(ValueError, match="allow"):
        tors.CompiledRedactor([prefix(0, allow_prefixes=[f"/p{i}" for i in range(129)])])
    with pytest.raises(ValueError, match="budget"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "segment",
                    "name": "custom",
                    "segments": [
                        {"kind": "run", "charset": {"chars": "a" * 65_536}, "min": 1}
                    ],
                }
            ]
        )
    with pytest.raises(ValueError, match="repeat"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "segment",
                    "name": "x",
                    "segments": [
                        {
                            "kind": "repeat",
                            "item": {"kind": "run", "charset": "alpha", "min": 1},
                            "min": 1,
                            "max": 17,
                        }
                    ],
                }
            ]
        )


def test_nested_repeat_items_share_the_rules_segment_budget() -> None:
    """A Repeat item is still a segment of the same rule. Counting only the
    top-level vector would let a config nest unbounded recursive matchers past
    the 16-segment compile budget (and eventually past the native stack)."""

    def nested(depth: int) -> dict[str, object]:
        segment = tors.Seg.literal("a")
        for _ in range(depth):
            segment = tors.Seg.repeat(segment, min=1, max=1)
        return tors.Rule.segment("nested", [segment])

    # One literal plus fifteen Repeat items exactly fills the budget.
    assert tors.CompiledRedactor([nested(15)]).scrub("a") == "***"
    with pytest.raises(ValueError, match="segments"):
        tors.CompiledRedactor([nested(16)])


def test_a_lying_len_sequence_is_walked_safely() -> None:
    class Lying(list[str]):
        def __len__(self) -> int:  # noqa: D105 - the lie is the point
            return 2**62

    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": Lying(["sk-"]), "min_tail": 4}]
    )
    assert redactor.scrub("sk-abc12345") == "***"
    built = tors.Rule.prefix("sk", Lying(["sk-"]), min_tail=4)
    assert built["prefixes"] == ["sk-"]
    assert tors.CompiledRedactor([built]).scrub("sk-abc12345") == "***"
    matcher = tors.CompiledKeyMatcher(Lying(["token"]))
    assert matcher.is_sensitive("x.token.y")


def test_builder_sequence_copy_has_the_same_unbounded_batch_backstop() -> None:
    # A finite 100,001-item input proves the bound without relying on a
    # non-terminating Sequence to make the old path hang.
    with pytest.raises(ValueError, match="prefixes sequence yielded too many items"):
        tors.Rule.prefix("p", ["sk-"] * 100_001)


