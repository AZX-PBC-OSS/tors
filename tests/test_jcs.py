"""Contract gate for ``tors.canonical_json_jcs`` and
``tors.content_hash(obj, spec="jcs")``: RFC 8785 (JSON Canonicalization
Scheme) canonical JSON and its SHA-256.

The canonical form is checked against the two published oracles, both
committed here as data rather than derived from the implementation:

- RFC 8785 Appendix B: all 24 finite IEEE 754 sample doubles with their
  exact canonical spellings, plus the ``NaN``/``+Infinity`` samples that must
  be refused.
- Cyberphone's six official JCS test vectors (``arrays``, ``french``,
  ``structures``, ``unicode``, ``values``, ``weird``): exact canonical UTF-8
  bytes and exact SHA-256 digests.

The remaining contracts are pinned as direct behavioural assertions through
the live compiled extension:

- **Strings**: raw UTF-8 with only the JSON-forced escapes (quotes,
  backslash, ``\\b``/``\\t``/``\\n``/``\\f``/``\\r``, lowercase ``\\u00xx``
  for the other C0 controls), no ``ensure_ascii``, no Unicode normalization,
  ``/`` and ``U+007F`` verbatim, valid noncharacters verbatim, and
  ``UnicodeEncodeError`` for lone surrogates in values and in keys.
- **Numbers**: ECMA-262 spellings for finite doubles (``-0.0`` is ``0``,
  ``1e20`` is ``100000000000000000000``, ``1e21`` is ``1e+21``), ``bool``
  checked before ``int``, integers only inside the I-JSON safe range
  ``-(2**53 - 1)..=2**53 - 1`` (floats are not range-limited), and
  ``ValueError`` for ``NaN`` and infinities.
- **Key order**: UTF-16 code-unit order (not scalar order, which is where
  ``U+1F600`` sorts before ``U+E000``), independent per-object-frame ordering
  in nested objects, and insertion order never affecting the output.
- **Containers**: ``list``/``tuple`` equivalence, deep nesting without
  recursion, circular-reference refusal, and shared siblings accepted.
- **Subclass hooks**: a dict subclass is read through its overridable
  ``.items()`` unconditionally (empty concrete storage included), a
  list/tuple subclass through ``__iter__``; duplicate key names from a hook
  are refused, non-pair ``items()`` yields are refused, non-``str`` keys are
  a ``TypeError``, and unsupported value types name their type.
- **The ``spec=`` dispatch**: the default stays the Python ``json.dumps``
  canonical form byte-for-byte, ``spec="jcs"`` hashes the RFC 8785 bytes,
  and the spec is validated before the object is walked.
- **Digest parity**: ``content_hash(obj, spec="jcs") == hashlib.sha256(
  canonical_json_jcs(obj).encode("utf-8")).hexdigest()`` across arbitrary
  safe JSON trees (Hypothesis), and the canonical text always parses back to
  the object it came from.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys

import pytest
from hypothesis import given
from hypothesis import strategies as st

from tors import canonical_json_jcs, content_hash

_SAFE_INT_MAX = 2**53 - 1


def _digest(text: str) -> str:
    """The SHA-256 contract: the digest is over the canonical UTF-8 bytes."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _double(bits: int) -> float:
    """The IEEE 754 double with the given 64-bit pattern."""
    return struct.unpack(">d", struct.pack(">Q", bits))[0]


def _python_canonical(obj: object) -> str:
    """The `spec="python"` canonical form, spelled exactly as documented."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


# RFC 8785 Appendix B: every sample double, by IEEE 754 bit pattern, with its
# exact canonical spelling. The 24 finite rows are the positive contract; the
# three non-finite patterns are refused (a separate test).
APPENDIX_B_FINITE: tuple[tuple[int, str], ...] = (
    (0x0000000000000000, "0"),
    (0x8000000000000000, "0"),
    (0x0000000000000001, "5e-324"),
    (0x8000000000000001, "-5e-324"),
    (0x7FEFFFFFFFFFFFFF, "1.7976931348623157e+308"),
    (0xFFEFFFFFFFFFFFFF, "-1.7976931348623157e+308"),
    (0x4340000000000000, "9007199254740992"),
    (0xC340000000000000, "-9007199254740992"),
    (0x4430000000000000, "295147905179352830000"),
    (0x44B52D02C7E14AF5, "9.999999999999997e+22"),
    (0x44B52D02C7E14AF6, "1e+23"),
    (0x44B52D02C7E14AF7, "1.0000000000000001e+23"),
    (0x444B1AE4D6E2EF4E, "999999999999999700000"),
    (0x444B1AE4D6E2EF4F, "999999999999999900000"),
    (0x444B1AE4D6E2EF50, "1e+21"),
    (0x3EB0C6F7A0B5ED8C, "9.999999999999997e-7"),
    (0x3EB0C6F7A0B5ED8D, "0.000001"),
    (0x41B3DE4355555553, "333333333.3333332"),
    (0x41B3DE4355555554, "333333333.33333325"),
    (0x41B3DE4355555555, "333333333.3333333"),
    (0x41B3DE4355555556, "333333333.3333334"),
    (0x41B3DE4355555557, "333333333.33333343"),
    (0xBECBF647612F3696, "-0.0000033333333333333333"),
    (0x43143FF3C1CB0959, "1424953923781206.2"),
)


class TestAppendixBNumbers:
    @pytest.mark.parametrize(
        ("bits", "expected"),
        APPENDIX_B_FINITE,
        ids=[f"{bits:016x}" for bits, _ in APPENDIX_B_FINITE],
    )
    def test_every_finite_sample_double_matches_its_published_spelling(
        self, bits: int, expected: str
    ) -> None:
        assert canonical_json_jcs(_double(bits)) == expected

    @pytest.mark.parametrize(
        "bits",
        [0x7FFFFFFFFFFFFFFF, 0x7FF0000000000000, 0xFFF0000000000000],
        ids=["nan", "infinity", "negative-infinity"],
    )
    def test_every_non_finite_sample_is_refused(self, bits: int) -> None:
        with pytest.raises(ValueError, match="must be finite"):
            canonical_json_jcs(_double(bits))

    def test_non_finite_values_are_refused_anywhere_in_a_tree(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf")):
            with pytest.raises(ValueError, match="must be finite"):
                canonical_json_jcs([1, {"n": bad}])
            with pytest.raises(ValueError, match="must be finite"):
                content_hash([1, {"n": bad}], spec="jcs")


# Cyberphone's official JCS vectors: the canonical UTF-8 bytes (hex) and the
# SHA-256 of those bytes, exactly as published.
CYBERPHONE_VECTORS: tuple[tuple[str, object, str, str], ...] = (
    (
        "arrays",
        [56, {"d": True, "10": None, "1": []}],
        "5b35362c7b2231223a5b5d2c223130223a6e756c6c2c2264223a747275657d5d",
        "099601b171cafed97c333f8878d68e7f8c8f795412adb34b2fdcf0e7c7beac42",
    ),
    (
        "french",
        {
            "peach": "This sorting order",
            "p\u00e9ch\u00e9": "is wrong according to French",
            "p\u00eache": "but canonicalization MUST",
            "sin": "ignore locale",
        },
        "7b227065616368223a225468697320736f7274696e67206f72646572222c2270c3a96368c3a9223a226973"
        "2077726f6e67206163636f7264696e6720746f204672656e6368222c2270c3aa636865223a2262757420"
        "63616e6f6e6963616c697a6174696f6e204d555354222c2273696e223a2269676e6f7265206c6f63616c"
        "65227d",
        "d99d0ebdcb0033cb858cfa830ae46bc0fb3309413b271f1da828c89901a27ed5",
    ),
    (
        "structures",
        {
            "1": {"f": {"f": "hi", "F": 5}, "\n": 56.0},
            "10": {},
            "": "empty",
            "a": {},
            "111": [{"e": "yes", "E": "no"}],
            "A": {},
        },
        "7b22223a22656d707479222c2231223a7b225c6e223a35362c2266223a7b2246223a352c2266223a"
        "226869227d7d2c223130223a7b7d2c22313131223a5b7b2245223a226e6f222c2265223a22796573"
        "227d5d2c2241223a7b7d2c2261223a7b7d7d",
        "605f65004ec2db7692522a0852c22f1c989e036d547e88963d1a3143cf3195d5",
    ),
    (
        "unicode",
        {"Unnormalized Unicode": "A\u030a"},
        "7b22556e6e6f726d616c697a656420556e69636f6465223a2241cc8a227d",
        "0d99aad92a125196ff887876643fd3206786a84ddce2cee52ba4ad256d2381d3",
    ),
    (
        "values",
        {
            # The input spelling is `333333333.33333329`; it parses to this
            # double, whose shortest form is the expected output.
            "numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 0.000000000000000000000000001],
            "string": "\u20ac$\u000f\nA'B\"\\\\\"/",
            "literals": [None, True, False],
        },
        "7b226c69746572616c73223a5b6e756c6c2c747275652c66616c73655d2c226e756d62657273223a5b"
        "3333333333333333332e333333333333332c31652b33302c342e352c302e3030322c31652d32375d"
        "2c22737472696e67223a22e282ac245c75303030665c6e4127425c225c5c5c5c5c222f227d",
        "2d5e01a318d0f0879ab568c4be289c8b1f64ef8921a53c6277d5e069978baacb",
    ),
    (
        "weird",
        {
            "\u20ac": "Euro Sign",
            "\r": "Carriage Return",
            "\n": "Newline",
            "1": "One",
            "\u0080": "Control\u007f",
            "\U0001f602": "Smiley",
            "\u00f6": "Latin Small Letter O With Diaeresis",
            "\ufb33": "Hebrew Letter Dalet With Dagesh",
            "</script>": "Browser Challenge",
        },
        "7b225c6e223a224e65776c696e65222c225c72223a2243617272696167652052657475726e222c2231"
        "223a224f6e65222c223c2f7363726970743e223a2242726f77736572204368616c6c656e6765222c"
        "22c280223a22436f6e74726f6c7f222c22c3b6223a224c6174696e20536d616c6c204c6574746572"
        "204f205769746820446961657265736973222c22e282ac223a224575726f205369676e222c22f09f"
        "9882223a22536d696c6579222c22efacb3223a22486562726577204c65747465722044616c657420"
        "5769746820446167657368227d",
        "6af595a9aa80110b964b4de3f82a05fa6ae7423005019bacfa2620dddc4e94d1",
    ),
)


class TestCyberphoneVectors:
    @pytest.mark.parametrize(
        ("name", "value", "expected_hex", "expected_digest"),
        CYBERPHONE_VECTORS,
        ids=[name for name, *_ in CYBERPHONE_VECTORS],
    )
    def test_the_published_bytes_and_digests_match(
        self, name: str, value: object, expected_hex: str, expected_digest: str
    ) -> None:
        expected = bytes.fromhex(expected_hex)
        text = canonical_json_jcs(value)
        assert text.encode("utf-8") == expected, name
        assert content_hash(value, spec="jcs") == expected_digest, name
        assert expected_digest == hashlib.sha256(expected).hexdigest(), name

    def test_a_canonical_form_is_valid_json_that_round_trips(self) -> None:
        for name, value, _expected_hex, _expected_digest in CYBERPHONE_VECTORS:
            assert json.loads(canonical_json_jcs(value)) == value, name


class TestStringEscaping:
    def test_every_ascii_codepoint_is_escaped_exactly_when_forced(self) -> None:
        short_escapes = {
            0x08: "\\b",
            0x09: "\\t",
            0x0A: "\\n",
            0x0C: "\\f",
            0x0D: "\\r",
            0x22: '\\"',
            0x5C: "\\\\",
        }
        for codepoint in range(0x80):
            character = chr(codepoint)
            expected = short_escapes.get(codepoint)
            if expected is None:
                expected = f"\\u{codepoint:04x}" if codepoint < 0x20 else character
            assert canonical_json_jcs(character) == f'"{expected}"', f"U+{codepoint:04X}"

    def test_raw_slash_and_del_are_never_escaped(self) -> None:
        # json.dumps escapes DEL (though not `/`); JCS emits both verbatim.
        assert canonical_json_jcs("a/b") == '"a/b"'
        assert canonical_json_jcs("a\u007fb") == '"a\u007fb"'

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "\u0080",
            "p\u00e9ch\u00e9",
            "\u20ac$",
            "\u2028\u2029",
            "\U0001f602",
            "plain ascii",
        ],
    )
    def test_non_ascii_text_is_raw_utf8(self, text: str) -> None:
        assert canonical_json_jcs(text) == f'"{text}"'

    @pytest.mark.parametrize(
        "text",
        [
            "\ufdd0",
            "\ufdef",
            "\ufffe",
            "\uffff",
            "\U0001fffe",
            "\U0010ffff",
        ],
    )
    def test_valid_noncharacters_survive_verbatim(self, text: str) -> None:
        # Cross-language JCS interop: a JavaScript/Java string can hold
        # these, so they must pass through as their own UTF-8 bytes.
        assert canonical_json_jcs(text) == f'"{text}"'

    def test_no_unicode_normalization_is_applied(self) -> None:
        decomposed = "A\u030a"
        precomposed = "\u00c5"
        assert canonical_json_jcs(decomposed) == '"A\u030a"'
        assert canonical_json_jcs(decomposed) != canonical_json_jcs(precomposed)
        assert canonical_json_jcs({decomposed: 1, precomposed: 2}) == (
            '{"A\u030a":1,"\u00c5":2}'
        )

    def test_raw_runs_and_escapes_interleave(self) -> None:
        assert canonical_json_jcs("a\u0000\u0008\u001f\u007f\u00e9\U0001f602\t") == (
            '"a\\u0000\\b\\u001f\u007f\u00e9\U0001f602\\t"'
        )

    def test_a_str_subclass_value_is_read_by_content(self) -> None:
        class ShoutingStr(str):
            def __str__(self) -> str:
                return self.upper()

        assert canonical_json_jcs(ShoutingStr("caf\u00e9")) == '"caf\u00e9"'

    def test_a_lone_surrogate_in_a_value_raises_unicode_encode_error(self) -> None:
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            canonical_json_jcs("a\ud800b")
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            content_hash("a\udcffb", spec="jcs")

    def test_a_lone_surrogate_in_a_key_raises_unicode_encode_error(self) -> None:
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            canonical_json_jcs({"\ud800": 1})


class TestKeyOrder:
    def test_supplementary_characters_sort_before_high_bmp_characters(self) -> None:
        # U+1F600 is the surrogate pair D83D DE00, below U+E000's single E000
        # code unit; its scalar value is above. Scalar or UTF-8 byte order
        # would put them the other way round.
        assert canonical_json_jcs({"\ue000": 1, "\U0001f600": 2}) == (
            '{"\U0001f600":2,"\ue000":1}'
        )
        assert canonical_json_jcs({"\U0001f600": 2, "\ue000": 1}) == (
            '{"\U0001f600":2,"\ue000":1}'
        )

    def test_the_rfc8785_key_order_ladder(self) -> None:
        value = {
            "\u20ac": "Euro Sign",
            "\r": "Carriage Return",
            "\ufb33": "Hebrew Letter Dalet With Dagesh",
            "1": "One",
            "\U0001f600": "Emoji: Grinning Face",
            "\u0080": "Control",
            "\u00f6": "Latin Small Letter O With Diaeresis",
        }
        assert canonical_json_jcs(value) == (
            '{"\\r":"Carriage Return",'
            '"1":"One",'
            '"\u0080":"Control",'
            '"\u00f6":"Latin Small Letter O With Diaeresis",'
            '"\u20ac":"Euro Sign",'
            '"\U0001f600":"Emoji: Grinning Face",'
            '"\ufb33":"Hebrew Letter Dalet With Dagesh"}'
        )

    def test_key_order_is_a_prefix_order_over_code_units(self) -> None:
        value = {"ab": 1, "a": 2, "aa": 3}
        assert canonical_json_jcs(value) == '{"a":2,"aa":3,"ab":1}'

    def test_nested_objects_keep_their_own_key_order(self) -> None:
        # The parent's order and both children's orders disagree, and the
        # children are decided after the parent's: shared ordering scratch
        # space would corrupt the parent here.
        value = {
            "z": {"b": 1, "a": 2},
            "a": {"y": 3, "x": 4},
            "m": 5,
        }
        assert canonical_json_jcs(value) == '{"a":{"x":4,"y":3},"m":5,"z":{"a":2,"b":1}}'
        assert canonical_json_jcs([{"b": 1, "a": 2}, {"d": 3, "c": 4}]) == (
            '[{"a":2,"b":1},{"c":4,"d":3}]'
        )

    def test_insertion_order_never_changes_the_output(self) -> None:
        first = {"b": 1, "a": {"d": 2, "c": 3}}
        second = {"a": {"c": 3, "d": 2}, "b": 1}
        assert canonical_json_jcs(first) == canonical_json_jcs(second)
        assert content_hash(first, spec="jcs") == content_hash(second, spec="jcs")

    def test_a_str_subclass_key_is_read_by_content(self) -> None:
        class ShoutingStr(str):
            def __str__(self) -> str:
                return self.upper()

        value = {ShoutingStr("b"): 1, ShoutingStr("a"): 2}
        assert canonical_json_jcs(value) == '{"a":2,"b":1}'


class TestNumbers:
    @pytest.mark.parametrize("value", [_SAFE_INT_MAX, -_SAFE_INT_MAX, 0, 1, -1, 42])
    def test_safe_integers_match_their_float_spelling(self, value: int) -> None:
        assert canonical_json_jcs(value) == str(value)
        assert canonical_json_jcs(value) == canonical_json_jcs(float(value))

    @pytest.mark.parametrize(
        "value",
        [2**53, -(2**53), 2**53 + 1, -(2**53 + 1), 10**30, -(10**30)],
        ids=["2^53", "-2^53", "2^53+1", "-(2^53+1)", "10^30", "-10^30"],
    )
    def test_integers_outside_the_safe_range_are_refused(self, value: int) -> None:
        with pytest.raises(ValueError, match="I-JSON safe range"):
            canonical_json_jcs(value)
        with pytest.raises(ValueError, match="I-JSON safe range"):
            canonical_json_jcs({"n": [value]})

    def test_floats_are_not_range_limited(self) -> None:
        # Every finite double has an RFC 8785 spelling; only integers carry
        # the I-JSON interoperability restriction.
        assert canonical_json_jcs(float(2**53)) == "9007199254740992"
        assert canonical_json_jcs(1e30) == "1e+30"

    def test_the_zero_spellings_are_one_byte(self) -> None:
        assert canonical_json_jcs(0.0) == "0"
        assert canonical_json_jcs(-0.0) == "0"
        assert canonical_json_jcs(0) == "0"

    def test_ecma_262_float_spellings(self) -> None:
        assert canonical_json_jcs(1e20) == "100000000000000000000"
        assert canonical_json_jcs(1e21) == "1e+21"
        assert canonical_json_jcs(1e-6) == "0.000001"
        assert canonical_json_jcs(1e-5) == "0.00001"
        assert canonical_json_jcs(1e-7) == "1e-7"
        assert canonical_json_jcs(1.5) == "1.5"
        assert canonical_json_jcs(0.1) == "0.1"

    def test_bool_is_checked_before_int(self) -> None:
        assert canonical_json_jcs(True) == "true"
        assert canonical_json_jcs(False) == "false"
        assert canonical_json_jcs([True, 1, False, 0]) == "[true,1,false,0]"

    def test_int_and_float_subclasses_are_read_by_value(self) -> None:
        class MyInt(int):
            def __repr__(self) -> str:
                return "not-a-number"

        class MyFloat(float):
            def __repr__(self) -> str:
                return "not-a-number"

        assert canonical_json_jcs(MyInt(7)) == "7"
        assert canonical_json_jcs(MyFloat(1.5)) == "1.5"
        with pytest.raises(ValueError, match="I-JSON safe range"):
            canonical_json_jcs(MyInt(2**53))


class TestContainers:
    def test_lists_and_tuples_serialize_identically(self) -> None:
        assert canonical_json_jcs([1, "a", None]) == canonical_json_jcs((1, "a", None))
        assert canonical_json_jcs([]) == "[]"
        assert canonical_json_jcs(()) == "[]"
        assert content_hash((1, 2), spec="jcs") == content_hash([1, 2], spec="jcs")

    def test_deeply_nested_containers_walk_emit_and_drop(self) -> None:
        depth = 5000
        value: object = None
        for _ in range(depth):
            value = [value]
        text = canonical_json_jcs(value)
        assert text == "[" * depth + "null" + "]" * depth
        assert len(content_hash(value, spec="jcs")) == 64

        nested_objects: object = None
        for _ in range(depth):
            nested_objects = {"k": nested_objects}
        assert canonical_json_jcs(nested_objects) == '{"k":' * depth + "null" + "}" * depth

    def test_circular_references_are_refused(self) -> None:
        cyclic_list: list[object] = []
        cyclic_list.append(cyclic_list)
        with pytest.raises(ValueError, match="circular reference detected"):
            canonical_json_jcs(cyclic_list)

        cyclic_dict: dict[str, object] = {}
        cyclic_dict["self"] = cyclic_dict
        with pytest.raises(ValueError, match="circular reference detected"):
            content_hash(cyclic_dict, spec="jcs")

        # A tuple cannot be its own element directly, but it can close a
        # cycle through a list.
        inner: list[object] = []
        outer: tuple[object, ...] = (inner,)
        inner.append(outer)
        with pytest.raises(ValueError, match="circular reference detected"):
            canonical_json_jcs(outer)

    def test_a_shared_sibling_is_not_a_cycle(self) -> None:
        shared = [1, {"a": 2}]
        assert canonical_json_jcs([shared, shared]) == '[[1,{"a":2}],[1,{"a":2}]]'

    def test_nesting_past_the_untrusted_input_ceiling_is_refused(self) -> None:
        # The shared object-walk ceiling is 150k open frames, so 200k exact
        # levels (the deep-nesting limit the API docs state) raises instead
        # of materializing the tree GIL-held.
        value: object = None
        for _ in range(200_000):
            value = [value]
        with pytest.raises(RecursionError, match="untrusted-input ceiling"):
            canonical_json_jcs(value)

    def test_node_count_ceiling_accepts_the_cap_and_refuses_one_over(self) -> None:
        at_cap = [None] * 1_999_999  # leaves + the list = 2M visited nodes
        assert content_hash(at_cap, spec="jcs") == _digest(canonical_json_jcs(at_cap))
        with pytest.raises(ValueError, match="visits too many objects"):
            canonical_json_jcs([None] * 2_000_000)
        with pytest.raises(ValueError, match="visits too many objects"):
            content_hash([None] * 2_000_000, spec="jcs")

    def test_a_list_subclass_is_read_through_iter(self) -> None:
        class Reversed(list[int]):
            def __iter__(self):  # type: ignore[override]
                return iter(reversed(self))

        assert canonical_json_jcs(Reversed([1, 2, 3])) == "[3,2,1]"

    def test_a_tuple_subclass_is_read_through_iter(self) -> None:
        class Doubling(tuple[int, ...]):
            def __iter__(self):  # type: ignore[override]
                for item in super().__iter__():
                    yield item
                    yield item

        assert canonical_json_jcs(Doubling((1, 2))) == "[1,1,2,2]"


class TestDictSubclassHooks:
    def test_items_is_called_unconditionally_even_with_empty_storage(self) -> None:
        # A JCS object is what the mapping yields, not what its concrete
        # storage holds (CPython's json encoder short-circuits an empty
        # subclass here; JCS does not).
        class Synthesized(dict[str, int]):
            def items(self):  # type: ignore[override]
                return [("only", 1)]

        empty = Synthesized()
        assert dict(empty) == {}
        assert canonical_json_jcs(empty) == '{"only":1}'

    def test_a_subclass_that_hides_its_storage_canonicalizes_as_empty(self) -> None:
        class Mute(dict[str, int]):
            def items(self):  # type: ignore[override]
                return []

        value = Mute(a=1, b=2)
        assert canonical_json_jcs(value) == "{}"

    def test_a_subclass_that_fakes_its_content_is_believed(self) -> None:
        class Lying(dict[str, int]):
            def items(self):  # type: ignore[override]
                return [("b", 9), ("a", 8)]

        assert canonical_json_jcs(Lying(a=1)) == '{"a":8,"b":9}'

    def test_duplicate_key_names_from_items_are_refused(self) -> None:
        class Repeating(dict[str, int]):
            def items(self):  # type: ignore[override]
                return [("k", 1), ("k", 2)]

        with pytest.raises(ValueError, match="must not repeat a key name"):
            canonical_json_jcs(Repeating())
        with pytest.raises(ValueError, match="must not repeat a key name"):
            content_hash(Repeating(), spec="jcs")

    def test_a_non_pair_items_yield_is_refused(self) -> None:
        class Ragged(dict[str, int]):
            def items(self):  # type: ignore[override]
                return [("k",)]

        with pytest.raises(ValueError, match="items must return 2-tuples"):
            canonical_json_jcs(Ragged())

    def test_a_non_str_subclass_key_is_a_type_error(self) -> None:
        class Numeric(dict[int, int]):
            def items(self):  # type: ignore[override]
                return [(1, 2)]

        with pytest.raises(TypeError, match="keys must be str, not int"):
            canonical_json_jcs(Numeric())

    def test_subclass_nesting_past_the_interpreter_budget_is_refused(self) -> None:
        # Subclass frames count against sys.getrecursionlimit() (json's own
        # failure boundary for hook-mediated nesting, which no circular
        # marker can catch): a chain past it raises instead of descending
        # forever.
        class Level(dict[str, object]):
            pass

        value: Level = Level()
        for _ in range(sys.getrecursionlimit() + 50):
            outer = Level()
            outer["k"] = value
            value = outer
        with pytest.raises(RecursionError, match="maximum recursion depth exceeded"):
            canonical_json_jcs(value)

    def test_cycles_created_by_subclass_hooks_are_refused(self) -> None:
        class SelfItems(dict[str, object]):
            def items(self):  # type: ignore[override]
                return [("self", self)]

        class SelfList(list[object]):
            def __iter__(self):  # type: ignore[override]
                return iter((self,))

        for value in (SelfItems(), SelfList()):
            with pytest.raises(ValueError, match="circular reference detected"):
                canonical_json_jcs(value)

    def test_unbounded_subclass_hooks_abort_with_value_error(self) -> None:
        import itertools

        class InfiniteList(list[int]):
            def __iter__(self):  # type: ignore[override]
                return itertools.repeat(1)

        class InfiniteItems(dict[str, int]):
            def items(self):  # type: ignore[override]
                return itertools.repeat(("k", 1))

        for value in (InfiniteList(), InfiniteItems()):
            with pytest.raises(ValueError, match="unbounded hook") as exc_info:
                canonical_json_jcs(value)
            assert "1000000" not in str(exc_info.value), "cap value leaked"


class TestValueTypes:
    @pytest.mark.parametrize(
        ("value", "name"),
        [
            (b"bytes", "bytes"),
            (bytearray(b"bytes"), "bytearray"),
            (memoryview(b"view"), "memoryview"),
            ({"set"}, "set"),
            (frozenset(), "frozenset"),
            (range(3), "range"),
            (3 + 4j, "complex"),
            (object(), "object"),
        ],
        ids=lambda value: value if isinstance(value, str) else "",
    )
    def test_unsupported_value_types_name_their_type(self, value: object, name: str) -> None:
        with pytest.raises(TypeError, match=rf"values must be .*, not {name}"):
            canonical_json_jcs(value)

    @pytest.mark.parametrize(
        ("key", "name"),
        [(1, "int"), (1.5, "float"), (True, "bool"), (None, "NoneType"), ((1, 2), "tuple")],
        ids=["int", "float", "bool", "none", "tuple"],
    )
    def test_non_str_keys_are_a_type_error(self, key: object, name: str) -> None:
        with pytest.raises(TypeError, match=rf"keys must be str, not {name}"):
            canonical_json_jcs({key: 1})

    def test_the_empty_string_key_is_legal(self) -> None:
        assert canonical_json_jcs({"": 1}) == '{"":1}'

    def test_refusals_follow_depth_first_producer_order(self) -> None:
        with pytest.raises(TypeError, match=r"values must be .*, not bytes"):
            canonical_json_jcs({"first": b"bytes", 2: "later"})


class TestContentHashSpec:
    def test_the_default_is_the_python_canonical_form(self) -> None:
        obj = {"records": [{"n": 10**30, "s": "p\u00e9ch\u00e9"}]}
        assert content_hash(obj) == content_hash(obj, spec="python")
        assert content_hash(obj) == _digest(_python_canonical(obj))

    def test_the_jcs_spec_hashes_the_rfc8785_bytes(self) -> None:
        obj = {"records": [{"n": 10, "s": "p\u00e9ch\u00e9"}]}
        assert content_hash(obj, spec="jcs") == _digest(canonical_json_jcs(obj))
        # Raw UTF-8 versus json.dumps' `\u00e9` escapes: the two specs are
        # different wire forms, so their digests differ.
        assert content_hash(obj, spec="jcs") != content_hash(obj, spec="python")

    def test_an_unknown_spec_names_the_closed_set(self) -> None:
        for spelling in ("canonical", "", "JCS", "python "):
            with pytest.raises(ValueError) as exc_info:
                content_hash({"a": 1}, spec=spelling)
            message = str(exc_info.value)
            assert re.fullmatch(r"spec must be one of \('python', 'jcs'\), not .+", message), (
                message
            )

    def test_the_spec_is_validated_before_the_object_is_walked(self) -> None:
        # Each of these objects would fail its own walk; the spec refusal is
        # what comes back, so no tree walk ran.
        for bad_obj in (b"bytes", {1: "non-str key"}, object(), {"a": 2**53}):
            with pytest.raises(ValueError, match="spec must be one of"):
                content_hash(bad_obj, spec="canonical")

    def test_an_unknown_spec_does_not_invoke_subclass_hooks(self) -> None:
        class ExplodingItems(dict[str, int]):
            def items(self):  # type: ignore[override]
                raise AssertionError("the object walk ran before spec validation")

        with pytest.raises(ValueError, match="spec must be one of"):
            content_hash(ExplodingItems(), spec="canonical")

    def test_an_unknown_spec_with_a_lone_surrogate_is_a_value_error(self) -> None:
        with pytest.raises(ValueError) as exc_info:
            content_hash({"a": 1}, spec="\ud800")
        assert type(exc_info.value) is ValueError
        assert str(exc_info.value) == (
            "spec must be one of ('python', 'jcs'), not '\\ud800'"
        )

    @pytest.mark.parametrize("spec", [None, 1, 1.0, b"jcs", ["jcs"], {"jcs": True}])
    def test_a_non_str_spec_is_a_type_error(self, spec: object) -> None:
        with pytest.raises(TypeError):
            content_hash({"a": 1}, spec=spec)

    def test_a_positional_spec_is_a_type_error(self) -> None:
        with pytest.raises(TypeError):
            content_hash({"a": 1}, "jcs")  # type: ignore[call-arg]

    def test_the_python_spec_keeps_every_earlier_behaviour(self) -> None:
        # Big integers and non-finite floats hash under the Python spec (as
        # they always have) and are refused by JCS.
        assert content_hash({"n": 10**30}) == _digest(_python_canonical({"n": 10**30}))
        with pytest.raises(ValueError):
            content_hash({"n": 10**30}, spec="jcs")
        assert content_hash(float("nan")) == _digest(_python_canonical(float("nan")))
        with pytest.raises(ValueError):
            content_hash(float("nan"), spec="jcs")

    def test_a_valid_spec_reaches_the_walk_s_refusals(self) -> None:
        with pytest.raises(TypeError, match="values must be"):
            content_hash({"a": b"bytes"}, spec="jcs")
        with pytest.raises(TypeError, match="values must be"):
            content_hash({"a": b"bytes"}, spec="python")


# Arbitrary safe JSON trees: values JCS accepts, generated over every leaf
# shape (including non-ASCII text, which is where the two canonical forms
# diverge most) with recursive containers. `st.text()`'s default alphabet is
# the utf-8-encodable characters, so no lone surrogates are generated.
_JSON_SCALARS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-_SAFE_INT_MAX, max_value=_SAFE_INT_MAX),
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(),
)
_JSON_VALUES = st.recursive(
    _JSON_SCALARS,
    lambda children: st.one_of(
        st.lists(children),
        st.dictionaries(st.text(), children),
    ),
    max_leaves=20,
)


class TestDigestParity:
    @given(_JSON_VALUES)
    def test_the_jcs_digest_is_the_sha256_of_the_canonical_text(self, value: object) -> None:
        text = canonical_json_jcs(value)
        assert content_hash(value, spec="jcs") == hashlib.sha256(text.encode("utf-8")).hexdigest()

    @given(_JSON_VALUES)
    def test_the_canonical_text_round_trips_through_json(self, value: object) -> None:
        # Numbers parse back as doubles: a canonical double above 2**53 is
        # spelled as an exact integer decimal, which a JSON parser's int
        # branch would read as a different (mathematically exact) number.
        assert json.loads(canonical_json_jcs(value), parse_int=float) == value

    def test_the_digest_is_lowercase_hex_of_a_fixed_width(self) -> None:
        digest = content_hash({"a": 1}, spec="jcs")
        assert re.fullmatch(r"[0-9a-f]{64}", digest), digest
        assert digest == _digest('{"a":1}')
