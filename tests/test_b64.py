"""Contract gate for ``tors.b64_encode_bytes``: byte-exact parity with
``base64.b64encode(raw).decode("ascii")`` (RFC 4648 standard alphabet, padded),
over arbitrary bytes.

Why this parity is the product: the OCR content-addressing path this replaces holds
the GIL for ~150ms of ``b64encode`` on a 100MB document (the measured motivating
case); the swap only works if the
encoded string is indistinguishable from the stdlib expression's, because it is
stored and compared (content-addressing), not just displayed.

Parity is pinned three ways, complementary by construction: hypothesis over
arbitrary bytes (unknown-shape guard), an exhaustive every-byte-value sweep (the
256 single bytes and all 65,536 two-byte pairs: every 6-bit symbol pair appears
as a data position, and every padding shape appears at lengths 1 and 2), and the
RFC 4648 §10 vectors pinned literally (known-answer proof that cannot pass by
accidental agreement with the local stdlib). Crate-side, the same semantics are
pinned by the RFC vectors in ``src/b64_impl.rs``.

The URL-safe (§5) and unpadded (§3.2) options add two independent axes, each with
its own stdlib spelling: ``base64.urlsafe_b64encode`` for the alphabet and the
trailing-``=`` strip for the padding. ``TestEncodeModes`` pins all four
combinations against those expressions, and ``TestKeywordArgumentContract`` pins
the keyword-only booleans' boundary (non-bool -> ``TypeError``).
"""

from __future__ import annotations

import base64

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tors import b64_encode_bytes


def _stdlib_b64(raw: bytes) -> str:
    """The contract expression, spelled out: the exact stdlib call being replaced."""
    return base64.b64encode(raw).decode("ascii")


def _stdlib_b64_mode(raw: bytes, *, urlsafe: bool, padding: bool) -> str:
    """The stdlib expression for one ``(alphabet, padding)`` mode.

    ``base64`` pads its output unconditionally, so the unpadded spelling is the
    same expression with the trailing ``=`` stripped (RFC 4648 §3.2 makes the
    padding optional); ``urlsafe_b64encode`` selects §5's alphabet.
    """
    encoded = (
        base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)
    ).decode("ascii")
    return encoded if padding else encoded.rstrip("=")


_ENCODE_MODES = [
    pytest.param(False, True, id="standard-padded"),
    pytest.param(False, False, id="standard-unpadded"),
    pytest.param(True, True, id="urlsafe-padded"),
    pytest.param(True, False, id="urlsafe-unpadded"),
]


class TestParityOverArbitraryBytes:
    @given(st.binary(max_size=64))
    @settings(max_examples=500)
    def test_equals_the_stdlib_expression(self, raw: bytes) -> None:
        assert b64_encode_bytes(raw) == _stdlib_b64(raw)

    @given(st.binary(min_size=1, max_size=6))
    @settings(max_examples=300)
    def test_output_is_ascii_only_and_4_ceil_3_len(self, raw: bytes) -> None:
        # Structural consequences of the contract that hold independent of the
        # exact symbols: ASCII-only output, length exactly ceil(n/3)*4.
        encoded = b64_encode_bytes(raw)
        assert encoded.isascii()
        assert len(encoded) == 4 * ((len(raw) + 2) // 3)


class TestExhaustiveSweeps:
    def test_every_single_byte_value(self) -> None:
        for value in range(256):
            raw = bytes([value])
            assert b64_encode_bytes(raw) == _stdlib_b64(raw), f"byte 0x{value:02x}"

    def test_every_two_byte_pair(self) -> None:
        # All 65,536 pairs: every ordered pair of 6-bit symbols lands in a data
        # position, and both one-byte padding shapes (== and =) appear.
        for hi in range(256):
            for lo in range(256):
                raw = bytes([hi, lo])
                assert b64_encode_bytes(raw) == _stdlib_b64(raw), f"pair 0x{hi:02x}0x{lo:02x}"

    @pytest.mark.parametrize("length", range(65))
    def test_every_length_up_to_64(self, length: int) -> None:
        # 0..64 covers every padding shape and several 3-byte group boundaries
        # with data that varies per length (i % 251 breaks alignment repetition).
        raw = bytes((i * 251 + 7) % 256 for i in range(length))
        assert b64_encode_bytes(raw) == _stdlib_b64(raw)

    @pytest.mark.parametrize(
        "length",
        [3000, 3001, 3002, 30000, 30001, 30002],
        ids=["3000", "3001", "3002", "30000", "30001", "30002"],
    )
    def test_each_residue_mod_three_at_realistic_sizes(self, length: int) -> None:
        # The padding shapes at sizes a real payload produces, not just toy
        # lengths: one cell per residue class mod 3 at ~3KB and ~30KB.
        raw = bytes((i * 131 + 11) % 256 for i in range(length))
        assert b64_encode_bytes(raw) == _stdlib_b64(raw)


class TestRfc4648Vectors:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ],
        ids=["empty", "f", "fo", "foo", "foob", "fooba", "foobar"],
    )
    def test_rfc_4648_section_10_vectors_verbatim(self, raw: bytes, expected: str) -> None:
        """The RFC's own test vectors, pinned literally; a wrong alphabet or
        padding wiring cannot hide behind parity with the local stdlib alone.
        The vectors avoid values 62/63, so both alphabets spell them
        identically: the URL-safe spelling is the same literal, pinning that
        the alphabet switch does not disturb the 62 shared symbols."""
        assert b64_encode_bytes(raw) == expected
        assert b64_encode_bytes(raw, urlsafe=True) == expected

    def test_a_four_byte_emoji_encodes_to_its_known_encoding(self) -> None:
        assert b64_encode_bytes("\U0001f600".encode("utf-8")) == "8J+YgA=="


class TestEncodeModes:
    """The URL-safe (§5) and unpadded (§3.2) axes, each pinned against the
    stdlib expression that spells it: ``urlsafe_b64encode`` for the alphabet and
    the trailing-``=`` strip for the padding. All four combinations are checked
    because the axes are independent."""

    @pytest.mark.parametrize(("urlsafe", "padding"), _ENCODE_MODES)
    @given(st.binary(max_size=64))
    @settings(max_examples=300)
    def test_each_mode_equals_its_stdlib_expression(
        self, urlsafe: bool, padding: bool, raw: bytes
    ) -> None:
        assert b64_encode_bytes(raw, urlsafe=urlsafe, padding=padding) == _stdlib_b64_mode(
            raw, urlsafe=urlsafe, padding=padding
        )

    @pytest.mark.parametrize(("urlsafe", "padding"), _ENCODE_MODES)
    def test_every_single_byte_value_in_each_mode(self, urlsafe: bool, padding: bool) -> None:
        # All 256 single bytes: every 6-bit symbol appears as a data position
        # (byte >> 2 covers 0..=63), so both alphabets' 62/63 symbols are hit.
        for value in range(256):
            raw = bytes([value])
            assert b64_encode_bytes(raw, urlsafe=urlsafe, padding=padding) == _stdlib_b64_mode(
                raw, urlsafe=urlsafe, padding=padding
            ), f"byte 0x{value:02x} urlsafe={urlsafe} padding={padding}"

    @pytest.mark.parametrize(("urlsafe", "padding"), _ENCODE_MODES)
    def test_output_uses_only_its_own_alphabet(
        self, urlsafe: bool, padding: bool
    ) -> None:
        # The output only ever uses its own alphabet's 62/63 symbols, and its
        # length follows the padding axis: ceil(n/3)*4 padded, otherwise the
        # unpadded spelling of the same symbols.
        for length in range(10):
            raw = bytes(range(length))
            encoded = b64_encode_bytes(raw, urlsafe=urlsafe, padding=padding)
            assert encoded.isascii()
            if padding:
                assert len(encoded) == 4 * ((len(raw) + 2) // 3)
            else:
                assert encoded == b64_encode_bytes(raw, urlsafe=urlsafe).rstrip("=")
            if urlsafe:
                assert "+" not in encoded and "/" not in encoded
            else:
                assert "-" not in encoded and "_" not in encoded

    def test_the_alphabets_differ_only_at_six_bit_values_62_and_63(self) -> None:
        # \xfb\xff\xbf groups to 62,63,62,63: the only two symbols the
        # alphabets disagree on, pinned literally in both spellings.
        probe = b"\xfb\xff\xbf"
        assert b64_encode_bytes(probe) == "+/+/"
        assert b64_encode_bytes(probe, urlsafe=True) == "-_-_"

    @pytest.mark.parametrize(
        ("raw", "unpadded"),
        [
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
        ],
        ids=["empty", "f", "fo", "foo", "foob", "fooba", "foobar"],
    )
    def test_the_unpadded_spelling_only_omits_the_trailing_equals(
        self, raw: bytes, unpadded: str
    ) -> None:
        assert b64_encode_bytes(raw, padding=False) == unpadded
        assert b64_encode_bytes(raw, padding=False) == b64_encode_bytes(raw).rstrip("=")


class TestKeywordArgumentContract:
    @pytest.mark.parametrize("keyword", ["urlsafe", "padding"])
    @pytest.mark.parametrize(
        "value", [1, 0, "true", None, 1.0], ids=["int1", "int0", "str", "none", "float"]
    )
    def test_non_bool_keywords_raise_type_error(self, keyword: str, value: object) -> None:
        """The keyword-only switches are booleans at the boundary: pyo3's
        ``bool`` extraction raises ``TypeError`` for anything that is not a
        Python ``bool`` (ints, strings, ``None``), rather than truth-testing an
        arbitrary object."""
        with pytest.raises(TypeError):
            b64_encode_bytes(b"abc", **{keyword: value})  # type: ignore[arg-type]

    def test_an_unknown_keyword_raises_type_error(self) -> None:
        with pytest.raises(TypeError):
            b64_encode_bytes(b"abc", url_safe=True)  # type: ignore[call-arg]


class TestBytesOnlyArgumentContract:
    """Exactly ``bytes``, the same immutable zero-copy borrow contract as
    ``decode_utf8`` (see tests/test_decode_utf8.py's module docstring): writable
    or non-bytes inputs would either race a GIL-released read or not be bytes at
    all."""

    @pytest.mark.parametrize(
        "not_bytes",
        [bytearray(b"abc"), memoryview(b"abc"), "abc", 123, None],
        ids=["bytearray", "memoryview", "str", "int", "none"],
    )
    def test_non_bytes_arguments_raise_type_error(self, not_bytes: object) -> None:
        with pytest.raises(TypeError):
            b64_encode_bytes(not_bytes)  # type: ignore[arg-type]
