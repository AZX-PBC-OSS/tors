"""Contract gate for ``tors.decode_auto``: decode bytes whose encoding is not
known up front, over the precedence ladder ``src/encoding_impl.rs`` documents.

The three tiers are pinned against the authority each one replaces:

- a BOM tier against the stdlib's own sniffing codec (``"utf-8-sig"``,
  ``"utf-16"``, ``"utf-32"``): same text, and on malformed input the same
  ``.start``/``.end``/``.reason``/``.object`` with the BOM included;
- the valid-UTF-8 fast path against ``bytes.decode("utf-8")``;
- the heuristic tier against the property that matters for an ingestion
  pipeline: the returned label is a real ``codecs.lookup`` name, decoding the
  fixture with it recovers the original text, and a strict failure reports the
  tier's own label with a span inside the input.

The cross-tier properties (replace never raises, strict either succeeds with
the replace text and label or raises a ``UnicodeDecodeError`` carrying that
same label) are what keeps the two error modes from drifting apart.

The heuristic tier is a guesser, so its exact answer is pinned only for
fixtures whose text is unambiguous under the detector's own statistics; the
hypothesis cells assert the contract, not a codec name, elsewhere.
"""

from __future__ import annotations

import codecs

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tors import decode_auto

_UTF8_BOM = b"\xef\xbb\xbf"
_UTF16LE_BOM = b"\xff\xfe"
_UTF16BE_BOM = b"\xfe\xff"
_UTF32LE_BOM = b"\xff\xfe\x00\x00"
_UTF32BE_BOM = b"\x00\x00\xfe\xff"

_WINDOWS_1252_TEXT = "naïve café € ’ smart quotes"
_SHIFT_JIS_TEXT = "日本語のテキストです。"
_GBK_TEXT = "中文文本测试内容。"
_BIG5_TEXT = "繁體中文測試內容。"
_EUC_KR_TEXT = "한국어 텍스트입니다."
_CHARDET_SAMPLE_BYTES = 64 * 1024


def _decoded(raw: bytes, **kwargs: object) -> tuple[str, str]:
    text, encoding = decode_auto(raw, return_encoding=True, **kwargs)  # type: ignore[arg-type]
    return text, encoding


class TestBomTierMatchesTheStdlibCodec:
    """A recognized BOM wins over everything else and is stripped, exactly as
    the stdlib's sniffing codecs do. Each cell compares against the codec that
    owns that BOM, so a regression in the ladder's order or its BOM offset
    fails here rather than silently mis-decoding."""

    @given(body=st.binary(max_size=64))
    @settings(max_examples=400)
    def test_utf8_bom_matches_utf_8_sig(self, body: bytes) -> None:
        raw = _UTF8_BOM + body
        try:
            expected = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            with pytest.raises(UnicodeDecodeError) as info:
                decode_auto(raw)
            got = info.value
            # `utf-8-sig` strips the marker and then hands the body to the
            # plain UTF-8 decoder, so its error span (and `.object`) are
            # body-relative. `decode_auto` reports the same failure in the
            # caller's coordinates, marker included, which is the contract.
            assert (got.start, got.end) == (exc.start + len(_UTF8_BOM), exc.end + len(_UTF8_BOM))
            assert got.reason == exc.reason
            assert got.object == raw
            return
        assert _decoded(raw) == (expected, "UTF-8")

    @given(body=st.binary(max_size=64))
    @settings(max_examples=400)
    def test_utf16_bom_matches_the_plain_utf_16_codec(self, body: bytes) -> None:
        for bom, label in ((_UTF16LE_BOM, "UTF-16LE"), (_UTF16BE_BOM, "UTF-16BE")):
            if bom == _UTF16LE_BOM and body.startswith(b"\x00\x00"):
                # The four-byte UTF-32LE marker wins this deliberate collision;
                # the UTF-32 property below owns that input's oracle.
                continue
            raw = bom + body
            try:
                expected = raw.decode("utf-16")
            except UnicodeDecodeError as exc:
                with pytest.raises(UnicodeDecodeError) as info:
                    decode_auto(raw)
                got = info.value
                assert (got.start, got.end, got.reason) == (exc.start, exc.end, exc.reason)
                assert got.object == raw
                continue
            assert _decoded(raw) == (expected, label)

    @given(body=st.binary(max_size=64))
    @settings(max_examples=400)
    def test_utf32_bom_matches_the_plain_utf_32_codec(self, body: bytes) -> None:
        for bom, label in ((_UTF32LE_BOM, "UTF-32LE"), (_UTF32BE_BOM, "UTF-32BE")):
            raw = bom + body
            assert decode_auto(raw, errors="replace") == raw.decode("utf-32", errors="replace")
            try:
                expected = raw.decode("utf-32")
            except UnicodeDecodeError as exc:
                with pytest.raises(UnicodeDecodeError) as info:
                    decode_auto(raw)
                got = info.value
                assert (got.start, got.end, got.reason) == (exc.start, exc.end, exc.reason)
                assert got.object == raw
                continue
            assert _decoded(raw) == (expected, label)

    def test_the_four_byte_utf32_le_bom_is_never_read_as_a_utf16_le_bom(self) -> None:
        """``FF FE 00 00`` is both marker spellings' prefix. UTF-32LE must win:
        read as UTF-16LE the text would begin with a NUL the caller never
        wrote."""
        raw = _UTF32LE_BOM + "A".encode("utf-32-le")
        text, encoding = _decoded(raw)
        assert (text, encoding) == ("A", "UTF-32LE")
        assert not text.startswith("\x00")

    def test_a_bare_bom_decodes_to_the_empty_string(self) -> None:
        for raw, label in (
            (_UTF8_BOM, "UTF-8"),
            (_UTF16LE_BOM, "UTF-16LE"),
            (_UTF16BE_BOM, "UTF-16BE"),
            (_UTF32LE_BOM, "UTF-32LE"),
            (_UTF32BE_BOM, "UTF-32BE"),
        ):
            assert _decoded(raw) == ("", label)
            assert decode_auto(raw) == ""

    def test_exactly_one_bom_is_stripped(self) -> None:
        """A doubled marker leaves the second one in the text as a literal
        U+FEFF, matching the stdlib's sniffing codecs."""
        assert _decoded(_UTF8_BOM + _UTF8_BOM + b"A") == ("\ufeffA", "UTF-8")
        assert _decoded(_UTF16LE_BOM + _UTF16LE_BOM) == ("\ufeff", "UTF-16LE")
        assert _decoded(_UTF32LE_BOM + _UTF32LE_BOM) == ("\ufeff", "UTF-32LE")

    def test_utf32_astral_scalars_survive_both_byte_orders(self) -> None:
        for bom, codec, label in (
            (_UTF32LE_BOM, "utf-32-le", "UTF-32LE"),
            (_UTF32BE_BOM, "utf-32-be", "UTF-32BE"),
        ):
            raw = bom + "\U0001f600".encode(codec)
            assert _decoded(raw) == ("\U0001f600", label)

    def test_utf32_replace_emits_one_replacement_per_bad_unit(self) -> None:
        raw = _UTF32LE_BOM + (
            ("A".encode("utf-32-le"))
            + b"\x00\xd8\x00\x00"  # U+D800, a surrogate
            + ("B".encode("utf-32-le"))
            + b"\xff\xff\xff\xff"  # above U+10FFFF
            + ("C".encode("utf-32-le"))
            + b"B"  # a truncated tail
        )
        assert decode_auto(raw, errors="replace") == "A\ufffdB\ufffdC\ufffd"


class TestStrictErrorContract:
    """A strict failure is a real ``UnicodeDecodeError``: the tier's own label
    as ``.encoding``, the caller's bytes as ``.object``, and the span in the
    caller's coordinates (BOM included). The reasons are CPython's per-shape
    strings, which the stdlib cells above compare directly."""

    def test_utf32_truncated_tail_spans_from_the_incomplete_unit(self) -> None:
        raw = _UTF32LE_BOM + b"A\x00\x00\x00B"
        with pytest.raises(UnicodeDecodeError) as info:
            decode_auto(raw)
        exc = info.value
        assert (exc.encoding, exc.start, exc.end, exc.reason) == (
            "UTF-32LE",
            8,
            9,
            "truncated data",
        )
        assert exc.object == raw

    def test_utf32_surrogate_and_out_of_range_have_their_own_reasons(self) -> None:
        surrogate = _UTF32LE_BOM + b"\x00\xd8\x00\x00"
        with pytest.raises(UnicodeDecodeError) as info:
            decode_auto(surrogate)
        exc = info.value
        assert (exc.start, exc.end) == (4, 8)
        assert exc.reason == "code point in surrogate code point range(0xd800, 0xe000)"

        above_max = _UTF32BE_BOM + b"\x00\x11\x00\x00"
        with pytest.raises(UnicodeDecodeError) as info:
            decode_auto(above_max)
        exc = info.value
        assert (exc.encoding, exc.start, exc.end) == ("UTF-32BE", 4, 8)
        assert exc.reason == "code point not in range(0x110000)"

    def test_utf16_failure_reports_the_bom_bearing_span(self) -> None:
        raw = _UTF16LE_BOM + b"\x00\xd8"  # a high surrogate with nothing after it
        with pytest.raises(UnicodeDecodeError) as info:
            decode_auto(raw)
        exc = info.value
        assert (exc.encoding, exc.start, exc.end, exc.reason) == (
            "UTF-16LE",
            2,
            4,
            "unexpected end of data",
        )

    def test_utf8_bom_failure_reports_the_offending_byte_in_input_coordinates(self) -> None:
        raw = _UTF8_BOM + b"\xff"
        with pytest.raises(UnicodeDecodeError) as info:
            decode_auto(raw)
        exc = info.value
        assert (exc.encoding, exc.start, exc.end, exc.reason) == (
            "UTF-8",
            3,
            4,
            "invalid start byte",
        )

    def test_heuristic_tier_failure_excludes_decoder_lookahead_from_its_span(self) -> None:
        # In GBK's four-byte form, 81 30 81 starts a sequence but 41 cannot
        # terminate it. Only the first byte is malformed; the intervening 30
        # and 81 are lookahead that the decoder will reprocess.
        # The ASCII prefix also crosses strict decoding's output-buffer growth
        # boundaries before the malformed sequence.
        prefix = b"A" * 2048 + _GBK_TEXT.encode("gbk")
        raw = prefix + b"\x81\x30\x81\x41"
        with pytest.raises(UnicodeDecodeError) as info:
            decode_auto(raw, tld="cn")
        exc = info.value
        assert exc.encoding == "GBK"
        assert (exc.start, exc.end) == (len(prefix), len(prefix) + 1)
        assert exc.object == raw

    def test_heuristic_tier_failure_reports_its_label_and_exact_span(self) -> None:
        # The hint is what makes the guess deterministic: an undecodable byte
        # inside Japanese text is read as plausible windows-1252 without it, so
        # only the hinted call reaches the multi-byte decoder whose strict mode
        # can fail.
        raw = _SHIFT_JIS_TEXT.encode("shift_jis") + b"\xff"
        with pytest.raises(UnicodeDecodeError) as info:
            decode_auto(raw, tld="jp")
        exc = info.value
        assert (exc.encoding, exc.start, exc.end) == ("Shift_JIS", 22, 23)
        assert exc.object == raw
        assert decode_auto(raw, errors="replace", tld="jp") == _SHIFT_JIS_TEXT + "\ufffd"


class TestUtf8FastPath:
    @given(text=st.text(max_size=128))
    @settings(max_examples=400)
    def test_valid_utf8_is_utf8_and_one_leading_bom_is_stripped(self, text: str) -> None:
        raw = text.encode()
        # A leading U+FEFF is the one valid-UTF-8 spelling the BOM tier claims
        # first; it strips exactly that one marker.
        expected = text[1:] if text.startswith("\ufeff") else text
        assert _decoded(raw) == (expected, "UTF-8")
        assert decode_auto(raw) == expected
        assert decode_auto(raw, return_encoding=False) == expected

    def test_empty_bytes_are_empty_utf8(self) -> None:
        assert _decoded(b"") == ("", "UTF-8")

    def test_plain_ascii_is_utf8(self) -> None:
        assert _decoded(b"hello, plain ASCII text.") == ("hello, plain ASCII text.", "UTF-8")

    def test_pure_seven_bit_iso_2022_jp_fast_paths_as_utf8(self) -> None:
        """An ISO-2022-JP escape sequence is pure ASCII. Tier 2 cannot and must
        not defer to the heuristic because escaping only means something after
        a codec has been chosen, and unambiguous bytes win."""
        raw = b"\x1b$B$3$s$K$A$O\x1b(B"
        assert _decoded(raw) == (raw.decode("utf-8"), "UTF-8")
        assert _decoded(raw, tld="jp") == (raw.decode("utf-8"), "UTF-8")


class TestHeuristicTier:
    @pytest.mark.parametrize(
        ("text", "encoding", "label"),
        [
            (_WINDOWS_1252_TEXT, "windows-1252", "windows-1252"),
            (_SHIFT_JIS_TEXT, "shift_jis", "Shift_JIS"),
            (_GBK_TEXT, "gbk", "GBK"),
            (_EUC_KR_TEXT, "euc-kr", "EUC-KR"),
        ],
        ids=["windows-1252", "shift_jis", "gbk", "euc_kr"],
    )
    def test_a_legacy_fixture_decodes_back_to_its_text(
        self, text: str, encoding: str, label: str
    ) -> None:
        raw = text.encode(encoding)
        assert not _is_valid_utf8(raw), "the fixture must not be valid UTF-8"
        assert _decoded(raw) == (text, label)
        assert decode_auto(raw) == text

    @pytest.mark.parametrize(
        ("unit", "encoding", "label"),
        [
            (_SHIFT_JIS_TEXT, "shift_jis", "Shift_JIS"),
            (_GBK_TEXT, "gbk", "GBK"),
            (_SHIFT_JIS_TEXT, "euc-jp", "EUC-JP"),
            (_BIG5_TEXT, "big5", "Big5"),
        ],
        ids=["shift_jis", "gbk", "euc_jp", "big5"],
    )
    @pytest.mark.parametrize("prefix", ["", "a"], ids=["aligned", "mid_char_boundary"])
    def test_truncated_sample_window_preserves_multibyte_legacy_encoding(
        self, unit: str, encoding: str, label: str, prefix: str
    ) -> None:
        """A legacy document larger than the 64 KiB detector sample must
        decode cleanly regardless of whether the sample cap lands on or inside
        a multi-byte character. A 1-byte ASCII prefix shifts every 2-byte unit
        so byte 65,535 is a dangling lead byte; finalizing the truncated prefix
        as EOF would disqualify the true codec and silently fall back to
        mojibake."""
        unit_bytes = unit.encode(encoding)
        repeats = (_CHARDET_SAMPLE_BYTES // len(unit_bytes)) + 8
        expected = prefix + unit * repeats
        raw = expected.encode(encoding)
        assert len(raw) > _CHARDET_SAMPLE_BYTES
        assert _decoded(raw, errors="strict") == (expected, label)
        assert _decoded(raw, errors="replace") == (expected, label)

    def test_truncated_sample_window_preserves_the_utf8_candidate(self) -> None:
        """A mostly UTF-8 document with one bad byte after the detector window
        must still select UTF-8 when the cap splits a three-byte character.
        Finalizing that prefix as EOF would disqualify UTF-8 and silently decode
        the whole document as a legacy codec instead of reporting the real bad
        byte."""
        unit = _SHIFT_JIS_TEXT
        repeats = (_CHARDET_SAMPLE_BYTES // len(unit.encode())) + 8
        expected = unit * repeats
        raw = expected.encode() + b"\xff"
        assert len(raw) > _CHARDET_SAMPLE_BYTES
        assert raw[_CHARDET_SAMPLE_BYTES - 1] == 0xE3

        with pytest.raises(UnicodeDecodeError) as info:
            decode_auto(raw)
        exc = info.value
        assert (exc.encoding, exc.start, exc.end) == ("UTF-8", len(raw) - 1, len(raw))
        assert exc.object == raw
        assert _decoded(raw, errors="replace") == (expected + "\ufffd", "UTF-8")

    def test_truncated_sample_window_preserves_euc_kr_with_interleaved_ascii(self) -> None:
        """EUC-KR prose mixes two-byte characters with ASCII spaces and
        punctuation, so an ordinary document can put a dangling lead byte at
        the cap without any artificial prefix."""
        unit = _EUC_KR_TEXT
        repeats = (_CHARDET_SAMPLE_BYTES // len(unit.encode("euc-kr"))) + 8
        expected = unit * repeats
        raw = expected.encode("euc-kr")
        assert len(raw) > _CHARDET_SAMPLE_BYTES
        assert raw[_CHARDET_SAMPLE_BYTES - 1] == 0xB4

        assert _decoded(raw, errors="strict") == (expected, "EUC-KR")
        assert _decoded(raw, errors="replace") == (expected, "EUC-KR")

    def test_a_tld_hint_is_accepted_in_every_natural_spelling(self) -> None:
        raw = _SHIFT_JIS_TEXT.encode("shift_jis")
        baseline = _decoded(raw, tld="jp")
        assert _decoded(raw, tld=".jp") == baseline
        assert _decoded(raw, tld="JP") == baseline
        assert _decoded(raw, tld=".JP") == baseline
        # A hint the detector's own precondition rejects degrades to no hint.
        assert _decoded(raw, tld="example.co.jp") == _decoded(raw)
        assert _decoded(raw, tld="") == _decoded(raw)

    def test_every_label_is_a_python_codec_name(self) -> None:
        """The returned label is only useful if ``bytes.decode`` accepts it:
        the contract ``detect_encoding`` already holds, pinned here for every
        label this function can report."""
        fixtures = [
            b"",
            b"plain ascii",
            _UTF8_BOM + b"text",
            _UTF16LE_BOM + b"h\x00i\x00",
            _UTF16BE_BOM + b"\x00h\x00i",
            _UTF32LE_BOM + b"A\x00\x00\x00",
            _UTF32BE_BOM + b"\x00\x00\x00A",
        ]
        fixtures += [
            text.encode(encoding)
            for text, encoding in (
                (_WINDOWS_1252_TEXT, "windows-1252"),
                (_SHIFT_JIS_TEXT, "shift_jis"),
                (_GBK_TEXT, "gbk"),
                (_EUC_KR_TEXT, "euc-kr"),
            )
        ]
        for raw in fixtures:
            _text, label = _decoded(raw)
            assert codecs.lookup(label).name

    @given(raw=st.binary(max_size=512))
    @settings(max_examples=400)
    def test_every_guessed_label_is_a_python_codec_name(self, raw: bytes) -> None:
        _text, label = _decoded(raw, errors="replace")
        assert codecs.lookup(label).name


class TestCrossModeAgreement:
    """Replace never raises and strict either agrees with it or raises the very
    ``UnicodeDecodeError`` for the same tier: that is what keeps one ladder
    serving both modes."""

    @given(raw=st.binary(max_size=256), tld=st.sampled_from([None, "jp", "com", ".fr"]))
    @settings(max_examples=500)
    def test_strict_agrees_with_replace_or_raises_its_label(
        self, raw: bytes, tld: str | None
    ) -> None:
        replaced_text, replaced_label = _decoded(raw, errors="replace", tld=tld)
        assert isinstance(replaced_text, str)
        try:
            strict_text, strict_label = _decoded(raw, tld=tld)
        except UnicodeDecodeError as exc:
            assert exc.encoding == replaced_label
            assert 0 <= exc.start <= exc.end <= len(raw)
            assert exc.object == raw
            assert exc.reason
        else:
            assert (strict_text, strict_label) == (replaced_text, replaced_label)

    @given(raw=st.binary(max_size=256))
    @settings(max_examples=400)
    def test_replace_never_raises_on_arbitrary_bytes(self, raw: bytes) -> None:
        text, label = _decoded(raw, errors="replace")
        assert isinstance(text, str)
        assert isinstance(label, str) and label


class TestReturnEncodingAndArguments:
    def test_the_default_returns_only_the_text(self) -> None:
        assert isinstance(decode_auto(b"hello"), str)

    def test_return_encoding_false_returns_only_the_text(self) -> None:
        assert isinstance(decode_auto(b"hello", return_encoding=False), str)

    def test_return_encoding_true_returns_the_text_and_label(self) -> None:
        result = decode_auto(_UTF16LE_BOM + b"h\x00i\x00", return_encoding=True)
        assert result == ("hi", "UTF-16LE")
        assert isinstance(result, tuple)

    def test_return_encoding_value_is_the_same_either_shape(self) -> None:
        text = decode_auto(b"hello")
        paired_text, _ = decode_auto(b"hello", return_encoding=True)
        assert text == paired_text

    @pytest.mark.parametrize("not_bytes", [bytearray(b"abc"), memoryview(b"abc"), "abc", 1, None])
    def test_non_bytes_arguments_raise_type_error(self, not_bytes: object) -> None:
        with pytest.raises(TypeError):
            decode_auto(not_bytes)  # type: ignore[arg-type]

    @pytest.mark.parametrize("not_bool", [1, 0, "yes", None])
    def test_return_encoding_must_be_a_real_bool(self, not_bool: object) -> None:
        with pytest.raises(TypeError):
            decode_auto(b"abc", return_encoding=not_bool)  # type: ignore[arg-type]

    def test_non_str_tld_raises_type_error(self) -> None:
        with pytest.raises(TypeError):
            decode_auto(b"abc", tld=1)  # type: ignore[arg-type]

    @pytest.mark.parametrize("errors", ["ignore", "surrogateescape", "", "strict "])
    def test_errors_outside_the_closed_set_raise_value_error(self, errors: str) -> None:
        with pytest.raises(ValueError, match="errors must be one of"):
            decode_auto(b"abc", errors=errors)  # type: ignore[arg-type]

    def test_both_accepted_errors_modes_work(self) -> None:
        assert decode_auto(b"abc", errors="strict") == "abc"
        assert decode_auto(b"abc", errors="replace") == "abc"


def _is_valid_utf8(raw: bytes) -> bool:
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True
