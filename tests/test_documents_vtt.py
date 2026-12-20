"""Contract suite for native WebVTT and SRT support through ``tors.documents``
and ``tors.documents.aio``: wire-format identity, sniffing parity, transcript
structure, dialect parsing, conversion, refusals, and resource lifetime.

Every successful call runs through both the synchronous and awaitable spellings
(``_both`` asserts they agree); fixture tests also run through both ``data=``
and ``path=`` sources. The timing-lane cell pins GIL release over a multi-MiB
transcript.
"""

from __future__ import annotations

import asyncio
import gc
import html
import inspect
import re
from pathlib import Path
from typing import Any

import pytest

try:
    import tors_documents
except ModuleNotFoundError as exc:  # pragma: no cover - source checkout without the wheel
    if exc.name == "tors_documents":
        pytest.skip(
            "documents payload not built: install the payload wheel "
            "(uv sync --reinstall-package tors-documents, or maturin develop "
            "in tors-documents/) so the transcript surface can be validated",
            allow_module_level=True,
        )
    raise
else:
    from tors_documents import aio as payload_aio

    import tors.documents as documents
    import tors.documents.aio as aio
    from tors.documents import (
        Backend,
        Format,
        VttCue,
        VttStructure,
    )


_SNIFF_PREFIX_BYTES = 64 * 1024
_FIELD_CAP = 32_768
_UNREADABLE_CAP = 100


def _both(name: str, /, **kwargs: Any) -> Any:
    """Call a documents function through the sync shim and its aio twin,
    asserting the two answers are equal."""
    sync_answer = getattr(documents, name)(**kwargs)
    async_answer = asyncio.run(getattr(aio, name)(**kwargs))
    assert async_answer == sync_answer
    return sync_answer


def _raise_both(name: str, **kwargs: Any) -> list[str]:
    """Call a function through both lanes, asserting each raises ValueError,
    and return both messages."""
    calls = (
        lambda: getattr(documents, name)(**kwargs),
        lambda: asyncio.run(getattr(aio, name)(**kwargs)),
    )
    messages: list[str] = []
    for call in calls:
        with pytest.raises(ValueError) as exc_info:
            call()
        messages.append(str(exc_info.value))
    return messages


def _assert_raise(name: str, pattern: str, **kwargs: Any) -> list[str]:
    messages = _raise_both(name, **kwargs)
    for message in messages:
        assert re.search(pattern, message), f"{name}: {message!r} does not match {pattern!r}"
    return messages


def _payload(data: bytes, **kwargs: Any) -> tuple[Any, VttStructure]:
    report = _both("document_structure", data=data, **kwargs)
    assert isinstance(report.payload, VttStructure)
    return report, report.payload


def _structure_of(payload: bytes) -> VttStructure:
    return _payload(payload)[1]


def _cue_of(cue_text: str, **kwargs: Any) -> VttCue:
    return _structure_of(_vtt_with_cue(cue_text, **kwargs)).cues[0]


def _vtt_with_cue(
    cue_text: str,
    *,
    cue_id: str | None = None,
    timing: str = "00:00:01.000 --> 00:00:02.000",
) -> bytes:
    lines = ["WEBVTT", ""]
    if cue_id is not None:
        lines.append(cue_id)
    lines.extend([timing, cue_text])
    return ("\n".join(lines) + "\n").encode("utf-8")


def _utf16_le(text: str) -> bytes:
    return b"\xff\xfe" + text.encode("utf-16-le")


def _utf16_be(text: str) -> bytes:
    return b"\xfe\xff" + text.encode("utf-16-be")


def _utf32_le(text: str) -> bytes:
    return b"\xff\xfe\x00\x00" + text.encode("utf-32-le")


def _utf32_be(text: str) -> bytes:
    return b"\x00\x00\xfe\xff" + text.encode("utf-32-be")


def _sniff_data_and_path(tmp_path: Path, data: bytes) -> Format | None:
    path = tmp_path / "probe.bin"
    path.write_bytes(data)
    data_answer = _both("sniff", data=data)
    path_answer = _both("sniff", path=str(path))
    assert path_answer == data_answer
    return data_answer


def _assert_source_parity(
    tmp_path: Path,
    filename: str,
    data: bytes,
    *,
    format: Format | str | None = None,
) -> None:
    """For a fixture, assert ``data=`` and ``path=`` agree across sync and aio
    for sniffing, structure, conversion, geometry, and macro detection."""
    path = tmp_path / filename
    path.write_bytes(data)
    kwargs = {} if format is None else {"format": format}
    assert _both("sniff", path=str(path)) == _both("sniff", data=data)
    for name in ("document_structure", "to_markdown", "to_text"):
        assert _both(name, path=str(path), **kwargs) == _both(name, data=data, **kwargs)
    assert _both("page_geometry", path=str(path), **kwargs) == _both(
        "page_geometry", data=data, **kwargs
    )
    assert _both("has_macros", path=str(path)) == _both("has_macros", data=data)


# --- format vocabulary and exports -------------------------------------------


def test_format_enum_and_exports_are_in_lockstep() -> None:
    assert Format is tors_documents.Format
    assert Format.VTT == "vtt"
    assert Format.SRT == "srt"
    assert not hasattr(Format, "WEBVTT")
    assert {member.name for member in Backend} == {"AUTO", "OXIDE", "ANYDOC"}
    assert not hasattr(Backend, "NATIVE")

    for module in (documents, tors_documents):
        assert module.Format is Format
        assert module.VttStructure is VttStructure
        assert module.VttCue is VttCue
        assert "VttStructure" in module.__all__
        assert "VttCue" in module.__all__

    for aio_module in (aio, payload_aio):
        for name in (
            "document_structure",
            "sniff",
            "to_markdown",
            "to_text",
            "page_geometry",
            "has_macros",
        ):
            assert inspect.iscoroutinefunction(getattr(aio_module, name))


# --- WebVTT conformance anchors ----------------------------------------------


def test_wpt_timing_negative_garbage_and_overflow_anchors() -> None:
    negatives = (
        b"WEBVTT\n\n"
        b"00:00:00.000 --> 00:00:00.000\nzero\n\n"
        b"00:01:00.000 --> 00:00:30.000\ninverted\n\n"
        b"00:00:30.000 --> 00:00:40.000\nlater\n\n"
        b"00:00:20.000 --> 00:00:25.000\nnonmonotonic\n"
    )
    report, structure = _payload(negatives)
    assert report.format == "vtt"
    assert [(cue.index, cue.start_ms, cue.end_ms) for cue in structure.cues] == [
        (0, 0, 0),
        (1, 60_000, 30_000),
        (2, 30_000, 40_000),
        (3, 20_000, 25_000),
    ]
    assert structure.unreadable_parts == []

    garbage = (
        b"WEBVTT\n\n"
        b"-00:00:01.000 --> 00:00:02.000\nnegative\n\n"
        b"00:00:01.000 -> 00:00:02.000\nbad arrow\n\n"
        b"00:00:01.000 --> 00:00:02.00\nshort ms\n\n"
        b"00:00:01.000 --> 00:00:02.000\nvalid\n"
    )
    _, structure = _payload(garbage)
    assert [cue.text for cue in structure.cues] == ["valid"]
    assert len(structure.unreadable_parts) == 3
    assert all(
        part.startswith("line ") and ": " in part for part in structure.unreadable_parts
    )

    all_bad = b"WEBVTT\n\n00:00:01.000 --> nope\nx\n"
    report, structure = _payload(all_bad)
    assert report.format == "vtt"
    assert structure.cues == []
    assert len(structure.unreadable_parts) == 1
    assert _both("to_markdown", data=all_bad) == (Format.VTT, "")
    assert _both("to_text", data=all_bad) == (Format.VTT, "")

    long_and_overflow = (
        b"WEBVTT\n\n100:00:01.500 --> 00100:00:02.000\nlong\n\n"
        b"999999999999999999999999:00:00.000 --> 00:00:01.000\noverflow\n"
    )
    _, structure = _payload(long_and_overflow)
    assert len(structure.cues) == 1
    assert structure.cues[0].start_ms == 100 * 3_600_000 + 1_500
    assert structure.cues[0].end_ms == 100 * 3_600_000 + 2_000
    assert len(structure.unreadable_parts) == 1

    malformed_then_valid = (
        b"WEBVTT\n\n"
        b"-00:00:01.000 --> 00:00:02.000\n"
        b"00:00:03.000 --> 00:00:04.000\n"
        b"text\n"
    )
    _, structure = _payload(malformed_then_valid)
    assert structure.cues == []
    assert len(structure.unreadable_parts) == 1


def test_vtt_timestamp_at_u64_max_projects_as_an_exact_python_int() -> None:
    data = (
        b"WEBVTT\n\n"
        b"5124095576030:25:51.615 --> 5124095576030:25:51.615\nmax\n"
    )

    _, structure = _payload(data)

    assert len(structure.cues) == 1
    assert structure.cues[0].start_ms == 2**64 - 1
    assert structure.cues[0].end_ms == 2**64 - 1
    assert structure.cues[0].text == "max"
    assert structure.unreadable_parts == []


def test_vtt_header_notes_styles_regions_and_cue_ids() -> None:
    data = (
        b"WEBVTT Kind: captions\nLanguage: en-US\n\n"
        b"STYLE\n::cue { color: red }\n\n"
        b"REGION\nid:top\n\n"
        b"NOTE\n## Summary\nLine two\n\n"
        b"NOTE inline comment\n\n"
        b"cue-id-1\n"
        b"00:00:01.000 --> 00:00:02.000 align:start line:90%\n"
        b"<v Speaker Name>Hello &amp; welcome</v>\n\n"
        b"00:00:03.000 --> 00:00:04.000\nSecond\n"
    )
    report, structure = _payload(data)
    assert report.format == "vtt"
    assert structure.header == "Kind: captions\nLanguage: en-US"
    assert structure.notes == ["## Summary\nLine two", "inline comment"]
    assert structure.unreadable_parts == []
    assert len(structure.cues) == 2
    first, second = structure.cues
    assert first.cue_id == "cue-id-1"
    assert first.speakers == ["Speaker Name"]
    assert first.speaker == "Speaker Name"
    assert first.text == "Hello & welcome"
    assert second.cue_id is None
    assert second.speakers == []
    assert second.speaker is None


def test_vtt_timing_lines_terminate_blocks_without_blank_separators() -> None:
    direct = b"WEBVTT\n00:00:01.000 --> 00:00:02.000\n<v Alice>Hello\n"
    report, structure = _payload(direct)
    assert report.format == "vtt"
    assert structure.header is None
    assert structure.unreadable_parts == []
    assert len(structure.cues) == 1
    assert structure.cues[0].start_ms == 1000
    assert structure.cues[0].end_ms == 2000
    assert structure.cues[0].speakers == ["Alice"]
    assert structure.cues[0].text == "Hello"
    assert _both("to_markdown", data=direct) == (Format.VTT, "**Alice:** Hello")
    assert _both("to_text", data=direct) == (Format.VTT, "Alice: Hello")

    with_meta = b"WEBVTT\nKind: captions\n00:00:01.000 --> 00:00:02.000\nHi\n"
    _, structure = _payload(with_meta)
    assert structure.header == "Kind: captions"
    assert structure.unreadable_parts == []
    assert [cue.text for cue in structure.cues] == ["Hi"]
    assert _both("to_markdown", data=with_meta) == (Format.VTT, "Hi")

    packed = (
        b"WEBVTT Title\n"
        b"00:00:01.000 --> 00:00:02.000\nFirst\n"
        b"00:00:03.000 --> 00:00:04.000\nSecond\n\n"
        b"NOTE summary\n"
        b"00:00:05.000 --> 00:00:06.000\nAfter note\n\n"
        b"STYLE\n::cue { color: red }\n"
        b"00:00:07.000 --> 00:00:08.000\nAfter style\n\n"
        b"REGION\nid:top\n"
        b"00:00:09.000 --> 00:00:10.000\nAfter region\n"
    )
    _, structure = _payload(packed)
    assert structure.header == "Title"
    assert structure.notes == ["summary"]
    assert structure.unreadable_parts == []
    assert [cue.text for cue in structure.cues] == [
        "First",
        "Second",
        "After note",
        "After style",
        "After region",
    ]
    assert _both("to_text", data=packed) == (
        Format.VTT,
        "First\n\nSecond\n\nAfter note\n\nAfter style\n\nAfter region",
    )


@pytest.mark.parametrize(
    ("cue_text", "expected_text", "expected_speakers"),
    [
        ("<rt>outside</rt>", "outside", []),
        ("<ruby>base<rt>annotation</rt></ruby>", "base", []),
        ("a < b", "a ", []),
        ("x<5", "x", []),
        ("<V Alice>text</V>", "text", []),
        ("&lt;b&gt;", "<b>", []),
        ("&amp;amp;", "&amp;", []),
        ("&am<i></i>p;", "&amp;", []),
        ("<00:01:02.345><c>word</c>", "word", []),
        ("line one\nline two", "line one\nline two", []),
        ("<br>kept", "kept", []),
        ("<v R&amp;D Team>ok</v>", "ok", ["R&D Team"]),
        ("\u00a0\u200e\u200f&#65;&#x42;", "\u00a0\u200e\u200fAB", []),
    ],
    ids=[
        "context-free-rt",
        "ruby-rt-excluded",
        "bare-angle",
        "digit-timestamp-angle",
        "uppercase-v-unknown",
        "escaped-markup",
        "double-entity",
        "entity-split-by-tag",
        "inline-timestamp",
        "internal-newline",
        "br-is-unknown",
        "voice-entity",
        "named-and-numeric-entities",
    ],
)
def test_vtt_tags_entities_and_bare_angle_brackets(
    cue_text: str,
    expected_text: str,
    expected_speakers: list[str],
) -> None:
    _, structure = _payload(_vtt_with_cue(cue_text))
    assert len(structure.cues) == 1
    cue = structure.cues[0]
    assert cue.text == expected_text
    assert cue.speakers == expected_speakers


def test_vtt_mismatched_end_tags_follow_current_node_rules() -> None:
    data = (
        b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n"
        b"<ruby>base<rt>hidden</ruby>still\n\n"
        b"00:00:03.000 --> 00:00:04.000\n<v Alice>hi</b>there</v>\n"
    )
    _, structure = _payload(data)
    assert len(structure.cues) == 2
    assert structure.cues[0].text == "basestill"
    assert structure.cues[1].text == "hithere"
    assert structure.cues[1].speaker == "Alice"


def test_vtt_end_tag_names_include_whitespace() -> None:
    data = (
        b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n"
        b"<ruby>base<rt>hidden</rt ignored>still</rt>after</ruby>end\n"
    )

    _, structure = _payload(data)

    assert len(structure.cues) == 1
    assert structure.cues[0].text == "baseafterend"


def test_vtt_speakers_deduplicate_and_mixed_voices_are_unlabelled() -> None:
    data = (
        b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n"
        b"<v Alice>one <v Bob>two <v Alice>three</v></v></v>\n\n"
        b"00:00:03.000 --> 00:00:04.000\n<v.class1.class2 Single>only\n"
    )
    report, structure = _payload(data)
    assert report.format == "vtt"
    assert structure.cues[0].speakers == ["Alice", "Bob"]
    assert structure.cues[0].speaker is None
    assert structure.cues[0].text == "one two three"
    assert structure.cues[1].speakers == ["Single"]
    assert structure.cues[1].speaker == "Single"
    assert _both("to_markdown", data=data) == (Format.VTT, "one two three\n\n**Single:** only")
    assert _both("to_text", data=data) == (Format.VTT, "one two three\n\nSingle: only")


# --- real-world fixtures and encodings ---------------------------------------


def test_teams_fixture_preserves_uuid_cue_id_and_voice(tmp_path: Path) -> None:
    data = (
        b"WEBVTT\n\n"
        b"a1b2c3d4-e5f6-7890-abcd-ef1234567890\n"
        b"00:00:00.000 --> 00:00:04.000\n"
        b"<v Jane Doe>Quarterly numbers are in.</v>\n"
    )
    report, structure = _payload(data)
    assert report.format == "vtt"
    cue = structure.cues[0]
    assert cue.cue_id == "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
    assert cue.start_ms == 0
    assert cue.end_ms == 4_000
    assert cue.speaker == "Jane Doe"
    assert cue.text == "Quarterly numbers are in."
    _assert_source_parity(tmp_path, "teams.vtt", data)


def test_fathom_leading_note_is_preserved_but_omitted_from_conversion(tmp_path: Path) -> None:
    data = (
        b"WEBVTT\n\nNOTE\n## Summary\nA short meeting\n\n"
        b"00:00:01.000 --> 00:00:02.000\n<v Sam>Hi</v>\n"
    )
    _, structure = _payload(data)
    assert structure.notes == ["## Summary\nA short meeting"]
    assert _both("to_markdown", data=data) == (Format.VTT, "**Sam:** Hi")
    assert _both("to_text", data=data) == (Format.VTT, "Sam: Hi")
    _assert_source_parity(tmp_path, "fathom.vtt", data)


def test_zoom_fixture_keeps_name_prefix_verbatim_without_speakers(tmp_path: Path) -> None:
    data = (
        b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n"
        b"Alice Smith: hello everyone\n"
    )
    _, structure = _payload(data)
    cue = structure.cues[0]
    assert cue.speakers == []
    assert cue.speaker is None
    assert cue.text == "Alice Smith: hello everyone"
    assert _both("to_markdown", data=data) == (Format.VTT, "Alice Smith: hello everyone")
    _assert_source_parity(tmp_path, "zoom.vtt", data)


def test_youtube_fixture_preserves_header_inline_timestamps_and_zero_duration(
    tmp_path: Path,
) -> None:
    data = (
        b"WEBVTT\nKind: captions\nLanguage: en-US\n\n"
        b"00:00:01.000 --> 00:00:02.000\n<00:00:01.500><c>hello</c>\n\n"
        b"00:00:02.000 --> 00:00:02.000\n>> ALICE: hi\n"
    )
    _, structure = _payload(data)
    assert structure.header == "Kind: captions\nLanguage: en-US"
    assert [cue.text for cue in structure.cues] == ["hello", ">> ALICE: hi"]
    assert structure.cues[1].start_ms == structure.cues[1].end_ms == 2_000
    assert all(cue.speakers == [] for cue in structure.cues)
    assert _both("to_markdown", data=data) == (Format.VTT, "hello\n\n>> ALICE: hi")
    _assert_source_parity(tmp_path, "youtube.vtt", data)


def test_whisper_fixture_preserves_nonmonotonic_starts_and_zero_duration(
    tmp_path: Path,
) -> None:
    data = (
        b"WEBVTT\n\n"
        b"00:00:05.000 --> 00:00:06.000\nlater\n\n"
        b"00:00:02.000 --> 00:00:03.000\nearlier\n\n"
        b"00:00:07.000 --> 00:00:07.000\nzero\n"
    )
    _, structure = _payload(data)
    assert [cue.start_ms for cue in structure.cues] == [5_000, 2_000, 7_000]
    assert structure.cues[2].start_ms == structure.cues[2].end_ms
    assert structure.unreadable_parts == []
    assert _both("to_markdown", data=data) == (Format.VTT, "later\n\nearlier\n\nzero")
    _assert_source_parity(tmp_path, "whisper.vtt", data)


def test_srt_entities_remain_literal_and_allowlisted_tags_strip(tmp_path: Path) -> None:
    data = (
        b"1\n00:00:01,000 --> 00:00:02,000\n"
        b"Fish &amp; Chips <b>bold</b> & raw\n"
        b"?a=1&reg=2\n"
    )
    report, structure = _payload(data)
    assert report.format == "srt"
    assert structure.header is None
    assert structure.notes == []
    cue = structure.cues[0]
    assert cue.cue_id == "1"
    assert cue.speakers == []
    assert cue.speaker is None
    assert cue.text == "Fish &amp; Chips bold & raw\n?a=1&reg=2"
    expected = "Fish &amp; Chips bold & raw\n?a=1&reg=2"
    assert _both("to_markdown", data=data) == (Format.SRT, expected)
    assert _both("to_text", data=data) == (Format.SRT, expected)
    _assert_source_parity(tmp_path, "entities.srt", data)


def test_srt_tokenizer_strips_allowlist_br_and_ass_overrides_but_keeps_literals() -> None:
    data = (
        b"1\n00:00:01,000 --> 00:00:02,000\n"
        b"<b>bold</b> <BR />break\n"
        b"{\\an8}Top <v Alice>literal\n"
    )
    _, structure = _payload(data)
    assert structure.cues[0].text == "bold \nbreak\nTop <v Alice>literal"
    assert structure.cues[0].speakers == []


def test_srt_tokenizer_strips_self_closing_allowlisted_tags() -> None:
    data = (
        b"1\n00:00:01,000 --> 00:00:02,000\n"
        b"<b/>A<i/>B<u/>C<s/>D<font/>E<custom/>F<b/ >G\n"
    )

    _, structure = _payload(data)

    assert structure.cues[0].text == "ABCDE<custom/>FG"
    assert _both("to_text", data=data) == (Format.SRT, "ABCDE<custom/>FG")


def test_vtt_voice_names_match_shared_unescape_past_the_name_window() -> None:
    suffix = "a" * 30
    data = _vtt_with_cue(f"<v &amp{suffix};>one <v &amp;>two")

    _, structure = _payload(data)

    assert structure.cues[0].speakers == [html.unescape(f"&amp{suffix};"), "&"]
    assert structure.cues[0].text == "one two"


def test_srt_tokenizer_honours_quoted_attribute_delimiters() -> None:
    data = (
        b"1\n00:00:01,000 --> 00:00:02,000\n"
        b"<font title=\"a > b\">Fish</font> <b title='x > y'>Bold</b> "
        b"<custom title=\"x > y\">literal</custom>\n"
    )

    _, structure = _payload(data)

    assert structure.cues[0].text == 'Fish Bold <custom title="x > y">literal</custom>'
    assert _both("to_text", data=data) == (
        Format.SRT,
        'Fish Bold <custom title="x > y">literal</custom>',
    )


@pytest.mark.parametrize(
    ("label", "encoded", "expected_format", "expected_text"),
    [
        ("vtt-utf8-bom", (b"\xef\xbb\xbf" + _vtt_with_cue("Hello")), Format.VTT, "Hello"),
        ("vtt-utf16le", _utf16_le(_vtt_with_cue("Hello").decode()), Format.VTT, "Hello"),
        ("vtt-utf16be", _utf16_be(_vtt_with_cue("Hello").decode()), Format.VTT, "Hello"),
        ("vtt-utf32le", _utf32_le(_vtt_with_cue("Hello").decode()), Format.VTT, "Hello"),
        ("vtt-utf32be", _utf32_be(_vtt_with_cue("Hello").decode()), Format.VTT, "Hello"),
        (
            "srt-utf8-bom",
            b"\xef\xbb\xbf" + b"1\n00:00:01,000 --> 00:00:02,000\nHello\n",
            Format.SRT,
            "Hello",
        ),
        (
            "srt-utf16le",
            _utf16_le("1\n00:00:01,000 --> 00:00:02,000\nHello\n"),
            Format.SRT,
            "Hello",
        ),
        (
            "srt-utf16be",
            _utf16_be("1\n00:00:01,000 --> 00:00:02,000\nHello\n"),
            Format.SRT,
            "Hello",
        ),
        (
            "srt-utf32le",
            _utf32_le("1\n00:00:01,000 --> 00:00:02,000\nHello\n"),
            Format.SRT,
            "Hello",
        ),
        (
            "srt-utf32be",
            _utf32_be("1\n00:00:01,000 --> 00:00:02,000\nHello\n"),
            Format.SRT,
            "Hello",
        ),
    ],
)
def test_bom_prefixed_transcripts_sniff_and_parse(
    label: str,
    encoded: bytes,
    expected_format: Format,
    expected_text: str,
    tmp_path: Path,
) -> None:
    report, structure = _payload(encoded)
    assert report.format == expected_format
    assert structure.cues[0].text == expected_text
    assert _sniff_data_and_path(tmp_path, encoded) is expected_format
    _assert_source_parity(tmp_path, f"transcript_{label}", encoded)


def test_cp1252_srt_sniffs_and_decodes_legacy_bytes(tmp_path: Path) -> None:
    data = b"1\r\n00:00:01,000 --> 00:00:02,000\r\nIt\x92s caf\xe9 \x80\r\n"
    report, structure = _payload(data)
    assert report.format == "srt"
    assert structure.cues[0].text == "It\u2019s caf\u00e9 \u20ac"
    assert _sniff_data_and_path(tmp_path, data) is Format.SRT
    _assert_source_parity(tmp_path, "legacy_cp1252", data)


def test_line_endings_and_nul_replacement_are_equivalent() -> None:
    vtt_lf = b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nHello\n"
    vtt_crlf = b"WEBVTT\r\n\r\n00:00:01.000 --> 00:00:02.000\r\nHello\r\n"
    vtt_cr = b"WEBVTT\r\r00:00:01.000 --> 00:00:02.000\rHello\r"
    srt_lf = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n"
    srt_crlf = b"1\r\n00:00:01,000 --> 00:00:02,000\r\nHello\r\n"
    srt_cr = b"1\r00:00:01,000 --> 00:00:02,000\rHello\r"
    for data in (vtt_lf, vtt_crlf, vtt_cr):
        _, structure = _payload(data)
        assert [(cue.start_ms, cue.end_ms, cue.text) for cue in structure.cues] == [
            (1_000, 2_000, "Hello")
        ]
    for data in (srt_lf, srt_crlf, srt_cr):
        _, structure = _payload(data)
        assert [(cue.start_ms, cue.end_ms, cue.text) for cue in structure.cues] == [
            (1_000, 2_000, "Hello")
        ]

    _, structure = _payload(b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nHi\x00there\n")
    assert structure.cues[0].text == "Hi\ufffdthere"
    _, structure = _payload(
        b"1\n00:00:01,000 --> 00:00:02,000\nHi\x00there\n",
        format="srt",
    )
    assert structure.cues[0].text == "Hi\ufffdthere"


# --- sniffing and 64 KiB prefix parity ---------------------------------------


def test_vtt_sniffing_accepts_exact_signature_and_rejects_lookalikes() -> None:
    for accepted in (
        b"WEBVTT",
        b"WEBVTT\n",
        b"WEBVTT\r",
        b"WEBVTT\r\n",
        b"WEBVTT ",
        b"WEBVTT\t",
        b"WEBVTT\n\n",
    ):
        assert _both("sniff", data=accepted) is Format.VTT, accepted
    for rejected in (
        b"WEBVTT\x00",
        b"WEBVTT2\n",
        b"WEBVTT_foo\n",
        b"webvtt\n",
        b" WEBVTT\n",
    ):
        assert _both("sniff", data=rejected) is None, rejected
    assert _both("sniff", data=b"WEBVTT\ncue\x00text\n") is Format.VTT


@pytest.mark.parametrize(
    ("label", "encoded", "unit_bytes"),
    [
        ("utf16le", _utf16_le("WEBVTT"), 2),
        ("utf16be", _utf16_be("WEBVTT"), 2),
        ("utf32le", _utf32_le("WEBVTT"), 4),
        ("utf32be", _utf32_be("WEBVTT"), 4),
    ],
    ids=["utf16le", "utf16be", "utf32le", "utf32be"],
)
def test_bom_prefixed_vtt_signature_rejects_partial_trailing_code_unit(
    label: str,
    encoded: bytes,
    unit_bytes: int,
    tmp_path: Path,
) -> None:
    for trailing_bytes in range(1, unit_bytes):
        malformed = encoded + b"\x00" * trailing_bytes
        assert _sniff_data_and_path(tmp_path, malformed) is None, (
            f"{label}: {trailing_bytes} trailing bytes must decode as an illegal seventh character"
        )


def test_srt_sniffing_requires_anchored_cue_and_rejects_binary_or_prose() -> None:
    cue = b"1\r\n00:00:01,000 --> 00:00:02,000\r\nHello\r\n"
    accepted = (
        cue,
        b"1\n00:00:01,000 --> 00:00:02,000\nHello",
        b"\n \t\n1\n00:00:01,000 --> 00:00:02,000\nHi\n",
        b"1\n00:00:01,000 --> 00:00:02,000 align:start\nHi\n",
        b"1\n00:00:01,000 --> 00:00:02,000\nHi\n\n2\n00:00:03,000 --> 00:00:04,000\nThere\n",
        b"1\n00:00:01,000 --> 00:00:02,000\nHi\n\n00:00:03,000 --> 00:00:04,000\nThere\n",
        b"1\n00:00:01,000 --> 00:00:02,000\nIt\x92s caf\xe9\n",
    )
    for accepted_case in accepted:
        assert _both("sniff", data=accepted_case) is Format.SRT, accepted_case

    rejected = (
        b"1\n00:00:01.000 --> 00:00:02.000\nHello\n",
        b"-1\n00:00:01,000 --> 00:00:02,000\nHi\n",
        b"1\n00:00:01,000 --> 00:00:02,000\n",
        b"1\n00:00:01,000 --> 00:00:02,000\nHi\n\nJust some prose here\n",
        b"1\n00:00:01,000 --> 00:00:02,000\nHi\x00\n",
        b"1\n00:00:01,000 --> 00:00:02,000\nHi\x01\n",
        b"1. First item\n2. Second item\n",
        b"some prose --> with an arrow\n",
    )
    for rejected_case in rejected:
        assert _both("sniff", data=rejected_case) is None, rejected_case
    assert _both("sniff", data=b"<!doctype html>\n<html></html>") is Format.HTML
    assert _both("sniff", data=b"unit,status\nT-101,healthy\n") is Format.CSV


def test_sniff_distinguishes_true_eof_from_64k_prefix_truncation(tmp_path: Path) -> None:
    cue = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n"

    truncated_in_cue = cue + b"a" * (_SNIFF_PREFIX_BYTES + 10 - len(cue))
    assert _sniff_data_and_path(tmp_path, truncated_in_cue) is None
    # The same cue ending at true EOF inside the prefix is complete.
    assert _both("sniff", data=truncated_in_cue[:_SNIFF_PREFIX_BYTES]) is Format.SRT

    block2_continuation = (
        b"1\n00:00:01,000 --> 00:00:02,000\nHello\n\n"
        b"2\n00:00:03,000 --> 00:00:04,000"
    )
    block2_continuation += b" " * (_SNIFF_PREFIX_BYTES + 10 - len(block2_continuation))
    assert _sniff_data_and_path(tmp_path, block2_continuation) is Format.SRT
    assert (
        _sniff_data_and_path(tmp_path, block2_continuation[:_SNIFF_PREFIX_BYTES])
        is Format.SRT
    )

    head = b"1\n00:00:01,000 --> 00:00:02,000\n"
    block2_prefix = b"\n\n2\n00:00:03,000 --> 00:00:0"
    filler = _SNIFF_PREFIX_BYTES - len(head) - len(block2_prefix)
    clean_truncation = head + b"x" * filler + block2_prefix + b"00\nrest\n"
    assert len(clean_truncation) == _SNIFF_PREFIX_BYTES + 8
    assert _sniff_data_and_path(tmp_path, clean_truncation) is Format.SRT

    whitespace_tail = cue + b"x" * (_SNIFF_PREFIX_BYTES - len(cue) - 2) + b"\n not a blank line\n"
    assert whitespace_tail[_SNIFF_PREFIX_BYTES - 1] == ord(" ")
    assert _both("sniff", data=whitespace_tail) is None
    assert _both("sniff", data=whitespace_tail[:_SNIFF_PREFIX_BYTES]) is Format.SRT
    path = tmp_path / "whitespace.bin"
    path.write_bytes(whitespace_tail)
    assert _both("sniff", path=str(path)) is None


def test_sniff_parity_around_the_64k_boundary(tmp_path: Path) -> None:
    cue_head = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n"
    vtt = b"WEBVTT\n\n" + cue_head
    srt = cue_head + b"x" * (_SNIFF_PREFIX_BYTES + 32 - len(cue_head))
    for sample in (vtt, srt):
        lengths = {
            len(sample),
            max(len(sample) - 1, 0),
            min(_SNIFF_PREFIX_BYTES - 1, len(sample)),
            min(_SNIFF_PREFIX_BYTES, len(sample)),
            min(_SNIFF_PREFIX_BYTES + 1, len(sample)),
        }
        for length in sorted(lengths):
            _sniff_data_and_path(tmp_path, sample[:length])


def test_sniff_prefers_vtt_and_srt_over_offset_pdf_marker(tmp_path: Path) -> None:
    vtt_cases = (
        b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nSee %PDF-1.7 header\n",
        b"\xef\xbb\xbfWEBVTT\n\n00:00:01.000 --> 00:00:02.000\nSee %PDF- header\n",
    )
    for sample in vtt_cases:
        assert _sniff_data_and_path(tmp_path, sample) is Format.VTT
        _assert_source_parity(tmp_path, "lecture.vtt", sample)

    srt_cases = (
        b"1\n00:00:01,000 --> 00:00:02,000\nSee %PDF-1.7 header\n",
        b"\xef\xbb\xbf1\r\n00:00:01,000 --> 00:00:02,000\r\nSee %PDF- header\r\n",
    )
    for sample in srt_cases:
        assert _sniff_data_and_path(tmp_path, sample) is Format.SRT
        _assert_source_parity(tmp_path, "lecture.srt", sample)

    # Negative controls: byte-0 %PDF- and preamble-prefixed %PDF- within the
    # first 1 KiB (without a valid VTT/SRT prefix) continue to sniff as PDF.
    pdf_controls = (
        b"%PDF-1.7\n%binary\n",
        b"%PDF-1.7\nWEBVTT\n\n00:00:01.000 --> 00:00:02.000\nhi\n",
        b"leading preamble\n%PDF-1.7\n",
        b"WEBVTT2\n%PDF-1.7\n",
        b"1\nnot-a-timestamp\n%PDF-1.7\n",
    )
    for sample in pdf_controls:
        assert _sniff_data_and_path(tmp_path, sample) is Format.PDF

    rtf_control = b"{\\rtf1\\ansi See %PDF-1.7 header}"
    assert _sniff_data_and_path(tmp_path, rtf_control) is Format.RTF


# --- explicit format authority and empty-document outcomes -------------------


def test_explicit_format_is_authoritative_and_empty_srt_fails_closed(tmp_path: Path) -> None:
    vtt = _vtt_with_cue("Hello")
    srt = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n"
    _assert_raise("document_structure", "missing WEBVTT signature", data=srt, format="vtt")
    _assert_raise("to_markdown", "missing WEBVTT signature", data=srt, format="vtt")
    _assert_raise("document_structure", "WebVTT signature", data=vtt, format="srt")
    _assert_raise("to_text", "WebVTT signature", data=vtt, format="srt")

    for empty in (b"", b"not a subtitle file\n"):
        _assert_raise("document_structure", "no valid subtitle cues", data=empty, format="srt")
        _assert_raise("to_markdown", "no valid subtitle cues", data=empty, format="srt")
    dot_milliseconds = b"1\n00:00:01.000 --> 00:00:02.000\nDot milliseconds\n"
    _assert_raise(
        "document_structure",
        "no valid subtitle cues",
        data=dot_milliseconds,
        format="srt",
    )
    _assert_raise("to_text", "no valid subtitle cues", data=dot_milliseconds, format="srt")
    _assert_raise("document_structure", "WebVTT signature", data=b"WEBVTT\n", format="srt")
    _assert_raise("to_text", "WebVTT signature", data=b"WEBVTT\n", format="srt")

    report, structure = _payload(b"WEBVTT\n", format="vtt")
    assert report.format == "vtt"
    assert structure.cues == []
    assert structure.header is None
    assert structure.notes == []
    assert structure.unreadable_parts == []
    assert not structure.entries_truncated
    assert not structure.text_truncated
    assert _both("to_markdown", data=b"WEBVTT\n", format="vtt") == (Format.VTT, "")
    assert _both("to_text", data=b"WEBVTT\n", format="vtt") == (Format.VTT, "")
    # Alias and dot spellings resolve through the same vocabulary.
    assert _payload(vtt, format="webvtt")[1].cues[0].text == "Hello"
    assert _payload(vtt, format=".vtt")[1].cues[0].text == "Hello"

    conflicting = tmp_path / "meeting.srt"
    conflicting.write_bytes(vtt)
    assert _both("document_structure", path=str(conflicting), format="vtt").format == "vtt"
    _assert_raise(
        "document_structure",
        "WebVTT signature",
        path=str(conflicting),
        format="srt",
    )

    numberless = b"00:00:01,000 --> 00:00:02,000\nNumberless\n"
    assert _both("sniff", data=numberless) is None
    _, structure = _payload(numberless, format="srt")
    assert structure.cues[0].cue_id is None
    assert structure.cues[0].text == "Numberless"
    named = tmp_path / "meeting.srt"
    named.write_bytes(numberless)
    named_report = _both("document_structure", path=str(named))
    assert named_report.format == "srt"
    assert named_report.payload.cues[0].text == "Numberless"


# --- conversion rules --------------------------------------------------------


def test_conversion_speaker_labels_empty_cues_and_literal_punctuation() -> None:
    data = (
        b"WEBVTT Secret Header\n\n"
        b"NOTE hidden note\n\n"
        b"00:00:01.000 --> 00:00:02.000\n"
        b"<v Alice>Hello *world* _under_ \\slash</v>\n\n"
        b"00:00:02.000 --> 00:00:03.000\n   \n\n"
        b"00:00:03.000 --> 00:00:04.000\nPlain *star* _under_ \\slash\n\n"
        b"00:00:04.000 --> 00:00:05.000\n<v Alice>one <v Bob>two</v></v>\n"
    )
    report, structure = _payload(data)
    assert report.format == "vtt"
    assert len(structure.cues) == 4
    assert structure.cues[3].speaker is None
    expected_markdown = (
        "**Alice:** Hello *world* _under_ \\slash\n\n"
        "Plain *star* _under_ \\slash\n\n"
        "one two"
    )
    expected_text = (
        "Alice: Hello *world* _under_ \\slash\n\n"
        "Plain *star* _under_ \\slash\n\n"
        "one two"
    )
    assert _both("to_markdown", data=data) == (Format.VTT, expected_markdown)
    assert _both("to_text", data=data) == (Format.VTT, expected_text)
    for forbidden in ("Secret Header", "hidden note", "00:00:01.000"):
        assert forbidden not in expected_markdown


# --- routing, refusals, and limits -------------------------------------------


def test_backend_and_cross_argument_refusals() -> None:
    vtt = _vtt_with_cue("Hello")
    srt = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n"
    for data in (vtt, srt):
        for backend in ("oxide", "anydoc"):
            for name in ("to_markdown", "to_text", "document_structure"):
                _assert_raise(name, "use backend='auto'", data=data, backend=backend)
                _assert_raise(
                    name,
                    "use backend='auto'",
                    data=data,
                    backend=backend,
                    max_bytes=0,
                )
        for name in ("to_markdown", "to_text"):
            _assert_raise(name, "pages= applies to PDF", data=data, pages=1)
            _assert_raise(name, "password= applies to PDF", data=data, password="pw")
            _assert_raise(name, r"exclude_tags= applies to HTML", data=data, exclude_tags=["nav"])
        _assert_raise(
            "document_structure",
            "max_cell_chars serves xlsx and ods only",
            data=data,
            max_cell_chars=10,
        )
        _assert_raise(
            "document_structure",
            "max_cell_chars must be positive",
            data=data,
            max_cell_chars=0,
        )


def test_explicit_max_bytes_is_enforced_pre_read_and_pre_parse(tmp_path: Path) -> None:
    vtt = _vtt_with_cue("Hello world")
    srt = b"1\n00:00:01,000 --> 00:00:02,000\nHello world\n"
    for data in (vtt, srt):
        for name in ("to_markdown", "to_text", "document_structure"):
            messages = _assert_raise(name, "input ceiling is 8 bytes", data=data, max_bytes=8)
            for message in messages:
                assert "the document is" in message
                assert "146x" not in message
            _assert_raise(name, "max_bytes must be positive", data=data, max_bytes=0)

        path = tmp_path / "transcript.vtt"
        path.write_bytes(data)
        for name in ("to_markdown", "to_text", "document_structure"):
            _assert_raise(
                name,
                "input ceiling is 8 bytes",
                path=str(path),
                max_bytes=8,
            )
        assert _both("to_markdown", data=data, max_bytes=len(data))[1] == "Hello world"
        assert _both("document_structure", data=data, max_bytes=len(data)).payload.cues[0].text == (
            "Hello world"
        )
        assert _both("to_markdown", path=str(path), max_bytes=len(data))[1] == "Hello world"


def test_default_input_ceiling_uses_the_dedicated_vtt_refusal_message() -> None:
    oversized = b"WEBVTT\n\n" + b"x" * (32 * 1024 * 1024)
    for name in ("to_markdown", "to_text", "document_structure"):
        messages = _assert_raise(name, "vtt engine lane's input ceiling", data=oversized)
        for message in messages:
            assert "decoded text" in message
            assert "buffered cues" in message
            assert "rendered output" in message
            assert "office_oxide" not in message
            assert "146x" not in message


def test_geometry_and_macro_capabilities(tmp_path: Path) -> None:
    vtt = _vtt_with_cue("Hello")
    srt = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n"
    for data in (vtt, srt):
        assert _both("page_geometry", data=data) == [None]
        assert _both("has_macros", data=data) is False
        path = tmp_path / "input.bin"
        path.write_bytes(data)
        assert _both("page_geometry", path=str(path)) == [None]
        assert _both("has_macros", path=str(path)) is False


def test_all_geometry_probes_return_the_transcript_no_geometry_row() -> None:
    for data, expected_format in (
        (_vtt_with_cue("Hello"), "vtt"),
        (b"1\n00:00:01,000 --> 00:00:02,000\nHello\n", "srt"),
    ):
        for backend in ("auto", "oxide", "anydoc"):
            (layout,) = _both("page_layout", data=data, backend=backend)
            assert layout.format == expected_format
            assert layout.geometry is None
            assert (layout.spans, layout.lines, layout.images) == ([], [], [])
            assert layout.columns is None and layout.visual_order is None

            (tables,) = _both("page_tables", data=data, backend=backend)
            assert tables.format == expected_format
            assert tables.geometry is None
            assert tables.tables == [] and tables.tables_refused is False

            (images,) = _both("page_images", data=data, backend=backend)
            assert images.format == expected_format
            assert images.geometry is None and images.images == []

            (chars,) = _both("page_text_chars", data=data, backend=backend)
            assert chars.format == expected_format
            assert chars.geometry is None and chars.chars == []


def test_nesting_depth_limit_skips_only_the_deep_cue() -> None:
    deep = (
        "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n"
        + "<b>" * 65
        + "deep\n\n00:00:03.000 --> 00:00:04.000\nok\n"
    ).encode()
    _, structure = _payload(deep)
    assert [cue.text for cue in structure.cues] == ["ok"]
    assert len(structure.unreadable_parts) == 1
    assert "depth" in structure.unreadable_parts[0]

    ok_depth = (
        "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n"
        + "<b>" * 64
        + "ok"
        + "</b>" * 64
        + "\n"
    ).encode()
    _, structure = _payload(ok_depth)
    assert structure.cues[0].text == "ok"
    assert structure.unreadable_parts == []


def test_structure_budget_truncation_flags() -> None:
    huge = "é" * (_FIELD_CAP + 1)
    header_input = f"WEBVTT {huge}\n\n".encode()
    _, structure = _payload(header_input)
    assert structure.header == "é" * _FIELD_CAP
    assert structure.text_truncated is True
    assert structure.entries_truncated is False

    many = "WEBVTT\n\n" + "".join(f"stray {index}\n\n" for index in range(_UNREADABLE_CAP + 1))
    _, structure = _payload(many.encode())
    assert len(structure.unreadable_parts) == _UNREADABLE_CAP
    assert structure.entries_truncated is True
    assert structure.text_truncated is False


# --- frozen shape, structural equality, repr, lifetime -----------------------


def test_structure_and_cue_are_frozen() -> None:
    data = _vtt_with_cue("<v Alice>Hello</v>", cue_id="cue-1")
    _, structure = _payload(data)
    cue = structure.cues[0]

    for field in (
        "cues",
        "header",
        "notes",
        "unreadable_parts",
        "entries_truncated",
        "text_truncated",
    ):
        getattr(structure, field)
        with pytest.raises(AttributeError):
            setattr(structure, field, None)
    for field in (
        "index",
        "cue_id",
        "start_ms",
        "end_ms",
        "speakers",
        "speaker",
        "text",
    ):
        getattr(cue, field)
        with pytest.raises(AttributeError):
            setattr(cue, field, None)


def test_structural_equality_covers_every_stored_field() -> None:
    data = _vtt_with_cue("<v Alice>Hello</v>", cue_id="cue-1")
    report, structure = _payload(data)
    assert _both("document_structure", data=data) == report
    assert _both("document_structure", data=data).payload.cues[0] == structure.cues[0]

    base_cue = _cue_of("Hello", cue_id="cue-1")
    assert base_cue == _cue_of("Hello", cue_id="cue-1")
    assert _cue_of("Hello") != base_cue  # cue_id
    assert _cue_of("Hello", cue_id="cue-1", timing="00:00:03.000 --> 00:00:02.000") != base_cue
    assert _cue_of("Hello", cue_id="cue-1", timing="00:00:01.000 --> 00:00:04.000") != base_cue
    assert _cue_of("<v Alice>Hello</v>", cue_id="cue-1") != base_cue  # speakers
    assert _cue_of("Goodbye", cue_id="cue-1") != base_cue  # text
    two_identical = _structure_of(
        b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nHello\n\n"
        b"00:00:01.000 --> 00:00:02.000\nHello\n"
    )
    assert two_identical.cues[0] != two_identical.cues[1]  # index

    base_structure = _structure_of(_vtt_with_cue("Hello"))
    assert base_structure == _structure_of(_vtt_with_cue("Hello"))
    assert (
        _structure_of(_vtt_with_cue("Hello\n\n00:00:03.000 --> 00:00:04.000\nWorld"))
        != base_structure
    )  # cues
    assert (
        _structure_of(b"WEBVTT Kind: captions\n\n00:00:01.000 --> 00:00:02.000\nHello\n")
        != base_structure
    )  # header
    assert (
        _structure_of(b"WEBVTT\n\nNOTE hi\n\n00:00:01.000 --> 00:00:02.000\nHello\n")
        != base_structure
    )  # notes
    assert (
        _structure_of(b"WEBVTT\n\nstray garbage\n\n00:00:01.000 --> 00:00:02.000\nHello\n")
        != base_structure
    )  # unreadable_parts

    hundred_strays = b"WEBVTT\n\n" + b"".join(
        f"stray {index}\n\n".encode() for index in range(_UNREADABLE_CAP)
    )
    hundred_and_one_strays = hundred_strays + b"stray extra\n\n"
    capped_at_hundred = _structure_of(hundred_strays)
    overflowed = _structure_of(hundred_and_one_strays)
    assert capped_at_hundred.unreadable_parts == overflowed.unreadable_parts
    assert capped_at_hundred.entries_truncated is False
    assert overflowed.entries_truncated is True
    assert capped_at_hundred != overflowed

    exact_id = "i" * _FIELD_CAP
    over_id = "i" * (_FIELD_CAP + 1)
    uncapped = _structure_of(_vtt_with_cue("Hello", cue_id=exact_id))
    capped = _structure_of(_vtt_with_cue("Hello", cue_id=over_id))
    assert uncapped.cues == capped.cues
    assert uncapped.text_truncated is False
    assert capped.text_truncated is True
    assert uncapped != capped


def _long_transcript() -> tuple[str, str, bytes]:
    long_text = "x" * 500
    long_header = "H" * 500
    long_body = (
        f"WEBVTT {long_header}\n\n"
        + "".join(f"NOTE note-{index} {'n' * 200}\n\n" for index in range(5))
        + "".join(
            f"00:00:0{index}.000 --> 00:00:0{index}.500\n"
            f"<v A><v B><v C><v D>{long_text}\n\n"
            for index in range(1, 6)
        )
    ).encode()
    return long_text, long_header, long_body


def test_repr_is_bounded_for_large_payloads() -> None:
    long_text, long_header, long_body = _long_transcript()
    report, long_structure = _payload(long_body)
    long_cue = long_structure.cues[0]
    report_repr = repr(report)
    structure_repr = repr(long_structure)
    cue_repr = repr(long_cue)
    assert len(report_repr) < 2_000
    assert len(structure_repr) < 2_000
    assert len(cue_repr) < 2_000
    assert "… 2 more" in structure_repr
    assert "… 1 more" in cue_repr
    assert "more bytes" in structure_repr
    assert "more bytes" in cue_repr
    assert long_header not in report_repr
    assert long_header not in structure_repr
    assert long_text not in report_repr
    assert long_text not in structure_repr
    assert long_text not in cue_repr


def test_retained_cue_survives_parent_release() -> None:
    _, _, long_body = _long_transcript()
    report, structure = _payload(long_body)
    retained_cue = structure.cues[0]
    expected = (
        retained_cue.index,
        retained_cue.cue_id,
        retained_cue.start_ms,
        retained_cue.end_ms,
        list(retained_cue.speakers),
        retained_cue.speaker,
        retained_cue.text,
    )
    del structure, report
    gc.collect()
    assert (
        retained_cue.index,
        retained_cue.cue_id,
        retained_cue.start_ms,
        retained_cue.end_ms,
        list(retained_cue.speakers),
        retained_cue.speaker,
        retained_cue.text,
    ) == expected


# --- committed fuzz-seed replay ---------------------------------------------


def test_committed_vtt_fuzz_seeds_replay_through_document_structure() -> None:
    directory = Path(__file__).resolve().parent.parent / "fuzz/seeds/documents_vtt"
    seed_paths = sorted(path for path in directory.iterdir() if path.is_file())
    assert seed_paths
    fail_closed_seeds = 0
    for seed_path in seed_paths:
        data = seed_path.read_bytes()
        sniffed = _both("sniff", data=data)
        if sniffed in (Format.VTT, Format.SRT):
            report = _both("document_structure", data=data)
            assert report.format == sniffed, seed_path.name
            assert isinstance(report.payload, VttStructure), seed_path.name
            continue
        assert "srt" in seed_path.name, seed_path.name
        messages = _raise_both("document_structure", data=data, format="srt")
        assert messages == ["srt: no valid subtitle cues"] * 2, seed_path.name
        fail_closed_seeds += 1
    assert fail_closed_seeds > 0


# --- GIL release -------------------------------------------------------------


@pytest.mark.timing
def test_transcript_parsing_and_conversion_release_the_gil_on_a_multi_mib_input() -> None:
    from test_gil_release import _assert_loop_stays_responsive

    cue = (
        "00:00:01.000 --> 00:00:02.000\n"
        "<v Speaker One>This synthetic transcript line exercises the released GIL band.\n\n"
    )
    payload = ("WEBVTT Kind: captions\n\n" + cue * 40_000).encode()
    assert len(payload) > 4 * 1024 * 1024

    def op() -> None:
        report = documents.document_structure(data=payload)
        assert isinstance(report.payload, VttStructure)
        resolved, markdown = documents.to_markdown(data=payload)
        assert resolved is Format.VTT
        assert markdown

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))
