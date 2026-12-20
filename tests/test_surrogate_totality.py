"""Cross-entry-point lone-surrogate totality: every redaction, folding,
control-scrub, key-matching, and HTML-extraction Python entry point that takes
text is total over any ``str``, including one holding lone surrogates.

A Python ``str`` may hold lone surrogates (``U+D800``-``U+DFFF``), which UTF-8
cannot encode. The redaction, scrubbing, folding, key-matching, and
HTML-extraction entry points share one FFI boundary (``src/py/_borrow.rs``)
that neutralizes each
surrogate to exactly one ``U+FFFD`` at the same character index and remembers
the position as non-printable. This gate pins the observable consequences
across that whole surface:

- totality: no entry point raises ``UnicodeEncodeError`` for a lone high
  surrogate, a lone low surrogate, or an adjacent high+low pair (a pair stays
  two Python characters, never one astral scalar);
- storage deletion: ``strip_unstorable`` is total as well, and it deletes each
  surrogate rather than keeping a replacement for it, so a text bound for a
  PostgreSQL string value comes out valid UTF-8 with no NUL;
- 1:1 neutralization: where the probe's rules cannot match, the output is the
  input with each surrogate replaced by one ``U+FFFD`` — same length, same
  indices, and always valid UTF-8;
- exact spans: ``find_spans``/``scrub_report``/``scrub_pii_report``/
  ``scrub_secrets_report`` report character indices into the ARGUMENT, so
  ``text[start:end]`` is the true match even after a pair shifted the bytes
  (a wide rule class may contain the printable replacement; a narrow one
  cannot span it);
- folded detection: ``scrub_folded``/``contains_folded`` fold a neutralized
  surrogate as non-printable under ``renderless``/``nfkc_renderless``/
  ``ascii_printable``, so a secret split by one is revealed — while a literal
  ``U+FFFD`` stays printable under the modes that keep it, and a secret the raw
  scan still sees is never hidden by the drop;
- key matching: ``CompiledKeyMatcher.{matching_key,is_sensitive}`` are total;
  the surrogate is neutralized before matching and is never a separator, so it
  cannot close a ``token`` segment;
- the strict complement: the compiled pattern scan family (``contains``,
  ``find``, ``find_iter``, ``find_overlapping``, ``count``) refuses a lone
  surrogate with ``UnicodeEncodeError``, even on the zero-pattern fixture, while
  that same fixture's replace spellings stay total.

Config parameters stay strict: a surrogate in ``salt=``/``rules=``/
``families=`` still raises ``UnicodeEncodeError`` (pinned in the owning
``tests/test_scrub_pii.py`` boundary cells).
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors

_HIGH = "\ud800"
_LOW = "\udc00"
_PAIR = _HIGH + _LOW

# The AWS access-key-ID shape the reference redactor looks for.
_KEY = "AKIAIOSFODNN7EXAMPLE"

_MODES = ["renderless", "nfkc_renderless", "ascii_printable"]


def _neutralize(text: str) -> str:
    """The independent 1:1 reference: one ``U+FFFD`` per surrogate, in place."""
    return "".join("\ufffd" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in text)


def _refuses_utf8(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _redactor() -> tors.CompiledRedactor:
    return tors.CompiledRedactor(
        [tors.Rule.prefix("aws_access_key", ["AKIA"], min_tail=12, tail_charset="upper_alnum")]
    )


def _surrogate_at(position: str, surrogate: str) -> str:
    body = "abc"
    return {"start": surrogate + body, "middle": "a" + surrogate + "b", "end": body + surrogate}[
        position
    ]


class TestNeutralization:
    """No-rule-matches lane: the boundary's 1:1 neutralization is visible as
    the output itself, for every string-returning entry point."""

    @pytest.mark.parametrize("surrogate", [_HIGH, _LOW, _PAIR], ids=["high", "low", "pair"])
    @pytest.mark.parametrize("position", ["start", "middle", "end"])
    def test_every_string_entry_point_neutralizes_one_for_one(
        self, surrogate: str, position: str
    ) -> None:
        text = _surrogate_at(position, surrogate)
        assert _refuses_utf8(text), "the fixture must hold a real lone surrogate"
        expected = _neutralize(text)
        assert len(expected) == len(text)
        redactor = _redactor()
        compiled_patterns = tors.CompiledPatterns(["__never_matches__"])
        empty_patterns = tors.CompiledPatterns([])
        unicode_patterns = tors.CompiledPatterns(
            ["__never_matches__"], case_insensitive=True, case_fold="unicode"
        )
        bounded_patterns = tors.CompiledPatterns(["__never_matches__"], word_boundaries=True)
        regex = tors.CompiledRegex("__never_matches__")
        probes = {
            "CompiledRedactor.scrub": lambda s: redactor.scrub(s),
            "CompiledRedactor.scrub_report": lambda s: redactor.scrub_report(s)["text"],
            "CompiledRedactor.scrub_folded": lambda s: redactor.scrub_folded(s),
            "scrub_log_text": lambda s: tors.scrub_log_text(s, []),
            "scrub_pii": lambda s: tors.scrub_pii(s, []),
            "scrub_pii_report": lambda s: tors.scrub_pii_report(s, [])["text"],
            "scrub_secrets": lambda s: tors.scrub_secrets(s, []),
            "scrub_secrets_report": lambda s: tors.scrub_secrets_report(s, [])["text"],
            "replace_many": lambda s: tors.replace_many(s, {"__never_matches__": "*"}),
            "replace_many (empty)": lambda s: tors.replace_many(s, {}),
            "replace_many_masked": lambda s: tors.replace_many_masked(
                s, {"__never_matches__": "*"}
            ),
            "replace_many_masked (empty)": lambda s: tors.replace_many_masked(s, {}),
            "CompiledPatterns.replace_many": lambda s: compiled_patterns.replace_many(
                s, {"__never_matches__": "*"}
            ),
            "CompiledPatterns.replace_many (empty)": lambda s: empty_patterns.replace_many(s, {}),
            "CompiledPatterns.replace_many_masked": lambda s: compiled_patterns.replace_many_masked(
                s, {"__never_matches__": "*"}
            ),
            "CompiledPatterns.replace_many_masked (empty)": lambda s: (
                empty_patterns.replace_many_masked(s, {})
            ),
            "CompiledPatterns.replace_many (unicode fold)": lambda s: (
                unicode_patterns.replace_many(s, {"__never_matches__": "*"})
            ),
            "CompiledPatterns.replace_many_masked (unicode fold)": lambda s: (
                unicode_patterns.replace_many_masked(s, {"__never_matches__": ""})
            ),
            "CompiledPatterns.replace_many (word boundaries)": lambda s: (
                bounded_patterns.replace_many(s, {"__never_matches__": "*"})
            ),
            "CompiledPatterns.replace_many_masked (word boundaries)": lambda s: (
                bounded_patterns.replace_many_masked(s, {"__never_matches__": ""})
            ),
            "CompiledPatterns.replace_all": lambda s: compiled_patterns.replace_all(s, "*"),
            "CompiledPatterns.replace_all (empty)": lambda s: empty_patterns.replace_all(s, "*"),
            "CompiledPatterns.replace_all (unicode fold)": lambda s: (
                unicode_patterns.replace_all(s, "*")
            ),
            "CompiledPatterns.replace_all (word boundaries)": lambda s: (
                bounded_patterns.replace_all(s, "*")
            ),
            "CompiledRegex.replace_all": lambda s: regex.replace_all(s, "*"),
            "strip_invisible": lambda s: tors.strip_invisible(s, mode="minimal"),
            "strip_controls": lambda s: tors.strip_controls(s),
            "strip_html_tags": lambda s: tors.strip_html_tags(s),
        }
        for name, probe in probes.items():
            out = probe(text)
            assert isinstance(out, str), name
            assert out == expected, name
            assert not _refuses_utf8(out), f"{name} returned invalid UTF-8"

    def test_a_capped_scan_refuses_an_oversized_surrogate_text_by_its_chars(self) -> None:
        # The cap is read from the `str`'s own code-point count, so an
        # oversized input holding lone surrogates is refused for its length
        # instead of surfacing the boundary's UTF-8 failure: a caller that
        # bounded its input must see the limit, never `UnicodeEncodeError`.
        text = "\ud800" * 10
        probes = (
            lambda: tors.scrub_log_text(text, max_input_chars=4),
            lambda: tors.scrub_pii(text, max_input_chars=4),
            lambda: tors.scrub_secrets(text, max_input_chars=4),
            lambda: tors.scrub_pii_report(text, max_input_chars=4),
            lambda: tors.scrub_secrets_report(text, max_input_chars=4),
        )
        for probe in probes:
            with pytest.raises(ValueError) as error:
                probe()
            assert getattr(error.value, "kind", None) == "input_limit_exceeded"
        # And the redact answer is the replacement, never the surrogate text.
        for scrub in (tors.scrub_log_text, tors.scrub_pii, tors.scrub_secrets):
            assert scrub(text, max_input_chars=4, on_limit_exceeded="redact") == "***"

    def test_a_surrogate_bearing_input_never_returns_the_argument_object(self) -> None:
        text = "a\ud800b"
        assert tors.scrub_pii(text, []) is not text
        assert tors.scrub_secrets(text, []) is not text
        assert tors.scrub_log_text(text, []) is not text
        assert tors.replace_many(text, {}) is not text
        assert tors.replace_many_masked(text, {}) is not text
        assert tors.CompiledPatterns([]).replace_many(text, {}) is not text
        assert tors.CompiledPatterns([]).replace_many_masked(text, {}) is not text
        assert tors.CompiledPatterns([]).replace_all(text, "*") is not text
        assert tors.CompiledRegex("x").replace_all(text, "*") is not text
        assert _redactor().scrub(text) is not text
        assert _redactor().scrub_folded(text) is not text
        assert tors.strip_html_tags(text) is not text
        assert tors.strip_unstorable(text) is not text
        # The identity lane still shares the object for valid UTF-8.
        clean = "a b"
        assert tors.scrub_pii(clean, []) is clean
        assert tors.replace_many(clean, {}) is clean
        assert tors.replace_many_masked(clean, {}) is clean
        assert tors.CompiledPatterns([]).replace_many(clean, {}) is clean
        assert tors.CompiledPatterns([]).replace_many_masked(clean, {}) is clean
        assert tors.CompiledPatterns([]).replace_all(clean, "*") is clean
        assert tors.CompiledRegex("x").replace_all(clean, "*") is clean
        assert _redactor().scrub(clean) is clean
        assert tors.strip_html_tags(clean) is clean
        assert tors.strip_unstorable(clean) is clean

    @pytest.mark.parametrize("surrogate", [_HIGH, _LOW, _PAIR], ids=["high", "low", "pair"])
    @pytest.mark.parametrize("position", ["start", "middle", "end"])
    def test_strip_unstorable_deletes_the_surrogate_positions(
        self, surrogate: str, position: str
    ) -> None:
        # The storage-safety surface is total too, and its answer to a lone
        # surrogate is deletion rather than the neutralized replacement every
        # other surface keeps.
        text = _surrogate_at(position, surrogate)
        out = tors.strip_unstorable(text)
        assert out == text.replace(surrogate, "")
        assert not _refuses_utf8(out)


class TestStrictScanBoundary:
    """The other side of the same boundary: the compiled scan family re-encodes
    the text and therefore refuses a lone surrogate outright, under every option,
    on the zero-pattern fixture, and under a ``max_matches`` bound, while the
    replace spellings stay total."""

    @pytest.mark.parametrize("surrogate", [_HIGH, _LOW, _PAIR], ids=["high", "low", "pair"])
    def test_the_scan_family_is_strict_and_the_replace_family_total(self, surrogate: str) -> None:
        text = _surrogate_at("middle", surrogate)
        assert _refuses_utf8(text), "the fixture must hold a real lone surrogate"
        fixtures = (
            tors.CompiledPatterns(["__never_matches__"]),
            tors.CompiledPatterns([]),
            tors.CompiledPatterns(
                ["__never_matches__"], case_insensitive=True, case_fold="unicode"
            ),
            tors.CompiledPatterns(["__never_matches__"], word_boundaries=True),
        )
        scans: tuple[Callable[[tors.CompiledPatterns], object], ...] = (
            lambda cp: cp.contains(text),
            lambda cp: cp.find(text),
            lambda cp: cp.count(text),
            lambda cp: cp.find_overlapping(text),
            # `text` is extracted before the budget is read, so the lone
            # surrogate wins over both a valid zero bound and a budget fault.
            lambda cp: cp.find_overlapping(text, max_matches=0),
            lambda cp: cp.find_overlapping(text, max_matches=-1),
            lambda cp: list(cp.find_iter(text)),
        )
        for cp in fixtures:
            for scan in scans:
                with pytest.raises(UnicodeEncodeError):
                    scan(cp)
        # The zero-pattern fixture's replace spellings neutralize instead.
        empty = tors.CompiledPatterns([])
        assert empty.replace_many(text, {}) == _neutralize(text)
        assert empty.replace_many_masked(text, {}) == _neutralize(text)
        assert empty.replace_all(text, "*") == _neutralize(text)
        # A match in the neutralized text still splices the uniform
        # replacement at the original character offsets.
        assert (
            tors.CompiledPatterns(["b"]).replace_all(text, "X") == _neutralize(text)[:-1] + "X"
        )
        # The replacement argument stays strict UTF-8, like dict values.
        for cp in (empty, tors.CompiledPatterns(["a"])):
            with pytest.raises(UnicodeEncodeError):
                cp.replace_all(text, "\ud800")


class TestCompiledRegexTotality:
    """``CompiledRegex`` is total over ``text`` on every scan, unlike the
    compiled literal-pattern scans: it neutralizes a lone surrogate 1:1 and
    reports spans that index the argument, while its ``pattern`` and
    ``replacement`` stay strict UTF-8."""

    @pytest.mark.parametrize("surrogate", [_HIGH, _LOW, _PAIR], ids=["high", "low", "pair"])
    def test_every_scan_is_total_and_indexes_the_argument(self, surrogate: str) -> None:
        text = _surrogate_at("middle", surrogate)
        assert _refuses_utf8(text), "the fixture must hold a real lone surrogate"
        neutralized = _neutralize(text)
        # The `b` sits one character before the end in every fixture.
        target = len(text) - 1

        compiled = tors.CompiledRegex("b")
        assert compiled.is_match(text) is True
        assert compiled.search(text) == (target, target + 1)
        assert compiled.find_spans(text) == [(target, target + 1)]
        for start in (1, target):
            assert compiled.is_match(text, start=start) is True
            assert compiled.search(text, start=start) == (target, target + 1)
            assert compiled.find_spans(text, start=start) == [(target, target + 1)]
        assert compiled.is_match(text, start=len(text)) is False
        assert compiled.search(text, start=len(text)) is None
        assert compiled.find_spans(text, start=len(text)) == []
        assert compiled.replace_all(text, "X") == neutralized[:target] + "X"
        # The neutralized replacement of the surrogate is a real match: it
        # participates in a scan like any printable character, at the same
        # argument index.
        assert tors.CompiledRegex("\ufffd").find_spans(text)[0] == (1, 2)
        # And the answer is always valid UTF-8, never the argument.
        assert not _refuses_utf8(compiled.replace_all(text, "X"))

    def test_pattern_and_replacement_stay_strict_utf8(self) -> None:
        with pytest.raises(UnicodeEncodeError):
            tors.CompiledRegex("\ud800")
        with pytest.raises(UnicodeEncodeError):
            tors.CompiledRegex("a").replace_all("a\ud800b", "\ud800")

    def test_a_surrogate_bearing_input_is_never_the_argument(self) -> None:
        text = "a\ud800b"
        assert tors.CompiledRegex("x").replace_all(text, "*") is not text
        clean = "a b"
        assert tors.CompiledRegex("x").replace_all(clean, "*") is clean


class TestRedactionSpans:
    """``find_spans``/``scrub_report`` report character indices into the
    argument, so slicing the argument reproduces the match."""

    @pytest.mark.parametrize(
        "prefix",
        ["", "x ", _HIGH, _PAIR, "a" + _PAIR + " b ", "\ufffd"],
        ids=["start", "ascii", "high", "pair", "pair-inside", "literal-replacement"],
    )
    def test_find_spans_and_scrub_report_index_the_argument(self, prefix: str) -> None:
        redactor = _redactor()
        text = prefix + _KEY + " tail"
        (span,) = redactor.find_spans(text)
        assert text[span["start"] : span["end"]] == _KEY
        assert span["rule"] == "aws_access_key"
        report = redactor.scrub_report(text)
        assert report["text"] == redactor.scrub(text)
        (report_span,) = report["spans"]
        assert report_span == span
        assert text[report_span["start"] : report_span["end"]] == _KEY
        assert redactor.scrub(text) == _neutralize(prefix) + "***" + " tail"
        assert redactor.contains(text) is True

    def test_a_wide_class_redacts_the_neutralized_replacement(self) -> None:
        # A raw scan sees the printable replacement as an ordinary character:
        # a class that accepts any non-whitespace scalar contains it, so the
        # run redacts with it — and the span still indexes the argument.
        # (Narrow ASCII classes cannot span it; the folded scans below are
        # what reveal a secret split by one.)
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "bare_auth",
                    ["bearer"],
                    [tors.Seg.run("non_ws_delim", min=8)],
                    sep_chars=" \t",
                    max_sep_bytes=2,
                )
            ]
        )
        text = "Bearer \ud800tok1234567890"
        (span,) = redactor.find_spans(text)
        assert text[span["start"] : span["end"]] == text
        # The context rule rewrites only its value, as always.
        assert redactor.scrub(text) == "Bearer ***"

    @pytest.mark.parametrize("resolve_overlaps", [True, False])
    def test_unresolved_spans_are_argument_indices_too(self, resolve_overlaps: bool) -> None:
        redactor = _redactor()
        text = _PAIR + " " + _KEY
        (span,) = redactor.find_spans(text, resolve_overlaps=resolve_overlaps)
        assert text[span["start"] : span["end"]] == _KEY

    def test_scrub_pii_report_spans_pass_a_surrogate(self) -> None:
        text = "a\ud800\udc00b@example.com"
        report = tors.scrub_pii_report(text, ["contact_email"], salt="")
        (span,) = report["spans"]
        assert text[span["start"] : span["end"]] == "b@example.com"
        assert report["text"] == tors.scrub_pii(text, ["contact_email"], salt="")
        assert _neutralize(text).startswith("a\ufffd\ufffd")

    def test_scrub_secrets_report_indexes_the_argument_after_a_pair(self) -> None:
        text = f"{_PAIR} key {_KEY}"
        report = tors.scrub_secrets_report(text)
        (span,) = report["spans"]
        assert text[span["start"] : span["end"]] == _KEY
        assert report["text"] == tors.scrub_secrets(text)

    @pytest.mark.parametrize(
        ("spec", "body", "expected"),
        [
            ("log:default", "https://u:pw@h?token=x", "https://u:***@h?token=***"),
            ("log:all", "Bearer status-secret", "Bearer ***"),
            ("secret:default", "key AKIAABCDEFGHIJKLMNOP", "key ***"),
            (
                "secret:all",
                "commit 0123456789abcdef0123456789abcdef01234567",
                "commit ***",
            ),
            ("pii:default", "mail a@b.co now", "mail *** now"),
            ("pii:structured", "card 4111111111111111", "card ***"),
            (
                "pii:all",
                "mail a@b.co card 4111111111111111",
                "mail *** card ***",
            ),
        ],
    )
    def test_builtin_presets_report_argument_indices_after_a_pair(
        self, spec: str, body: str, expected: str
    ) -> None:
        # A preset is a `builtin` like any rule, so its fused span report
        # survives the boundary's 1:1 neutralization: the indices still slice
        # the ARGUMENT, never the neutralized copy.
        redactor = tors.CompiledRedactor([tors.Rule.builtin("family", spec)])
        text = _PAIR + " " + body
        prefix = _neutralize(_PAIR + " ")
        assert redactor.scrub(text) == prefix + expected
        spans = redactor.find_spans(text)
        body_spans = redactor.find_spans(body)
        offset = len(_PAIR) + 1
        expected_spans = [
            {
                **span,
                "start": span["start"] + offset,
                "end": span["end"] + offset,
            }
            for span in body_spans
        ]
        assert spans == expected_spans
        for span, body_span in zip(spans, body_spans, strict=True):
            assert text[span["start"] : span["end"]] == body[
                body_span["start"] : body_span["end"]
            ]
        report = redactor.scrub_report(text)
        assert report["text"] == prefix + expected
        assert report["spans"] == spans


class TestFoldedRedaction:
    """Printability-sensitive fold modes treat a neutralized surrogate as
    non-printable across the folded scan methods, while ``nfkc_invisible`` and
    ``nfkc_default_ignorable`` retain ordinary ``U+FFFD`` behavior."""

    @pytest.mark.parametrize("mode", _MODES)
    @pytest.mark.parametrize("surrogate", [_HIGH, _LOW, _PAIR], ids=["high", "low", "pair"])
    def test_a_literal_set_match_split_by_a_surrogate_is_revealed(
        self, mode: str, surrogate: str
    ) -> None:
        # A literal set is one automaton over raw bytes, so a neutralized
        # surrogate inside the literal's spelling is invisible to the raw lane;
        # the fold is what rejoins it.
        redactor = tors.CompiledRedactor(
            [tors.Rule.literals("known", ["AKIAIOSFODNN7EXAMPLE"])]
        )
        text = "AKIA" + surrogate + "IOSFODNN7EXAMPLE"
        assert redactor.contains(text) is False
        assert redactor.matched_labels(text) == []
        assert redactor.contains_folded(text, mode=mode) is True
        assert redactor.matched_labels_folded(
            text, mode=mode
        ) == ["known"], "the classification folds the surrogate exactly as the fire predicate does"
        assert redactor.scrub_folded(text, mode=mode) == "***"
        (span,) = redactor.find_spans_folded(text, mode=mode)
        assert text[span["start"] : span["end"]] == text

    @pytest.mark.parametrize("mode", _MODES)
    @pytest.mark.parametrize("surrogate", [_HIGH, _LOW, _PAIR], ids=["high", "low", "pair"])
    def test_a_secret_split_by_a_surrogate_is_revealed(self, mode: str, surrogate: str) -> None:
        redactor = _redactor()
        text = "AKIA" + surrogate + "IOSFODNN7EXAMPLE"
        # The raw scan cannot span the surrogate: the fold is what reveals it.
        assert redactor.contains(text) is False
        assert redactor.contains_folded(text, mode=mode) is True
        assert redactor.scrub_folded(text, mode=mode) == "***"

    @pytest.mark.parametrize("mode", _MODES)
    @pytest.mark.parametrize("surrogate", [_HIGH, _LOW, _PAIR], ids=["high", "low", "pair"])
    def test_folded_span_reports_index_the_argument(self, mode: str, surrogate: str) -> None:
        # The match exists only in the folded lane, over the 1:1-neutralized
        # copy, so the report must land it on the argument's own span.
        redactor = _redactor()
        text = "AKIA" + surrogate + "IOSFODNN7EXAMPLE"
        (span,) = redactor.find_spans_folded(text, mode=mode)
        assert text[span["start"] : span["end"]] == text
        assert redactor.scrub_folded(text, mode=mode) == "***"
        (unresolved,) = redactor.find_spans_folded(text, mode=mode, resolve_overlaps=False)
        assert (unresolved["start"], unresolved["end"]) == (span["start"], span["end"])
        assert redactor.matched_labels_folded(text, mode=mode) == [
            unresolved["label"]
        ]

    @pytest.mark.parametrize("mode", _MODES)
    def test_a_validator_bearing_rule_matches_across_a_neutralized_surrogate(
        self, mode: str
    ) -> None:
        # The folded lane validates the rejoined capture, so a surrogate split
        # cannot defeat a checksum rule: the validator never sees U+FFFD.
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.segment(
                    "card",
                    [tors.Seg.run("digits", min=16, max=16)],
                    left_boundary="none",
                    right_boundary="none",
                    validator="luhn",
                    replace=tors.Replace.drop(),
                )
            ]
        )
        text = "4111" + _HIGH + "888888881881"
        assert redactor.contains(text) is False
        assert redactor.contains_folded(text, mode=mode) is True
        assert redactor.matched_labels_folded(text, mode=mode) == ["card"]
        assert redactor.scrub_folded(text, mode=mode) == ""
        (span,) = redactor.find_spans_folded(text, mode=mode)
        assert (span["start"], span["end"]) == (0, len(text))
        (unresolved,) = redactor.find_spans_folded(
            text, mode=mode, resolve_overlaps=False
        )
        assert (unresolved["start"], unresolved["end"]) == (span["start"], span["end"])
        assert redactor.matched_labels_folded(text, mode=mode) == [
            unresolved["label"]
        ]

    @pytest.mark.parametrize("mode", _MODES)
    def test_a_free_standing_secret_survives_the_surrogates_removal(self, mode: str) -> None:
        # Dropping the neutralized surrogate glues `x` onto the key, which is
        # exactly the boundary the raw scan still sees. Folding must not hide a
        # secret `contains`/`scrub` redacts, and the neutralized surrogate stays
        # where it was.
        redactor = _redactor()
        text = "x" + _HIGH + _KEY
        assert redactor.contains(text) is True
        assert redactor.scrub(text) == "x\ufffd***"
        assert redactor.contains_folded(text, mode=mode) is True
        assert redactor.scrub_folded(text, mode=mode) == "x\ufffd***"

    def test_a_literal_replacement_stays_printable_under_renderless_and_nfkc_default_ignorable(
        self,
    ) -> None:
        # `renderless` and `nfkc_default_ignorable` treat a literal U+FFFD
        # as the UCD-printable scalar it is; only the neutralized
        # surrogate position is masked (and `nfkc_default_ignorable` does not
        # drop non-DI neutralized surrogates either).
        redactor = _redactor()
        text = "AKIA\ufffdIOSFODNN7EXAMPLE"
        assert redactor.contains_folded(text, mode="renderless") is False
        assert redactor.scrub_folded(text, mode="renderless") is text
        assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is False
        assert redactor.scrub_folded(text, mode="nfkc_default_ignorable") is text

    @pytest.mark.parametrize("surrogate", [_HIGH, _LOW, _PAIR], ids=["high", "low", "pair"])
    def test_nfkc_default_ignorable_is_total_and_preserves_neutralized_surrogates(
        self, surrogate: str
    ) -> None:
        redactor = _redactor()
        split = "AKIA" + surrogate + "IOSFODNN7EXAMPLE"
        # A lone surrogate is not a Default_Ignorable_Code_Point, so
        # `nfkc_default_ignorable` keeps its 1:1 U+FFFD replacement rather
        # than gluing tokens across it, and still returns valid UTF-8.
        assert redactor.contains_folded(split, mode="nfkc_default_ignorable") is False
        scrubbed = redactor.scrub_folded(split, mode="nfkc_default_ignorable")
        assert scrubbed == _neutralize(split)
        assert scrubbed is not split
        assert scrubbed.encode("utf-8").decode("utf-8") == scrubbed

    def test_nfkc_renderless_drops_literal_replacement_to_catch_split_secrets(self) -> None:
        # `nfkc_renderless` intentionally drops literal U+FFFD as part of its
        # evasion fold so replacement characters cannot split secrets, while
        # unrelated text carrying U+FFFD stays untouched.
        redactor = _redactor()
        split = "AKIA\ufffdIOSFODNN7EXAMPLE"
        assert redactor.contains_folded(split, mode="nfkc_renderless") is True
        assert redactor.scrub_folded(split, mode="nfkc_renderless") == "***"
        assert (
            redactor.scrub_folded(f"caf\ufffd {split}", mode="nfkc_renderless") == "caf\ufffd ***"
        )
        harmless = "caf\ufffd"
        assert redactor.contains_folded(harmless, mode="nfkc_renderless") is False
        assert redactor.scrub_folded(harmless, mode="nfkc_renderless") is harmless

    @pytest.mark.parametrize("stage", [1, 3])
    def test_a_surrogate_stays_masked_when_no_earlier_stage_fires(self, stage: int) -> None:
        # A miss in stage 0 is not a splice: the original mask must reach the
        # later rule rather than silently becoming an empty mask.
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.prefix(
                    "aws_access_key",
                    ["AKIA"],
                    min_tail=12,
                    tail_charset="upper_alnum",
                    stage=stage,
                )
            ]
        )
        text = "AKIA" + _HIGH + "IOSFODNN7EXAMPLE"
        assert redactor.contains_folded(text, mode="renderless") is True
        assert redactor.scrub_folded(text, mode="renderless") == "***"

    def test_a_frame_preserving_splice_carries_a_surrogate_it_keeps(self) -> None:
        # Stage 0 redacts only the context value, preserving the trigger and
        # separator (including the surrogate). Stage 1 needs two spaces after
        # the trigger, which exist only if that retained surrogate still folds
        # as non-printable.
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "value",
                    ["key"],
                    [tors.Seg.run("token")],
                    sep_chars=" ",
                    max_sep_bytes=2,
                    left_boundary="none",
                    right_boundary="none",
                ),
                tors.Rule.prefix(
                    "frame",
                    ["key"],
                    min_tail=2,
                    tail_charset={"chars": " "},
                    left_boundary="none",
                    stage=1,
                ),
            ]
        )
        text = "key \ud800 value"
        assert redactor.scrub_folded(text, mode="renderless") == "******"

    def test_a_frame_preserving_splice_keeps_later_mask_indices_aligned(self) -> None:
        # The rendered stage-0 span includes its preserved "key " frame, but
        # only "***" replaces source characters. Counting the frame as part of
        # the replacement would shift the later surrogate's carried index.
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "value",
                    ["key"],
                    [tors.Seg.run("token")],
                    sep_chars=" ",
                    left_boundary="none",
                    right_boundary="none",
                ),
                tors.Rule.prefix(
                    "aws_access_key",
                    ["AKIA"],
                    min_tail=12,
                    tail_charset="upper_alnum",
                    stage=1,
                ),
            ]
        )
        text = "key value AKIA\ud800IOSFODNN7EXAMPLE"
        assert redactor.scrub_folded(text, mode="renderless") == "key *** ***"

    def test_a_surrogate_in_the_fold_gap_is_consumed_with_the_match(self) -> None:
        # FoldedMapper's deletion-gap rule (what keeps an invisibly-spliced
        # secret from surviving as a gap) extends the redaction through a
        # surrogate the fold dropped beside the match, so the output is the
        # replacement rather than a dangling U+FFFD.
        redactor = _redactor()
        text = "AKIA" + _PAIR + "IOSFODNN7EXAMPLE" + _HIGH
        assert redactor.scrub_folded(text, mode="renderless") == "***"
        assert redactor.scrub_folded(text + " x", mode="renderless") == "*** x"
        # A kept scalar between the match and the surrogate leaves the
        # surrogate outside the span; it survives as valid UTF-8.
        kept = "AKIA" + _PAIR + "IOSFODNN7EXAMPLE \ud800"
        assert redactor.scrub_folded(kept, mode="renderless") == "*** \ufffd"
        assert redactor.scrub_folded(kept, mode="nfkc_renderless") == "*** \ufffd"

    @pytest.mark.parametrize("mode", _MODES)
    def test_multistage_surrogate_split_token_fails_closed_and_keeps_later_mask(
        self, mode: str
    ) -> None:
        # The neutralized surrogate splits the stage-0 token and the fold drops
        # it together with the newline, so stage 0 consumes the following
        # password anchor. The raw-lane obligation must still mask pwd123, and
        # the carried printability mask must stay aligned so stage 2 still
        # folds the surrogate splitting its own AKIA token.
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.kv(
                    "token_kv", ["token"], allow_spaces=True, stage=0
                ),
                tors.Rule.kv(
                    "password_kv",
                    ["password"],
                    anchors=["header", "conninfo"],
                    allow_spaces=True,
                    stage=1,
                ),
                tors.Rule.prefix(
                    "aws",
                    ["AKIA"],
                    min_tail=12,
                    tail_charset="upper_alnum",
                    stage=2,
                ),
            ]
        )
        text = "token: tok\ud800123\npassword: pwd123 AKIA\ud800IOSFODNN7EXAMPLE"
        out = redactor.scrub_folded(text, mode=mode)
        assert out == "token: *** ***"
        assert "pwd123" not in out
        assert "123" not in out
        assert "IOSFODNN7EXAMPLE" not in out
        assert redactor.scrub_folded(out, mode=mode) == out
        assert redactor.contains_folded(text, mode=mode) is True
        assert redactor.find_spans_folded(text, mode=mode) == [
            {"start": 0, "end": 24, "rule": "token_kv", "label": "token_kv"},
            {
                "start": 0,
                "end": 31,
                "rule": "password_kv",
                "label": "password_kv",
            },
            {"start": 32, "end": 53, "rule": "aws", "label": "aws"},
        ]


class TestKeyMatcher:
    """The compiled sensitive-key matcher's two query methods are total over
    ``str``."""

    def test_matching_key_is_total_and_the_surrogate_is_not_a_separator(self) -> None:
        matcher = tors.CompiledKeyMatcher(["token"])
        for surrogate in (_HIGH, _LOW, _PAIR):
            key = surrogate + ".token"
            assert matcher.is_sensitive(key) is True
            assert matcher.matching_key(key) == "token"
            # The surrogate is neutralized before matching and is never a
            # separator, so it cannot close the `token` segment.
            assert matcher.is_sensitive("token" + surrogate) is False
            assert matcher.matching_key("token" + surrogate) is None

    def test_unicode_fold_stays_total_and_a_surrogate_is_never_a_separator(self) -> None:
        matcher = tors.CompiledKeyMatcher(["passwd"], case_fold="unicode")
        for surrogate in (_HIGH, _LOW, _PAIR):
            # The neutralized `U+FFFD` is folded as itself, so the Unicode fold
            # still sees the registered key.
            assert matcher.matching_key(surrogate + ".pa\u017fswd") == "passwd"
            assert matcher.is_sensitive(surrogate + ".PA\u017fSWD") is True
            # Neutralized 1:1, never dropped or doubled: a key spelled with
            # exactly one `U+FFFD` per surrogate matches the surrogate.
            replacement = "\ufffd" * len(surrogate)
            key_with_replacement = "pa" + replacement + "sswd"
            neutralized = tors.CompiledKeyMatcher([key_with_replacement], case_fold="unicode")
            assert neutralized.matching_key("pa" + surrogate + "sswd") == key_with_replacement
            # The whole-key literal path must receive the same neutralized
            # text; it returns before the automaton path above.
            neutralized_exact = tors.CompiledKeyMatcher(
                [], exact_keys=[key_with_replacement], case_fold="unicode"
            )
            assert (
                neutralized_exact.matching_key("pa" + surrogate + "sswd")
                == key_with_replacement
            )
            # And it never separates: the run it sits in is a different key.
            assert matcher.matching_key("pa" + surrogate + "sswd") is None
            assert matcher.matching_key("pa\u017fswd" + surrogate) is None

    @pytest.mark.parametrize(
        ("entry", "options", "bounded", "unbounded"),
        [
            ("api", {"split_camel_case": True}, ".apiKey", "api"),
            ("api_key", {"separator_equivalence": True}, ".api-key", "api-key"),
        ],
        ids=["camel-splitting", "separator-equivalence"],
    )
    def test_matching_key_stays_total_with_each_segmentation(
        self,
        entry: str,
        options: dict[str, bool],
        bounded: str,
        unbounded: str,
    ) -> None:
        matcher = tors.CompiledKeyMatcher([entry], **options)
        for surrogate in (_HIGH, _LOW, _PAIR):
            assert matcher.matching_key(surrogate + bounded) == entry
            assert matcher.is_sensitive(surrogate + bounded) is True
            assert matcher.matching_key(unbounded + surrogate) is None
            assert matcher.is_sensitive(unbounded + surrogate) is False

    def test_matching_key_stays_total_with_both_segmentations(self) -> None:
        matcher = tors.CompiledKeyMatcher(
            ["api_key"], split_camel_case=True, separator_equivalence=True
        )
        for surrogate in (_HIGH, _LOW, _PAIR):
            # The neutralized surrogate is not a separator, so it cannot close
            # the `.apiKey` segment the match starts at.
            assert matcher.matching_key(surrogate + ".apiKey") == "api_key"
            assert matcher.is_sensitive(surrogate + ".apiKey") is True
            # ... and it cannot bound the camelCase segment on the right.
            assert matcher.matching_key("apiKey" + surrogate) is None
            assert matcher.is_sensitive("apiKey" + surrogate) is False


class TestFoldAndControlTotality:
    """The folding and control surfaces (the boundary's first consumers)."""

    @pytest.mark.parametrize("surrogate", [_HIGH, _LOW, _PAIR], ids=["high", "low", "pair"])
    def test_the_fold_family_is_total(self, surrogate: str) -> None:
        text = "a" + surrogate + "b"
        assert tors.has_visible_ink(surrogate) is False
        assert tors.has_visible_ink(text) is True
        assert tors.strip_invisible(text, mode="renderless") == "ab"
        assert tors.strip_invisible(text, mode="minimal") == _neutralize(text)
        folded = tors.fold_with_offsets(text, mode="renderless")
        assert folded.text == "ab"
        assert folded.origins == [0, len(text) - 1]
        assert tors.strip_controls(text, mode="nonprintable") == "a b"
        assert tors.strip_controls(text) == _neutralize(text)


# Printable ASCII plus the three surrogate units. The no-rule probes below
# are rule-free (or seeded by rules that cannot match), so any difference from
# the 1:1 reference IS the boundary's work.
_SURROGATE_UNIT = st.sampled_from([_HIGH, _LOW, _PAIR])
_ASCII_UNIT = st.text(alphabet=st.characters(min_codepoint=0x20, max_codepoint=0x7E), max_size=1)
# Lists of units, not `st.text` alphabets: an alphabet element must be one
# character, and the adjacent pair is deliberately two.
_ARBITRARY_TEXT = st.lists(st.one_of(_ASCII_UNIT, _SURROGATE_UNIT), max_size=24).map("".join)
# Lowercase letters and surrogates: cannot spell the planted key's uppercase
# prefix, so the key occurrence in the composed text is unambiguous.
_LOWER_UNIT = st.text(alphabet=st.characters(min_codepoint=0x61, max_codepoint=0x7A), max_size=1)
_LOWER_OR_SURROGATE = st.lists(st.one_of(_LOWER_UNIT, _SURROGATE_UNIT), max_size=12).map("".join)


class TestNeutralizationProperties:
    @given(text=_ARBITRARY_TEXT)
    @settings(max_examples=60, deadline=None)
    def test_no_rule_lane_is_exact_one_for_one_neutralization(self, text: str) -> None:
        expected = _neutralize(text)
        assert len(expected) == len(text)
        identity = tors.CompiledRedactor([])
        for out in (
            tors.scrub_pii(text, []),
            tors.scrub_secrets(text, []),
            tors.scrub_log_text(text, []),
            tors.strip_invisible(text, mode="minimal"),
            tors.strip_controls(text),
            identity.scrub(text),
            identity.scrub_folded(text),
        ):
            assert not _refuses_utf8(out), out
            assert len(out) == len(text), out
        # The string-producing entry points agree exactly on the map.
        assert tors.scrub_pii(text, []) == expected
        assert tors.strip_invisible(text, mode="minimal") == expected

    @given(before=_LOWER_OR_SURROGATE, after=_LOWER_OR_SURROGATE)
    @settings(max_examples=60, deadline=None)
    def test_redaction_spans_are_exact_argument_indices(self, before: str, after: str) -> None:
        text = before + " " + _KEY + " " + after
        redactor = _redactor()
        (span,) = redactor.find_spans(text)
        assert text[span["start"] : span["end"]] == _KEY
        assert redactor.scrub(text) == _neutralize(before) + " *** " + _neutralize(after)
        report = redactor.scrub_report(text)
        assert report["text"] == redactor.scrub(text)
        assert report["spans"] == [span]

    @given(
        before=_LOWER_OR_SURROGATE,
        after=_LOWER_OR_SURROGATE,
        mode=st.sampled_from(_MODES),
    )
    @settings(max_examples=60, deadline=None)
    def test_folded_predicate_agrees_with_the_folded_splice(
        self, before: str, after: str, mode: str
    ) -> None:
        # The separators keep the surrogates out of the match's fold-deletion
        # gap; that gap's own consumption is pinned in
        # `TestFoldedRedaction.test_a_surrogate_in_the_fold_gap_is_consumed_with_the_match`.
        text = before + " ping AKIA" + _PAIR + "IOSFODNN7EXAMPLE ok " + after
        redactor = _redactor()
        scrubbed = redactor.scrub_folded(text, mode=mode)
        assert redactor.contains_folded(text, mode=mode) is True
        assert scrubbed == _neutralize(before) + " ping *** ok " + _neutralize(after)

    @given(before=_LOWER_OR_SURROGATE)
    @settings(max_examples=60, deadline=None)
    def test_scrub_pii_report_span_round_trips_from_the_argument(self, before: str) -> None:
        text = before + " ping user@example.com"
        report = tors.scrub_pii_report(text, ["contact_email"], salt="")
        (span,) = report["spans"]
        assert text[span["start"] : span["end"]] == "user@example.com"
        assert report["text"] == tors.scrub_pii(text, ["contact_email"], salt="")
