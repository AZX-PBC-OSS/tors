"""PG DETAIL-line handling and URI userinfo credentials in log text.

Pinned by observable output: DETAIL lines deleted with a blank line left
behind across LF and CRLF framing; repr-escaped DETAIL runs consumed
through their closing quotes (including live CPython ExceptionGroup
rendering) with literal-backslash near-misses preserved; and userinfo
credentials masked across scheme/host/path/fragment shapes, full-form
and passwordless forms, and composite lane interactions, with identity
on non-matches.

Documented literal by literal:

- pg_detail_lines: real-newline DETAIL lines are deleted line-wise (the
  newline itself stays: a blank line is left behind, matching the source
  chain; CRLF's ``\\r`` is consumed with the line), ExceptionGroup gutters
  absorbed (``traceback.format_exception``'s ``| ``/``+ `` indentation, one
  layer per nesting level), and repr()-flattened ``\\nDETAIL:`` runs are
  consumed up to (not including) the escaped separator or the repr tail —
  a quote followed by the run of ``)``/``]`` closers ``repr()`` ends with
  (``')`` plain, ``')])`` inside an ExceptionGroup's list), preserving it.
  The lookahead's final bare ``$`` leg is fail-closed: an escaped DETAIL
  with no delimiter after it — no closing quote, or a quote with more text
  behind it — scrubs through end of line. A delimiter miss must delete more
  text, never less of the secret.
- uri_userinfo: ``scheme://user:password@host`` -> ``scheme://user:***@host``
  (empty username handled, password ends at the last ``@`` within the
  authority component, which ends at a hard terminator: ``/``, ``?``, ``#``,
  whitespace, or one of the unencoded framing characters ``" < > { } [ ]``;
  a log delimiter (``& ; , ' ( )``) also ends the authority before its first
  ``:``, which is what leaves a bare URL's following field intact;
  ``\\b`` word boundary before the scheme, including the
  Unicode cases where CPython's ``\\w`` and a naive Rust alphanumeric check
  disagree).
- uri_userinfo_full (opt-in): the same pass in its widest mode — the whole
  userinfo segment masks, ``scheme://***@host``, so passwordless
  ``scheme://token@host`` authorities mask too. Shares ONE pass with
  ``uri_userinfo`` (widest mode wins), and the escaped ``DETAIL:`` marker
  truncates the mask fail-closed only after a real userinfo candidate.
- uri_userinfo_passwordless (opt-in): a passwordless
  ``scheme://token@host`` authority masks its token (``scheme://***@host``)
  iff the userinfo-ending ``@`` sits past the authority start and no ``:``
  precedes it in the authority, so every ``user:password@host`` shape stays
  with ``uri_userinfo``. A canonical port glued to a ``key=`` field records
  the last ``@`` before that first colon as the userinfo end. Fused with
  ``uri_userinfo`` into one chain stage
  (independent scans, overlap union) when both are selected.
"""

from __future__ import annotations

import traceback

import pytest

from scrub_support import AWS_TOKEN, PG, URI_USER, URI_USER_FULL, URI_USER_PASSWORDLESS
from tors import LOG_RULES_ALL, LOG_RULES_DEFAULT, scrub_log_text


class TestPgDetailLines:
    def test_detail_line_is_deleted_and_a_blank_line_is_left(self) -> None:
        assert scrub_log_text("duplicate key\nDETAIL:  Key (id)=(9) exists.") == "duplicate key\n"

    def test_crlf_detail_line_consumes_the_carriage_return(self) -> None:
        assert (
            scrub_log_text("duplicate key\r\nDETAIL:  Key (id)=(9) exists.\r\nHINT: x")
            == "duplicate key\r\n\nHINT: x"
        )

    def test_leading_spaces_and_tabs_are_part_of_the_line(self) -> None:
        assert scrub_log_text("\t DETAIL: v\nnext") == "\nnext"

    def test_every_detail_line_goes_hint_and_context_stay(self) -> None:
        assert (
            scrub_log_text("boom\nDETAIL: one\nHINT: keep\nCONTEXT: keep2\nDETAIL: two\nend")
            == "boom\n\nHINT: keep\nCONTEXT: keep2\n\nend"
        )

    def test_near_miss_names_are_not_detail_lines(self) -> None:
        text = "  DETAILX: v\ndetail: v\nDETAIL v\nnext"
        assert scrub_log_text(text) is text

    def test_detail_line_at_end_of_text_without_a_newline(self) -> None:
        assert scrub_log_text("x\nDETAIL: tail") == "x\n"

    def test_the_whole_line_to_EOL_goes_not_just_the_word(self) -> None:
        assert scrub_log_text("pre\nDETAIL: v and everything to EOL\nHINT: h") == "pre\n\nHINT: h"

    def test_a_correlation_token_does_not_exempt_a_detail_line(self) -> None:
        assert scrub_log_text(f"pre\nDETAIL: {AWS_TOKEN}\nnext", PG) == "pre\n\nnext"

    def test_detail_line_at_start_of_text(self) -> None:
        assert scrub_log_text("DETAIL: x\ny") == "\ny"


class TestPgDetailEscaped:
    def test_repr_run_consumes_to_the_closing_quote_and_keeps_it(self) -> None:
        assert (
            scrub_log_text("PostgresError('msg\\nDETAIL:  Key (id)=(9) exists.')")
            == "PostgresError('msg')"
        )

    def test_escaped_crlf_boundary_is_consumed_too(self) -> None:
        assert scrub_log_text("PostgresError('msg\\r\\nDETAIL: secret')") == "PostgresError('msg')"

    def test_consecutive_escaped_runs_each_terminate_the_previous(self) -> None:
        assert scrub_log_text("E('a\\nDETAIL: one\\nDETAIL: two')") == "E('a')"

    def test_interior_quotes_are_skipped_not_stopped_at(self) -> None:
        # The lazy run only stops at a quote the closing alternative can
        # accept (quote + optional `)` + whitespace + end of line); the
        # quotes inside the DETAIL payload do not satisfy it.
        assert scrub_log_text("E('a\\nDETAIL: Key (x)=('val') exists.')") == "E('a')"

    def test_a_real_tab_prefix_is_consumed_but_a_literal_backslash_t_is_not(self) -> None:
        # `[ \t]*` matches real tab bytes; the two-character `\t` sequence a
        # repr writes is a backslash, which is not in the class.
        assert scrub_log_text("E('a\\n\tDETAIL: v')") == "E('a')"
        text = "E('a\\n\\tDETAIL: v')"
        assert scrub_log_text(text) is text

    def test_the_exception_group_gutters_are_absorbed(self) -> None:
        # One `| `/`+ ` layer per ExceptionGroup nesting level in
        # traceback.format_exception's rendering; a non-DETAIL header line
        # through the same gutters stays.
        assert scrub_log_text("    +   | DETAIL: row-848") == ""
        assert scrub_log_text("  | DETAIL: v\nnext") == "\nnext"
        assert scrub_log_text("||DETAIL: v") == ""
        assert scrub_log_text("  | ExceptionGroup: x\n") == "  | ExceptionGroup: x\n"

    def test_real_exception_group_traceback_scrubs_detail_lines(self) -> None:
        # Independent anchor against live CPython `traceback.format_exception`
        # rendering for nested `ExceptionGroup`s (both real-newline lines and
        # `repr()`-flattened summaries).
        inner = ExceptionGroup(
            "inner",
            [RuntimeError("duplicate key\nDETAIL:  Key (email)=(alice@example.com) exists.")],
        )
        outer = ExceptionGroup("outer", [inner])
        rendered = "".join(traceback.format_exception(outer))
        assert "DETAIL:" in rendered
        assert "alice@example.com" in rendered
        scrubbed = scrub_log_text(rendered)
        assert "DETAIL:" not in scrubbed
        assert "alice@example.com" not in scrubbed
        assert "duplicate key" in scrubbed
        # Also verify `repr(outer)` flattens and scrubs cleanly.
        flattened = repr(outer)
        assert "alice@example.com" in flattened
        scrubbed_repr = scrub_log_text(flattened)
        assert "alice@example.com" not in scrubbed_repr
        assert "DETAIL:" not in scrubbed_repr

    def test_no_terminator_is_fail_closed_through_end_of_line(self) -> None:
        # Fail-closed leg: a delimiter miss (no closing quote, no trailing
        # escaped newline) scrubs through end of line — a lookahead miss must
        # delete more text, never less of the secret.
        assert scrub_log_text("E('a\\nDETAIL: leaks") == "E('a"

    def test_real_newline_termination_is_fail_closed_too(self) -> None:
        # The other 0.7.0-pinned non-match, subsumed by the same leg: the
        # run scrubs to the line's end, the newline itself stays.
        assert scrub_log_text("E('a\\nDETAIL: leaks\nnext line") == "E('a\nnext line"

    def test_a_quote_not_at_end_of_line_is_not_a_terminator(self) -> None:
        # The run continues past a mid-line quote; with no closer-run at
        # EOL the fail-closed leg takes the line end.
        assert scrub_log_text("E('a\\nDETAIL: v')  tail") == "E('a"

    def test_the_nested_repr_closer_run_is_preserved(self) -> None:
        # `')])`: a quote plus the run of `)`/`]` closers an
        # ExceptionGroup's list rendering ends with — the run is kept, one
        # more `])` per nesting level.
        assert scrub_log_text("E('m\\nDETAIL: v')])") == "E('m')])"
        assert scrub_log_text("E('m\\nDETAIL: v')])')") == "E('m')"
        # A `]` before the quote is payload, consumed.
        assert scrub_log_text("E('m\\nDETAIL: v]')") == "E('m')"

    def test_trailing_whitespace_after_the_quote_still_terminates(self) -> None:
        assert scrub_log_text("E('a\\nDETAIL: v')  \nnext") == "E('a')  \nnext"

    def test_quote_paren_then_real_newline_terminates(self) -> None:
        # `$` is MULTILINE: the closing alternative also fires right before
        # a real newline, which is what a repr line embedded in a rendered
        # traceback looks like.
        assert scrub_log_text("E('a\\nDETAIL: v')\nnext") == "E('a')\nnext"

    def test_repr_line_embedded_in_a_rendered_traceback(self) -> None:
        assert (
            scrub_log_text(
                "Traceback (most recent call last):\nJobError('dup\\nDETAIL: K=(v)')\nafter"
            )
            == "Traceback (most recent call last):\nJobError('dup')\nafter"
        )


class TestUriUserinfo:
    def test_basic_mask(self) -> None:
        assert scrub_log_text("postgresql://worker:hunter2@db/prod") == (
            "postgresql://worker:***@db/prod"
        )

    def test_empty_username_is_a_real_shape(self) -> None:
        assert scrub_log_text("postgresql://:SECRET@host/db") == "postgresql://:***@host/db"

    def test_empty_password_is_not_a_mask(self) -> None:
        text = "postgresql://user:@host/db"
        assert scrub_log_text(text) is text

    def test_password_ends_at_the_last_at_in_authority(self) -> None:
        # RFC 3986 §3.2.1: split authority userinfo at the last `@` before
        # a hard terminator or EOF so passwords containing unencoded `@`
        # (including leading `@`) are redacted whole without crossing the
        # authority boundary.
        assert scrub_log_text("a://u:p@ss@h") == "a://u:***@h"
        assert (
            scrub_log_text("postgresql://user:p@ss@host/db")
            == "postgresql://user:***@host/db"
        )
        assert (
            scrub_log_text("postgresql://user:@hunter2@host/db")
            == "postgresql://user:***@host/db"
        )
        assert (
            scrub_log_text("postgresql://user:@@host/db")
            == "postgresql://user:***@host/db"
        )
        assert (
            scrub_log_text("postgresql://:@SECRET@host/db")
            == "postgresql://:***@host/db"
        )
        assert (
            scrub_log_text("postgresql://user:pass@host/path/alice@example.com")
            == "postgresql://user:***@host/path/alice@example.com"
        )
        assert (
            scrub_log_text("postgresql://user:pass@host?email=alice@example.com")
            == "postgresql://user:***@host?email=alice@example.com"
        )
        assert (
            scrub_log_text("postgresql://user:pass@host#section@2")
            == "postgresql://user:***@host#section@2"
        )

    def test_colons_inside_the_password_stay_inside_the_mask(self) -> None:
        assert scrub_log_text("a://u:p:q@h") == "a://u:***@h"
        assert scrub_log_text("postgresql://user:p@ss:word@host") == "postgresql://user:***@host"

    def test_email_shaped_usernames_and_near_misses(self) -> None:
        assert (
            scrub_log_text("postgresql://user@contoso.com:pass@host/db")
            == "postgresql://user@contoso.com:***@host/db"
        )
        assert (
            scrub_log_text("postgresql://user@tenant:p@ss@host/db")
            == "postgresql://user@tenant:***@host/db"
        )
        # Near-misses: an email-shaped user without a password (`user@host:port`)
        # or `:`/`@` inside a query/fragment must stay untouched.
        for text in (
            "https://user@example.com:443",
            "http://a?b:c@d",
            "http://a#b:c@d",
            "https://example.com?note=mailto:alice@example.com",
        ):
            assert scrub_log_text(text) is text, text

    def test_scheme_grammar_letters_digits_plus_dot_dash(self) -> None:
        assert scrub_log_text("DB+sql-x.9://u:pw@h") == "DB+sql-x.9://u:***@h"

    def test_uppercase_ip_port_shape_masks_too(self) -> None:
        assert scrub_log_text("http://u:p@192.168.1.1:8080/x") == "http://u:***@192.168.1.1:8080/x"

    def test_a_run_starting_with_a_digit_has_no_letter_start(self) -> None:
        text = "1st://u:pw@h"
        assert scrub_log_text(text) is text

    def test_a_run_starting_with_a_dash_masks_from_the_first_letter(self) -> None:
        # The `\b` sits between `-` and `s`, so the match (and the mask)
        # starts at the letter; the dash is not part of the scheme.
        assert scrub_log_text("-st://u:pw@h") == "-st://u:***@h"

    def test_a_word_char_before_the_scheme_kills_the_boundary(self) -> None:
        for text in ("0https://u:pw@h", "\u00e9https://u:pw@h", "_https://u:pw@h"):
            assert scrub_log_text(text) is text, text

    def test_a_mark_before_the_scheme_is_not_a_word_char_in_python(self) -> None:
        # U+093E (a Devanagari vowel sign) and U+24B6 (circled capital A)
        # are Other_Alphabetic: CPython's `\w` (L* / N* / _) excludes them,
        # so the boundary exists and the mask fires — the class of input
        # where a naive Rust `is_alphanumeric` boundary check would
        # silently under-redact (see src/char_class_impl.rs's demote table).
        for mark in ("\u093e", "\u24b6"):
            assert scrub_log_text(f"{mark}https://u:pw@h") == f"{mark}https://u:***@h"

    def test_username_cannot_contain_authority_terminators_or_whitespace(self) -> None:
        # `/`, `?`, and `#` end the authority before the `:` the mask needs;
        # U+00A0 and U+001C are `\s` for the chain (Python's `\s` includes the
        # four file-separator controls U+001C..U+001F, which Rust's
        # `is_whitespace` does not — both pinned here through the class).
        for text in (
            "a://u/v:pw@h",
            "http://a?b:c@d",
            "http://a#b:c@d",
            "a://u\u00a0v:pw@h",
            "a://u\x1cv:pw@h",
        ):
            assert scrub_log_text(text) is text, text

    def test_password_cannot_contain_whitespace(self) -> None:
        for text in ("a://u:p\x1cq@h", "a://u:p\u00a0q@h"):
            assert scrub_log_text(text) is text, text

    def test_authority_terminators_stop_before_a_later_at(self) -> None:
        # `/`, `?`, and `#` end the authority component per RFC 3986 §3.2, so
        # an `@` in a path, query, or fragment cannot anchor userinfo; a second
        # valid URI later in the text still masks cleanly.
        for text in ("a://u:p://q@h", "a://u:p/q@h", "a://u:p?q@h", "a://u:p#q@h"):
            assert scrub_log_text(text) is text, text
        assert scrub_log_text("a://u:p@h://u2:p2@h2") == "a://u:***@h://u2:***@h2"
        assert scrub_log_text("a://u:abc://u2:p2@h2") == "a://u:abc://u2:***@h2"

    def test_no_at_after_the_password_means_no_mask(self) -> None:
        text = "a://u:pw host"
        assert scrub_log_text(text) is text

    @pytest.mark.parametrize(
        "text",
        [
            # A bare URL followed by a query, semicolon, or comma field, a
            # timestamped log line, and the framed JSON and repr spellings all
            # keep the field's `@` for the contact-email pass. Without a `:`
            # before the delimiter there is no password to mask.
            "url=https://example.test&email=ada@example.test",
            "url=https://example.test;email=ada@example.test",
            "url=https://example.test,email=ada@example.test",
            "https://example.test&email=ada@example.test",
            "url=https://example.test&ts=10:00:00&email=ada@example.test",
            "url=https://example.test;ts=10:00:00;email=ada@example.test",
            '{"url":"https://example.test","email":"ada@example.test"}',
            '{"url":"https://example.test:8080","email":"ada@example.test"}',
            "{'url':'https://example.test','email':'ada@example.test'}",
            "https://token&x@host",
            "a://user&name:pass@host",
            "a://user;name:pass@host",
            "a://user,name:pass@host",
            "a://u(x:y@h",
        ],
    )
    def test_a_log_delimiter_before_the_first_colon_ends_the_authority(
        self, text: str
    ) -> None:
        assert scrub_log_text(text, URI_USER) is text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # The password scan stops only at a hard terminator, so every RFC
            # 3986 sub-delimiter and an unencoded `@` redact whole.
            ("postgres://user:p&ss;w=d@host", "postgres://user:***@host"),
            ("postgres://user:p@ss&word@host", "postgres://user:***@host"),
            (
                "postgresql://user@contoso.com:p&ss@host",
                "postgresql://user@contoso.com:***@host",
            ),
            ("postgres://user:p'q,r(s)t@host", "postgres://user:***@host"),
            ("http://u:p@[::1]:8080/x", "http://u:***@[::1]:8080/x"),
            ("http://u:p@[::1]:8080&x=1", "http://u:***@[::1]:8080&x=1"),
        ],
    )
    def test_a_password_keeps_every_sub_delimiter_whole(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, URI_USER) == expected

    def test_an_ipv6_host_is_not_mistaken_for_userinfo(self) -> None:
        # Without an `@` the authority carries no credential, so the escaped
        # DETAIL run is all that fires and the bracketed host survives.
        detail = "https://[::1]:8080\\nDETAIL:x"
        assert scrub_log_text(detail) == "https://[::1]:8080"

    @pytest.mark.parametrize("field", ["&", ";", ","])
    @pytest.mark.parametrize(
        "origin",
        [
            "https://example.test:8080",
            "https://127.0.0.1:8080",
            "https://localhost:8080",
            "https://pg_primary:5432",
        ],
    )
    def test_a_ported_origin_stops_at_a_glued_log_field(
        self, origin: str, field: str
    ) -> None:
        # A canonical port followed immediately by `&`, `;`, or `,` and a
        # `key=` field is a URL with a glued log field, not a password: every
        # userinfo mode leaves the field's `@` for the contact-email pass.
        text = f"url={origin}{field}email=ada@example.test"
        for rules in (
            URI_USER,
            URI_USER_FULL,
            URI_USER_PASSWORDLESS,
            URI_USER + URI_USER_PASSWORDLESS,
        ):
            assert scrub_log_text(text, rules) is text, text
        assert scrub_log_text(text) is text, text
        assert scrub_log_text(text, LOG_RULES_ALL) is text, text

    def test_each_ported_origin_in_one_log_line_stops_at_its_own_field(self) -> None:
        text = (
            "first=https://one.test:8080&email=ada@example.test "
            "second=https://token@two.test:443;email=bob@example.test "
            "third=https://three.test:65535,email=carol@example.test"
        )
        assert scrub_log_text(text, URI_USER) is text
        for rules in (URI_USER_FULL, URI_USER_PASSWORDLESS):
            expected = text.replace("https://token@two.test", "https://***@two.test")
            assert scrub_log_text(text, rules) == expected

    @pytest.mark.parametrize("field", ["'", "(", ")"])
    def test_other_log_delimiters_after_a_port_keep_the_whole_mask(
        self, field: str
    ) -> None:
        # The post-port exception is deliberately narrower than the pre-colon
        # delimiter set. Treating a quote or parenthesis as the boundary here
        # would leave this port-shaped password and glued field unmasked.
        text = f"https://user:8080{field}key=value@host"
        assert scrub_log_text(text, URI_USER) == "https://user:***@host"
        assert scrub_log_text(text, URI_USER_FULL) == "https://***@host"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "url=https://exämple.test:8080&email=ada@example.test",
                "url=https://exämple.test:***@example.test",
            ),
            (
                "url=https://example.test:80٣&email=ada@example.test",
                "url=https://example.test:***@example.test",
            ),
            (
                "url=https://example.test:8080&emai٣l=ada@example.test",
                "url=https://example.test:***@example.test",
            ),
        ],
        ids=["non-ascii-host", "non-ascii-port", "non-ascii-key"],
    )
    def test_non_ascii_boundary_components_keep_the_whole_mask(
        self, text: str, expected: str
    ) -> None:
        # The grammar is ASCII-only even though Python's Unicode-aware character
        # predicates would accept these lookalikes.
        assert scrub_log_text(text, URI_USER) == expected
        assert scrub_log_text(text, URI_USER_FULL) == "url=https://***@example.test"

    @pytest.mark.parametrize(
        "text",
        [
            "url=https://example.test:8080&ts=10:00:00&email=ada@example.test",
            "url=https://example.test:8080&a=&email=ada@example.test",
            "url=https://example.test:8080&op==1&email=ada@example.test",
            "url=https://example.test:8080&_x=1&email=ada@example.test",
            "url=https://example.test:8080&a.b-c_d=1&email=ada@example.test",
        ],
    )
    def test_a_ported_origin_accepts_the_whole_key_context(self, text: str) -> None:
        # A timestamped middle field, an empty value, a doubled `=`, and every
        # accepted key character still read as a glued `key=` field.
        for rules in (
            URI_USER,
            URI_USER_FULL,
            URI_USER_PASSWORDLESS,
            URI_USER + URI_USER_PASSWORDLESS,
        ):
            assert scrub_log_text(text, rules) is text, text
        assert scrub_log_text(text) is text, text
        assert scrub_log_text(text, LOG_RULES_ALL) is text, text

    @pytest.mark.parametrize("port", ["1", "80", "443", "5432", "65535"])
    def test_a_canonical_port_is_part_of_the_glued_field_boundary(
        self, port: str
    ) -> None:
        text = f"url=https://example.test:{port}&email=ada@example.test"
        for rules in (URI_USER, URI_USER_FULL, URI_USER_PASSWORDLESS):
            assert scrub_log_text(text, rules) is text, text

    @pytest.mark.parametrize(
        "port", ["0", "00", "007", "08080", "65536", "99999", "100000"]
    )
    def test_a_password_shaped_port_keeps_the_whole_mask(self, port: str) -> None:
        # Zero, leading zeros, an out-of-range value, and a too-long run are
        # password bytes, not a canonical port, so the fail-closed mask stays.
        text = f"url=https://example.test:{port}&email=ada@example.test"
        expected = "url=https://example.test:***@example.test"
        assert scrub_log_text(text, URI_USER) == expected
        assert scrub_log_text(text, URI_USER_FULL) == "url=https://***@example.test"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "url=https://:8080&email=ada@example.test",
                "url=https://:***@example.test",
            ),
            (
                "url=https://user@:8080&email=ada@example.test",
                "url=https://user@:***@example.test",
            ),
            (
                "url=https://.:8080&email=ada@example.test",
                "url=https://.:***@example.test",
            ),
            (
                "url=https://-:8080&email=ada@example.test",
                "url=https://-:***@example.test",
            ),
            (
                "url=https://user+tag:8080&email=ada@example.test",
                "url=https://user+tag:***@example.test",
            ),
            (
                "url=https://a$b:8080&email=ada@example.test",
                "url=https://a$b:***@example.test",
            ),
            (
                "url=https://example.test:8080&=ada@example.test",
                "url=https://example.test:***@example.test",
            ),
            (
                "url=https://example.test:8080&1=2@host",
                "url=https://example.test:***@host",
            ),
            (
                "url=https://example.test:8080&ada@example.test",
                "url=https://example.test:***@example.test",
            ),
            ("https://user:8080@host", "https://user:***@host"),
        ],
        ids=[
            "empty-host",
            "empty-host-after-at",
            "dot-only-host",
            "dash-only-host",
            "plus-in-host",
            "dollar-in-host",
            "empty-key",
            "digit-led-key",
            "key-without-eq",
            "immediate-numeric-password",
        ],
    )
    def test_a_near_miss_keeps_the_fail_closed_whole_mask(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, URI_USER) == expected

    def test_a_ported_passworded_dsn_keeps_the_fail_closed_mask(self) -> None:
        # A ported passworded DSN matches the portless shape's outcome, so no
        # partial password is left behind.
        ported = "dsn=postgres://user:pass@db.internal:5432&email=ada@example.test"
        portless = "dsn=postgres://user:pass@db.internal&email=ada@example.test"
        want = "dsn=postgres://user:***@example.test"
        for text in (ported, portless):
            assert scrub_log_text(text, URI_USER) == want, text
        assert scrub_log_text(ported, URI_USER_FULL) == "dsn=postgres://***@example.test"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("https://u:p@ss:8080&k=v@host", "https://u:***@host"),
            ("https://user:p@S3CRET:8080&k=v@host", "https://user:***@host"),
        ],
    )
    def test_a_password_carrying_at_stays_whole_masked(
        self, text: str, expected: str
    ) -> None:
        # The authority's first colon is followed by a letter, so the
        # canonical-port rule never arms and the password masks whole.
        assert scrub_log_text(text, URI_USER) == expected

    def test_a_port_shaped_password_reads_as_a_bare_origin(self) -> None:
        # Disclosed ambiguity: a password that is exactly a canonical port
        # followed by `&` and a `key=` is lexically a bare origin.
        text = "https://user:8080&email=ada@example.test"
        for rules in (URI_USER, URI_USER_FULL, URI_USER_PASSWORDLESS, LOG_RULES_ALL):
            assert scrub_log_text(text, rules) is text, text
        encoded = "https://user:8080%26email=ada@example.test"
        want = "https://user:***@example.test"
        assert scrub_log_text(encoded, URI_USER) == want

    def test_an_email_shaped_username_before_a_port_is_read_as_a_token(self) -> None:
        # Disclosed ambiguity: the username is lexically a passwordless token,
        # so the password-only lane spares it and the wider lanes mask it.
        text = "https://user@contoso.com:8080&email=ada@example.test"
        assert scrub_log_text(text, URI_USER) is text
        masked = "https://***@contoso.com:8080&email=ada@example.test"
        for rules in (URI_USER_FULL, URI_USER_PASSWORDLESS, LOG_RULES_ALL):
            assert scrub_log_text(text, rules) == masked, text
        encoded = "https://user@contoso.com:8080%26email=ada@example.test"
        assert scrub_log_text(encoded, URI_USER_FULL) == "https://***@example.test"

    def test_escaped_detail_precedes_the_ported_origin_boundary(self) -> None:
        text = r"https://token@host:8080&email=ada@example.test\nDETAIL:x"
        for rules, expected in (
            (URI_USER, r"https://token@host:***\nDETAIL:x"),
            (URI_USER_FULL, r"https://***\nDETAIL:x"),
        ):
            assert scrub_log_text(text, rules) == expected

    def test_a_compact_ported_repr_still_fails_toward_masking_whole(self) -> None:
        # Retained disclosure: the compact single-quoted repr's `'` is a log
        # delimiter only before the first `:`, and the post-port delimiter set
        # is strictly `&`, `;`, and `,`, so the boundary does not arm and the
        # tail masks whole rather than leaving a partial password.
        text = "{'url':'https://example.test:8080','email':'ada@example.test'}"
        expected = "{'url':'https://example.test:***@example.test'}"
        assert scrub_log_text(text, URI_USER) == expected
        assert scrub_log_text(text, URI_USER_FULL) == "{'url':'https://***@example.test'}"

    def test_an_unencoded_framing_character_in_a_password_needs_encoding(
        self,
    ) -> None:
        # The Tier 1 framing characters are RFC 3986-illegal inside userinfo, so
        # the boundary that keeps an IPv6 host from reading as userinfo has two
        # visible outcomes: before any `@` (including a JSON-escaped quote) the
        # password stays unmasked; after an earlier `@` only the prefix before
        # that `@` masks. Percent-encoding the character restores full masking.
        for text in (
            "postgres://user:p[a]ss@host",
            "postgres://user:p{a}ss@host",
            'postgres://user:p"q@host',
            "postgres://user:p<q>ss@host",
            r'{"dsn":"postgres://svc:Xk9\"m2@db.internal/prod"}',
        ):
            assert scrub_log_text(text, URI_USER) is text, text
            assert scrub_log_text(text, URI_USER_FULL) is text, text
        partial = "postgres://svc:Xk9@m2[Qz@db.internal/prod"
        assert (
            scrub_log_text(partial, URI_USER)
            == "postgres://svc:***@m2[Qz@db.internal/prod"
        )
        assert (
            scrub_log_text(partial, URI_USER_FULL)
            == "postgres://***@m2[Qz@db.internal/prod"
        )
        assert (
            scrub_log_text("postgres://user:p%5Ba%5Dss@host", URI_USER)
            == "postgres://user:***@host"
        )

    def test_a_password_that_is_one_correlation_token_is_preserved(self) -> None:
        text = f"https://u:{AWS_TOKEN}@h"
        assert scrub_log_text(text, URI_USER) is text
        # A composite userinfo is never exempt: the username is material too.
        composite = f"https://u:real{AWS_TOKEN}@h"
        assert scrub_log_text(composite, URI_USER) == "https://u:***@h"


class TestUriUserinfoFull:
    """The opt-in widest mode: the whole userinfo segment masks, so a
    passwordless ``scheme://token@host`` authority masks too, while,
    without an escaped ``DETAIL:`` marker, a ``host:port`` authority (no
    ``@``), empty and colon-only userinfo, and ``@`` outside the authority
    stay untouched."""

    def test_every_userinfo_shape_masks_whole(self) -> None:
        for text, expected in (
            ("https://token@host", "https://***@host"),
            ("postgres://user:pass@host", "postgres://***@host"),
            ("https://user:@host", "https://***@host"),
            ("https://:pass@host", "https://***@host"),
            # The last `@` in the authority ends the userinfo (RFC 3986
            # §3.2.1), so an unencoded `@` inside a password masks whole.
            ("https://user@contoso.com:p@ss@host", "https://***@host"),
            ("postgresql://worker:hunter2@db/prod", "postgresql://***@db/prod"),
            ("http://u:p@192.168.1.1:8080/x", "http://***@192.168.1.1:8080/x"),
        ):
            assert scrub_log_text(text, URI_USER_FULL) == expected, text
            assert scrub_log_text(expected, URI_USER_FULL) == expected, text

    def test_authorities_without_userinfo_bytes_stay_untouched(self) -> None:
        # Empty and colon-only userinfo carry no credential bytes; no `@` in
        # the authority means a host (`host:port` included), never userinfo;
        # and an `@` in a path, query, or fragment is not authority text.
        for text in (
            "https://@host",
            "https://:@host",
            "https://example.com",
            "https://example.com:8080/api",
            "url=https://example.test:8080&email=ada@example.test",
            "url=https://example.test:8080;email=ada@example.test",
            "url=https://example.test:8080,email=ada@example.test",
            "https://example.test:8080&key=1@h",
            "mailto:a@b",
            "https://host/path/alice@example.com",
            "https://host?email=alice@example.com",
            "https://host#section@2",
            "a://u:pw host",
            "plain text",
        ):
            assert scrub_log_text(text, URI_USER_FULL) is text, text

    def test_authority_inline_escaped_detail_fails_closed(self) -> None:
        # The marker is never an independent match anchor: it truncates the
        # mask only after a real candidate, and the mask then runs THROUGH it
        # (fail-closed: text after an `@` may be a password tail).
        for text, expected in (
            (
                "postgres://user:secret\\nDETAIL:connection refused",
                "postgres://***\\nDETAIL:connection refused",
            ),
            ("https://u:p@ss\\nDETAIL:x@h", "https://***\\nDETAIL:x@h"),
            ("https://token@h\\nDETAIL:x@h", "https://***\\nDETAIL:x@h"),
            ("https://:pass\\r\\nDETAIL:x", "https://***\\r\\nDETAIL:x"),
            (
                "https://u:p\\n    +   | DETAIL:x",
                "https://***\\n    +   | DETAIL:x",
            ),
        ):
            assert scrub_log_text(text, URI_USER_FULL) == expected, text
            assert scrub_log_text(expected, URI_USER_FULL) == expected, text
        # No candidate before the marker: a host, an empty userinfo, and an
        # empty username plus password are not credentials, so the marker
        # cannot create a mask out of them.
        for text in (
            "https://example.com\\nDETAIL:x",
            "https://@host\\nDETAIL:x",
            "https://:\\nDETAIL:x",
            "https://::\\nDETAIL:x",
            "https://:@host\\nDETAIL:x",
            "https://example.com:8080/api\\nDETAIL:x",
        ):
            assert scrub_log_text(text, URI_USER_FULL) is text, text

    def test_selecting_both_userinfo_rules_runs_the_widest_mode_once(self) -> None:
        text = "https://token@h postgres://u:pw@db/x"
        widest = "https://***@h postgres://***@db/x"
        assert scrub_log_text(text, URI_USER_FULL) == widest
        assert scrub_log_text(text, URI_USER + URI_USER_FULL) == widest
        assert scrub_log_text(text, URI_USER_FULL + URI_USER) == widest
        assert scrub_log_text(text, ["uri_userinfo_full", "uri_userinfo"]) == widest
        # ...and the password-only rule alone keeps its own narrower output.
        assert scrub_log_text(text, URI_USER) == "https://token@h postgres://u:***@db/x"

    def test_the_rule_is_opt_in(self) -> None:
        text = "https://token@host"
        assert scrub_log_text(text) is text
        assert scrub_log_text(text, URI_USER) is text
        assert scrub_log_text(text, LOG_RULES_ALL) == "https://***@host"
        assert scrub_log_text(text, ["uri_userinfo_full"]) == "https://***@host"
        assert "uri_userinfo_full" not in LOG_RULES_DEFAULT
        assert "uri_userinfo_full" in LOG_RULES_ALL

    def test_the_detail_rule_still_drops_the_marker_the_full_mask_kept(self) -> None:
        assert (
            scrub_log_text("postgres://user:secret\\nDETAIL:x@h')", ["uri_userinfo_full"])
            == "postgres://***\\nDETAIL:x@h')"
        )
        assert (
            scrub_log_text(
                "postgres://user:secret\\nDETAIL:x@h')",
                ["uri_userinfo_full", "pg_detail_lines"],
            )
            == "postgres://***')"
        )

    def test_the_scheme_grammar_is_required_and_adversarial_shapes_mask(self) -> None:
        for text in ("1st://u:pw@h", "0https://u:pw@h", "_https://u:pw@h"):
            assert scrub_log_text(text, URI_USER_FULL) is text, text
        assert scrub_log_text("\u093ehttps://u:pw@h", URI_USER_FULL) == (
            "\u093ehttps://***@h"
        )
        # An `@` flood inside one authority and many failing anchors sharing one
        # tail (linear because each authority scan tiles at the next `/`) settle
        # to the right value in one call; the wall-clock linearity contract is
        # the parity suite's timing lane, not a unit assertion.
        flood = "postgresql://" + "@" * 4_000 + "host/db"
        assert scrub_log_text(flood, URI_USER_FULL) == "postgresql://***@host/db"
        fail_chain = "a://u:" * 2_000 + "p" * 20_000
        assert scrub_log_text(fail_chain, URI_USER_FULL) is fail_chain

    @pytest.mark.parametrize(
        "text",
        [
            # A bare origin followed by a log field keeps the field's `@`.
            "url=https://example.test&email=ada@example.test",
            "url=https://example.test;email=ada@example.test",
            "url=https://example.test,email=ada@example.test",
            "https://example.test&email=ada@example.test",
            "url=https://example.test&ts=10:00:00&email=ada@example.test",
            "url=https://example.test;ts=10:00:00;email=ada@example.test",
            '{"url":"https://example.test","email":"ada@example.test"}',
            '{"url":"https://example.test:8080","email":"ada@example.test"}',
            "{'url':'https://example.test','email':'ada@example.test'}",
            "https://[::1]:8080\\nDETAIL:x",
            "https://token&x@host",
        ],
    )
    def test_a_log_delimiter_before_the_first_colon_stops_the_authority(
        self, text: str
    ) -> None:
        assert scrub_log_text(text, URI_USER_FULL) is text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("postgres://user:p&ss;w=d@host", "postgres://***@host"),
            ("postgres://user:p@ss&word@host", "postgres://***@host"),
            (
                "https://token@host&email=ada@example.test",
                "https://***@host&email=ada@example.test",
            ),
            (
                "https://token@host;email=ada@example.test",
                "https://***@host;email=ada@example.test",
            ),
            (
                "https://token@host:8080&email=ada@example.test",
                "https://***@host:8080&email=ada@example.test",
            ),
            (
                "https://token@host:8080;email=ada@example.test",
                "https://***@host:8080;email=ada@example.test",
            ),
            (
                "https://token@host:8080,email=ada@example.test",
                "https://***@host:8080,email=ada@example.test",
            ),
            (
                "https://user@contoso.com:8080&email=ada@example.test",
                "https://***@contoso.com:8080&email=ada@example.test",
            ),
            ("http://u:p@[::1]:8080/x", "http://***@[::1]:8080/x"),
        ],
    )
    def test_the_whole_userinfo_masks_before_a_log_field(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, URI_USER_FULL) == expected
        assert scrub_log_text(expected, URI_USER_FULL) == expected

    def test_a_whole_userinfo_that_is_one_correlation_token_is_preserved(self) -> None:
        text = f"https://{AWS_TOKEN}@h"
        assert scrub_log_text(text, URI_USER_FULL) is text
        # The composite `user:<token>` form is never exempt: the username is
        # material too, so the widest mode still masks it whole.
        for composite, expected in [
            (f"https://u:{AWS_TOKEN}@h", "https://***@h"),
            (f"https://u:{AWS_TOKEN}@h/x", "https://***@h/x"),
        ]:
            assert scrub_log_text(composite, URI_USER_FULL) == expected, composite


class TestUriUserinfoPasswordless:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("https://token@host", "https://***@host"),
            (
                "postgres://worker@db.internal:5432/prod",
                "postgres://***@db.internal:5432/prod",
            ),
            # A bare authority token is a credential wherever it sits in the
            # URL: the authority, then the path and query, stay verbatim.
            ("https://token@h/path?x=1#f", "https://***@h/path?x=1#f"),
            ("https://token@", "https://***@"),
        ],
    )
    def test_a_passwordless_authority_token_masks(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) == expected

    @pytest.mark.parametrize(
        "text",
        [
            # A colon before the userinfo-ending `@` belongs to the password rule.
            "https://user:pass@host",
            "https://u:p@ss@host",
            "https://user@contoso.com:pass@host",
            "https://:@host",
            # No userinfo byte at all, and a host:port authority is not
            # passwordless userinfo.
            "https://@host",
            "https://example.com:8080/api",
            # No `://` authority.
            "mailto:a@b",
        ],
    )
    def test_passworded_and_empty_authorities_are_spared(self, text: str) -> None:
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) is text

    def test_the_rule_is_opt_in(self) -> None:
        text = "https://token@host"
        assert scrub_log_text(text) is text
        assert scrub_log_text(text, URI_USER) is text
        assert scrub_log_text(text, URI_USER_FULL) == "https://***@host"
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) == "https://***@host"
        assert scrub_log_text(text, LOG_RULES_ALL) == "https://***@host"
        assert "uri_userinfo_passwordless" not in LOG_RULES_DEFAULT
        assert "uri_userinfo_passwordless" in LOG_RULES_ALL

    def test_an_escaped_detail_marker_truncates_a_passwordless_authority(self) -> None:
        text = "https://token@h\\nDETAIL:x@h"
        expected = "https://***\\nDETAIL:x@h"
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) == expected
        assert scrub_log_text(text, URI_USER_PASSWORDLESS + PG) == "https://***"
        # Without an authority `@` before the marker, a password-shaped
        # authority is not an independent passwordless match.
        passworded = "https://user:pass\\nDETAIL:x@h"
        assert scrub_log_text(passworded, URI_USER_PASSWORDLESS) is passworded

    def test_the_fused_pass_masks_a_password_and_a_token_in_one_call(self) -> None:
        text = "https://token@h postgres://u:pw@h and token@host"
        fused = URI_USER + URI_USER_PASSWORDLESS
        assert scrub_log_text(text, fused) == (
            "https://***@h postgres://u:***@h and token@host"
        )
        # Widest mode wins, so the full lane subsumes both siblings.
        assert scrub_log_text(text, [*fused, "uri_userinfo_full"]) == (
            "https://***@h postgres://***@h and token@host"
        )

    def test_a_log_field_after_the_token_is_not_swallowed(self) -> None:
        text = "https://token@host&email=ada@example.test"
        expected = "https://***@host&email=ada@example.test"
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) == expected
        bare = "https://example.test&email=ada@example.test"
        assert scrub_log_text(bare, URI_USER_PASSWORDLESS) is bare

    @pytest.mark.parametrize("field", ["&", ";", ","])
    def test_a_ported_authority_masks_its_token_and_spares_the_log_field(
        self, field: str
    ) -> None:
        # The port used to make the field's later `@` the last `@` in the
        # authority, so this lane skipped and the token leaked.
        text = f"https://token@host:8080{field}email=ada@example.test"
        expected = f"https://***@host:8080{field}email=ada@example.test"
        fused = URI_USER + URI_USER_PASSWORDLESS
        for rules in (URI_USER_PASSWORDLESS, fused):
            assert scrub_log_text(text, rules) == expected
            assert scrub_log_text(expected, rules) == expected

    def test_a_token_that_is_one_correlation_token_is_preserved(self) -> None:
        text = f"https://{AWS_TOKEN}@h"
        assert scrub_log_text(text, URI_USER_PASSWORDLESS) is text
