"""URI query credential pairs, libpq conninfo keyword/value strings,
and the conninfo pass edge cases in log text.

Pinned by observable output: all four keyword spellings masked with names
preserved across orderings, quoting, lookbehind composition, extended
key sets, bare-name lanes, unicode near-misses, and the conninfo pass
edge cases (near-miss names, the value grammar's swallow seam, bit
algebra, and the identity discipline).

Documented literal by literal:

- uri_query_creds / uri_query_creds_extended / uri_query_creds_bare /
  libpq_conninfo_creds: the
  shared and extended credential connection
  parameters, ONE pass under four names (the anchor grammars and key sets
  of the live
  chain's single combined regex): ``[?&]name=value``, the libpq keyword
  form ``name[ \\t]*=[ \\t]*value`` (a non-``[A-Za-z0-9_]`` char, or text
  start, before the name), and, under the opt-in ``uri_query_creds_bare``
  name, the extended key set at byte 0 too. Names are the six shared
  credential parameters
  (``aws_secret_access_key``/``password``/``passphrase``/``passwd``/``pwd``/
  ``sslpassword``) matched
  CASE-INSENSITIVELY (0.7.0 matched exact lowercase and shipped every other
  casing's value verbatim); the value is a libpq single-quoted string
  (spaces, ``\\'``/``\\\\`` escapes, SQL's ``''`` doubling), a
  double-quoted string, or an unquoted token to whitespace/``&``
  — deliberately NOT stopping at ``@`` (0.7.0 did, leaving the tail of a
  password that legally carries one riding after the ``***``). Selecting
  any of the names (``rules=None`` included) runs the combined pass once,
  never two sequential substitutions.
"""

from __future__ import annotations

import pytest

from scrub_support import (
    AWS_TOKEN,
    EXTENDED_RULE_NAMES,
    LIBPQ,
    SLACK_TOKEN,
    URI_QUERY,
    URI_QUERY_BARE,
)
from tors import LOG_RULES_ALL, LOG_RULES_DEFAULT, scrub_log_text


class TestUriQueryCreds:
    def test_all_four_names_are_masked_name_preserved(self) -> None:
        assert scrub_log_text("?password=x&passphrase=y&passwd=z&pwd=w") == (
            "?password=***&passphrase=***&passwd=***&pwd=***"
        )

    def test_names_are_case_insensitive(self) -> None:
        # libpq parameter names are case-insensitive and operators' DSNs
        # echo back whatever casing was written.
        assert scrub_log_text("?Password=x&PASSWORD=y&passwords=z&passw=w") == (
            "?Password=***&PASSWORD=***&passwords=z&passw=w"
        )

    def test_sslpassword_is_a_credential_name(self) -> None:
        # Client-TLS key passphrases are part of the credential name set.
        assert scrub_log_text("postgresql://h/db?sslpassword=p") == (
            "postgresql://h/db?sslpassword=***"
        )

    def test_value_runs_to_whitespace_or_ampersand_at_rides_along(self) -> None:
        # The value class does not stop at `@` — a password may legally
        # carry one, so it runs to whitespace or `&`.
        assert scrub_log_text("?password=a b?pwd=c@d&passwd=e") == (
            "?password=*** b?pwd=***&passwd=***"
        )
        assert scrub_log_text("?password=a@b") == "?password=***"
        assert scrub_log_text("?password=a@b@c&x=1") == "?password=***&x=1"

    def test_value_may_contain_equals_and_question_marks(self) -> None:
        assert scrub_log_text("?password=a=b?c") == "?password=***"

    def test_empty_value_is_not_a_mask(self) -> None:
        for text in ("?password=&x=1", "?pwd="):
            assert scrub_log_text(text) is text, text

    def test_no_scheme_is_demanded_bare_host_query(self) -> None:
        assert scrub_log_text("host/db?password=x") == "host/db?password=***"

    def test_value_stops_at_python_whitespace_not_rust_whitespace(self) -> None:
        # U+001C is `\s` for the chain (the file-separator divergence
        # pinned above); U+00A0 is whitespace under both.
        assert scrub_log_text("?password=a\x1cb") == "?password=***\x1cb"
        assert scrub_log_text("?password=a\u00a0b") == "?password=***\u00a0b"

    def test_a_delimiter_inside_a_value_is_swallowed_with_it(self) -> None:
        # Greedy value: the second `?pwd=` is inside the first value, so it
        # is masked as part of it, never rescanned (the no-cascade rule).
        assert scrub_log_text("a?password=1?pwd=2") == "a?password=***"


class TestLibpqConninfoCreds:
    """The libpq keyword/value conninfo
    anchor grammar of the shared conninfo pass."""

    def test_the_keyword_form_needs_neither_scheme_nor_query_delimiter(self) -> None:
        assert scrub_log_text("host=h password=p") == "host=h password=***"
        assert scrub_log_text("password=p") == "password=***"

    def test_a_longer_word_tail_is_not_an_anchor(self) -> None:
        # The lookbehind: `cpwd=` is not `pwd=`, `apassword=` not
        # `password=`, `_password=` not `password=`.
        for text in ("cpwd=x pwd=y", "apassword=x", "_password=x", "1password=x"):
            if text == "cpwd=x pwd=y":
                assert scrub_log_text(text) == "cpwd=x pwd=***"
            else:
                assert scrub_log_text(text) is text, text

    def test_the_lookbehind_class_is_ascii_so_a_unicode_letter_anchors(self) -> None:
        # The live chain spells the class `[A-Za-z0-9_]` explicitly — a
        # Unicode letter is not in it, so `épassword=x` masks (where the
        # userinfo rule's Unicode `\w` boundary check would disagree).
        assert scrub_log_text("épassword=x") == "épassword=***"

    def test_single_quoted_values_carry_spaces_and_escapes(self) -> None:
        assert scrub_log_text("host=db PASSWORD='hun ter2'") == "host=db PASSWORD=***"
        assert scrub_log_text("host='db host' password='p w' user=u") == (
            "host='db host' password=*** user=u"
        )
        assert scrub_log_text("?password='a\\'b'&x=1") == "?password=***&x=1"
        assert scrub_log_text("?password='a\\\\'&x=1") == "?password=***&x=1"
        assert scrub_log_text("password='a\\'\\'' x") == "password=*** x"

    def test_an_unterminated_quote_falls_back_to_the_token_leg(self) -> None:
        # The quoted leg fails (no closing quote); the unquoted token —
        # which keeps the leading quote — takes the same start.
        assert scrub_log_text("?password='unterminated") == "?password=***"
        assert scrub_log_text("?password='unterminated &password=x") == (
            "?password=*** &password=***"
        )

    def test_a_real_newline_inside_the_quotes_rides_along(self) -> None:
        # The chain's quoted class `[^'\\]` accepts a real newline; only a
        # backslash's follower may not be one.
        assert scrub_log_text("?password='multi\nline real-nl'&x=1") == "?password=***&x=1"

    def test_a_question_mark_before_a_name_is_also_a_keyword_anchor(self) -> None:
        # `?` is a non-`[A-Za-z0-9_]` char: the libpq-only grammar masks
        # it too, which is why the two names must share ONE pass — the
        # combined leftmost scan, never two sequential substitutions.
        assert scrub_log_text("host=h password=p ?password=q", LIBPQ) == (
            "host=h password=*** ?password=***"
        )
        assert scrub_log_text("host=h password=p ?password=q", URI_QUERY) == (
            "host=h password=p ?password=***"
        )

    def test_aws_secret_access_key_masks_in_env_ini_logfmt_and_query_forms(self) -> None:
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        for text, rules, expected in [
            (
                f"AWS_SECRET_ACCESS_KEY={secret}",
                LIBPQ,
                "AWS_SECRET_ACCESS_KEY=***",
            ),
            (
                f"export AWS_SECRET_ACCESS_KEY={secret}+a=",
                None,
                "export AWS_SECRET_ACCESS_KEY=***",
            ),
            (
                f'aws_secret_access_key = "{secret}"',
                LIBPQ,
                "aws_secret_access_key = ***",
            ),
            (
                f"aws_secret_access_key='{secret}'",
                LIBPQ,
                "aws_secret_access_key=***",
            ),
            (
                f"?aws_secret_access_key={secret}&ok=1",
                URI_QUERY,
                "?aws_secret_access_key=***&ok=1",
            ),
            (
                f"env AWS_SECRET_ACCESS_KEY={secret}+x/y= region=us-east-1",
                None,
                "env AWS_SECRET_ACCESS_KEY=*** region=us-east-1",
            ),
        ]:
            assert scrub_log_text(text, rules) == expected, text
        for untouched in (
            f"xaws_secret_access_key={secret}",
            f"_aws_secret_access_key={secret}",
            '{"aws_secret_access_key": "secret123"}',
            "aws_secret_access_key: secret123",
        ):
            for rules in (URI_QUERY, LIBPQ, None):
                assert scrub_log_text(untouched, rules) is untouched, (rules, untouched)

    def test_the_two_names_run_one_combined_pass(self) -> None:
        text = "host=h password=p ?password=q"
        both = scrub_log_text(text, ["uri_query_creds", "libpq_conninfo_creds"])
        assert both == scrub_log_text(text) == "host=h password=*** ?password=***"


class TestUriQueryCredsExtended:
    """The fifth named rule: the SAME ``[?&]`` URI-query anchor over the
    EXTENDED credential-key set — the shared six plus the ops-standard
    query-parameter names the adoption verdict flagged (``sig=``,
    ``api_key=``, ``sas_token=``). The set's sources are the published
    scanner lists, transcribed and closed (ESLint
    ``no-credentials-in-query-params`` (eslint-plugin-browser-security)'s
    default sensitive terms, detect-secrets' AWS secret-keyword list,
    Azure's own SAS query
    grammar ``?sv=...&sig=...``; the problem class is CWE-598 — query
    strings land in access logs, proxy logs, browser history, and the
    ``Referer`` header). A NEW NAME, not an ``extra_keys=`` parameter:
    the design charter closes the choice (new scrubs arrive as new named
    rules with their own pinned contracts, never as parameters — a
    pinned contract a caller can widen is not pinned).

    Byte-identity discipline: the shared six's vectors are unchanged
    under every lane, including the default chain (the superset lane
    only ADDS names)."""

    EXTENDED_NAMES = EXTENDED_RULE_NAMES

    def test_every_extended_name_is_masked_name_preserved(self) -> None:
        for name in self.EXTENDED_NAMES:
            assert scrub_log_text(f"?{name}=v&x=1", ["uri_query_creds_extended"]) == (
                f"?{name}=***&x=1"
            ), name

    def test_the_shared_six_ride_along_superset_lane(self) -> None:
        for name in (
            "aws_secret_access_key",
            "password",
            "passphrase",
            "passwd",
            "pwd",
            "sslpassword",
        ):
            assert scrub_log_text(f"?{name}=v", ["uri_query_creds_extended"]) == (
                f"?{name}=***"
            ), name

    def test_names_are_case_insensitive(self) -> None:
        for name in (
            *self.EXTENDED_NAMES,
            "aws_secret_access_key",
            "password",
            "passphrase",
            "passwd",
            "pwd",
            "sslpassword",
        ):
            upper = name.upper()
            assert scrub_log_text(f"?{upper}=v", ["uri_query_creds_extended"]) == (
                f"?{upper}=***"
            ), name
        # Mixed-case spellings also survive the full default chain.
        assert scrub_log_text("?Auth_Token=a&Aws_Secret_Access_Key=b&Client_Secret=c") == (
            "?Auth_Token=***&Aws_Secret_Access_Key=***&Client_Secret=***"
        )

    def test_the_default_chain_includes_the_extension(self) -> None:
        # The full chain runs the widest key set: the adoption verdict's
        # whole point (a scrubber that leaves ?sig= verbatim without an
        # opt-in is the under-redaction direction). The shared six's
        # default-chain vectors do not move (the parity corpus pins them
        # lane by lane).
        assert scrub_log_text("?sig=abc&api_key=x") == "?sig=***&api_key=***"
        assert scrub_log_text("?password=x&token=y") == "?password=***&token=***"

    def test_the_default_chain_masks_access_token_end_to_end(self) -> None:
        # CWE-598's canonical leak shape, through the FULL chain (no
        # rule named): the query value lands in access logs, proxy
        # logs, browser history, and the Referer header, so the
        # default scrubber owes it the mask.
        assert scrub_log_text(
            "GET https://idp.example.com/sso?client_id=abc&access_token=supersecret123 HTTP/1.1"
        ) == "GET https://idp.example.com/sso?client_id=abc&access_token=*** HTTP/1.1"
        assert scrub_log_text("?refresh_token=rt99&oauth_token=ot77") == (
            "?refresh_token=***&oauth_token=***"
        )

    def test_the_base_rule_still_answers_only_the_shared_six(self) -> None:
        # uri_query_creds's own contract does not widen: sig/api_key/
        # sas_token/key are invisible to it (an explicit-rules caller
        # keeps the exact six-name behavior).
        for name in self.EXTENDED_NAMES:
            assert scrub_log_text(f"?{name}=v", ["uri_query_creds"]) == f"?{name}=v", name

    def test_delimiter_boundaries(self) -> None:
        # The anchor is the char IMMEDIATELY before the name: `?`/`&`
        # fire, a word char never does (the longest-first resolution
        # puts the check on the right char: `xapi_key=`'s "api_key"
        # suffix match anchors on `x`, a word char — no mask).
        assert scrub_log_text("page?key=v", ["uri_query_creds_extended"]) == "page?key=***"
        assert scrub_log_text("&&key=v", ["uri_query_creds_extended"]) == "&&key=***"
        assert scrub_log_text("??key=v", ["uri_query_creds_extended"]) == "??key=***"
        assert scrub_log_text("?xkey=v", ["uri_query_creds_extended"]) == "?xkey=v"
        assert scrub_log_text("xkey=v", ["uri_query_creds_extended"]) == "xkey=v"
        # POSTURE CHANGE (the closed-set widening): `oauth_token=` masked
        # the seam this pin once documented (the evidenced `_token` family
        # — `access_token=` the canonical CWE-598 shape — joined the set,
        # `auth_token=` with it).
        assert scrub_log_text("?oauth_token=v", ["uri_query_creds_extended"]) == "?oauth_token=***"
        assert scrub_log_text("?auth_token=v", ["uri_query_creds_extended"]) == "?auth_token=***"
        non_anchored = "auth_token=v"
        assert scrub_log_text(non_anchored, ["uri_query_creds_extended"]) is non_anchored
        # The `#`-fragment and host splits are the caller's URL parsing:
        # the grammar sees only the query-string text it is given.
        assert scrub_log_text("https://h/p?sig=abc", ["uri_query_creds_extended"]) == (
            "https://h/p?sig=***"
        )

    def test_longest_first_suffix_resolution(self) -> None:
        # `key` is a trailing substring of `api_key`/`access_key`, and
        # `token` of `sas_token`: the LONGEST name wins, whose anchor
        # sits before the whole name. The shorter suffix's own anchor
        # position would be a name char — blocked either way.
        assert scrub_log_text("?api_key=v", ["uri_query_creds_extended"]) == "?api_key=***"
        assert scrub_log_text("?access_key=v", ["uri_query_creds_extended"]) == (
            "?access_key=***"
        )
        assert scrub_log_text("?sas_token=v", ["uri_query_creds_extended"]) == (
            "?sas_token=***"
        )
        # The prefix pairs include `pw` inside `pwd`. Each name matches
        # only its own full text at the `=`, so `?pw=` and `?pwd=` both
        # mask (as themselves), while a word-char tail (`pwx=`) or head
        # (`xpw=`) is a near miss, never a mask.
        assert scrub_log_text("?pw=v", ["uri_query_creds_extended"]) == "?pw=***"
        assert scrub_log_text("?pwd=v", ["uri_query_creds_extended"]) == "?pwd=***"
        assert scrub_log_text("?pwx=v", ["uri_query_creds_extended"]) == "?pwx=v"
        assert scrub_log_text("xpw=v", ["uri_query_creds_extended"]) == "xpw=v"

    def test_value_spanning_to_end_of_string(self) -> None:
        # The token leg runs to whitespace/`&` — end of text included —
        # and a value may carry `=`/`@`.
        assert scrub_log_text("?sig=to_end_of_string", ["uri_query_creds_extended"]) == (
            "?sig=***"
        )
        assert scrub_log_text("?key=a=b@c", ["uri_query_creds_extended"]) == "?key=***"
        assert scrub_log_text("?key=a b?key=c", ["uri_query_creds_extended"]) == (
            "?key=*** b?key=***"
        )

    def test_quoted_values_and_the_empty_value_boundary(self) -> None:
        # The libpq value legs are the shared grammar's.
        assert scrub_log_text("?key='a b'&x=1", ["uri_query_creds_extended"]) == (
            "?key=***&x=1"
        )
        assert scrub_log_text("?key='unterminated &sig=x", ["uri_query_creds_extended"]) == (
            "?key=*** &sig=***"
        )
        assert scrub_log_text("?sig=", ["uri_query_creds_extended"]) == "?sig="
        assert scrub_log_text("?sig", ["uri_query_creds_extended"]) == "?sig"

    def test_the_lookbehind_anchor_stays_the_shared_six(self) -> None:
        # The extension is URI-query-shaped: the libpq keyword grammar
        # keeps the shared six (`key=k` at text start is a libpq
        # keyword shape no source names).
        assert scrub_log_text("key=k password=p", ["libpq_conninfo_creds"]) == "key=k password=***"
        assert scrub_log_text(
            "key=k password=p", ["libpq_conninfo_creds", "uri_query_creds_extended"]
        ) == "key=k password=***"

    def test_the_three_names_still_run_one_combined_pass(self) -> None:
        text = "host=h password=p ?sig=q&token=r"
        all_three = scrub_log_text(
            text, ["uri_query_creds", "uri_query_creds_extended", "libpq_conninfo_creds"]
        )
        assert all_three == scrub_log_text(text) == "host=h password=*** ?sig=***&token=***"

    def test_an_extended_key_value_never_survives_the_default_chain(self) -> None:
        # Redaction completeness, per name: an alnum payload planted
        # behind each extended key shape never survives the full chain.
        for name in (*EXTENDED_RULE_NAMES, "password"):
            assert scrub_log_text(f"?{name}=s3cretVal99&x=1") == f"?{name}=***&x=1"


class TestUriQueryCredsBare:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("key=x", "key=***"),
            ("token=x&auth=y", "token=***&auth=***"),
            ("AUTH=x", "AUTH=***"),
            ("api_key=x", "api_key=***"),
            ("password=x", "password=***"),
            ("?key=x", "?key=***"),
            ("a=1&key=x", "a=1&key=***"),
            # The extended value grammar is the same one: `[ \t]*` around the
            # `=`, quoted and unquoted values, and `;` is value content.
            ("key = 'a b'", "key = ***"),
            ("key=x;token=y", "key=***"),
        ],
    )
    def test_the_extended_key_set_masks_at_a_bare_anchor(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, URI_QUERY_BARE) == expected

    @pytest.mark.parametrize(
        "text",
        [
            # Byte 0, `?`, and `&` are the only anchors.
            " key=x",
            "\nkey=x",
            "x=1 key=x",
            # No percent-decoding, and an empty value is not a mask.
            "%6bey=x",
            "key=",
        ],
    )
    def test_a_non_anchored_or_empty_parameter_stays(self, text: str) -> None:
        assert scrub_log_text(text, URI_QUERY_BARE) is text

    def test_the_rule_is_opt_in_and_the_narrow_lanes_stay_pinned(self) -> None:
        assert scrub_log_text("key=x") == "key=x"
        assert scrub_log_text("key=x", URI_QUERY) == "key=x"
        assert scrub_log_text("key=x", ["uri_query_creds_extended"]) == "key=x"
        assert scrub_log_text("key=x", URI_QUERY_BARE) == "key=***"
        assert scrub_log_text("key=x", LOG_RULES_ALL) == "key=***"
        assert "uri_query_creds_bare" not in LOG_RULES_DEFAULT
        assert "uri_query_creds_bare" in LOG_RULES_ALL
        # The widest selected query mode wins the whole pass, so naming the
        # bare lane never re-exposes a name a narrower lane scrubs.
        both = ["uri_query_creds", "uri_query_creds_bare"]
        assert scrub_log_text("key=x", both) == "key=***"
        with_lookbehind = URI_QUERY_BARE + LIBPQ
        assert scrub_log_text("key=x password=y", with_lookbehind) == (
            "key=*** password=***"
        )


class TestConninfoPassEdgeCases:
    """Adversarial lanes for the conninfo pass under its four names
    (the extended key set included): near-miss names, the value grammar's
    documented swallow seam, bit algebra, and the identity discipline.
    All green pins: these are the attacks the pass survives."""

    def test_near_miss_names_never_extend_past_the_name(self) -> None:
        # The name must END exactly at the `=`: plurals and suffixed
        # spellings are different words, and the shorter name's anchor
        # would sit on a word char inside the longer one anyway.
        for name in (
            "signature",
            "keys",
            "tokens",
            "secrets",
            "apikey2",
            "authorize",
            # `oauth_token`/`auth_token` were once documented near-misses
            # here; the evidenced `_token` family joined the extended set
            # (the closed-set widening) and both mask now.
            "xkey",
            "pwx",
            "pw2",
        ):
            text = f"?{name}=v"
            assert scrub_log_text(text, ["uri_query_creds_extended"]) is text, name

    @pytest.mark.parametrize(
        ("text", "rules"),
        [
            ("?pa\u017fsword=secret", ["uri_query_creds"]),
            ("?pa\u017fsword=secret", ["uri_query_creds_extended"]),
            ("?pa\u017fsword=secret", ["uri_query_creds_bare"]),
            ("pa\u017fsword=secret", ["libpq_conninfo_creds"]),
            ("pa\u017fsword=secret", ["uri_query_creds_bare"]),
            ("?ap\u0131_key=secret", ["uri_query_creds_extended"]),
            ("?ap\u0130_key=secret", ["uri_query_creds_extended"]),
            ("?ap\u0131_key=secret", ["uri_query_creds_bare"]),
            ("\u212aey=secret", ["uri_query_creds_bare"]),
            ("?pa\u017fsword=secret", list(LOG_RULES_ALL)),
            ("pa\u017fsword=secret", list(LOG_RULES_ALL)),
            ("?ap\u0131_key=secret", list(LOG_RULES_ALL)),
        ],
    )
    def test_unicode_case_folds_do_not_match_conninfo_names(
        self, text: str, rules: list[str]
    ) -> None:
        # Credential parameter names use ASCII-only case folding
        # (`eq_ignore_ascii_case`).
        assert scrub_log_text(text, rules) is text

    def test_fragment_hash_rides_inside_the_value_span(self) -> None:
        # The unquoted value runs to whitespace/`&` — a `#` is VALUE
        # content (the caller's URL splitting owns the fragment), so the
        # whole `abc#password=zz` span masks: over-redaction, and the
        # swallowed `password=` site never needs its own pass.
        assert scrub_log_text("?sig=abc#password=zz") == "?sig=***"
        assert scrub_log_text("?sig=abc#password=zz", ["uri_query_creds_extended"]) == (
            "?sig=***"
        )

    def test_the_value_swallow_fragment_seam_is_pre_existing_and_documented(self) -> None:
        # The documented by-design fragment class (docs/api.md's warning):
        # an earlier credential's unquoted value eats a LATER credential's
        # masking opportunity when no whitespace/`&` intervenes, and the
        # value grammar can split a libpq quoted leg at its internal
        # space, leaving the tail verbatim. PRE-EXISTING on the shared
        # six (main: `?password=AKIA...host=PASSWORD='hun ter2'` ->
        # `?password=*** ter2'`); the extended set only reaches the seam
        # from more anchors. Pinned as-is: do not reorder to "fix".
        assert scrub_log_text("?password=AKIAIOSFODNN7EXAMPLEhost=PASSWORD='hun ter2'") == (
            "?password=*** ter2'"
        )
        assert scrub_log_text("?sig=AKIAIOSFODNN7EXAMPLEhost=PASSWORD='q q'") == (
            "?sig=*** q'"
        )

    def test_bit_32_composes_with_secret_tokens_after_it(self) -> None:
        # The conninfo pass (bit 4/32 anchors) runs BEFORE
        # secret_tokens (bit 16), so a secret-token span inside a
        # conninfo value never gets its own mask (the whole value is
        # already `***`), and the conninfo `***` splice is never
        # re-caught by anything after it. Pinned end to end.
        text = "?sig=xoxb-12345678901234567890&password=ghe_16abcdefghijkmnopqr"
        fused = scrub_log_text(text)
        assert fused == "?sig=***&password=***"
        # The lone bits still map to their own lanes in composition.
        assert scrub_log_text(
            text, ["uri_query_creds_extended", "secret_tokens"]
        ) == scrub_log_text(text)
        assert scrub_log_text(
            text, ["uri_query_creds", "secret_tokens"]
        ) == "?sig=xoxb-12345678901234567890&password=***"

    def test_the_extended_rule_alone_is_idempotent_on_its_own_masks(self) -> None:
        # The `***` splice re-matches its own value class, so the first
        # call already returns a value-equal fixed point.
        once = scrub_log_text("?key=a b?sig=c", ["uri_query_creds_extended"])
        assert once == "?key=*** b?sig=***"
        assert scrub_log_text(once, ["uri_query_creds_extended"]) == once

    def test_extended_names_at_text_start_and_after_punctuation(self) -> None:
        # The lookbehind grammar keeps the shared six, but the QUERY
        # anchor only needs the IMMEDIATELY preceding char to be ?/&:
        # punctuation and multi-char prefixes never fire, single ?/& runs do.
        for pre in ("?", "&&", "??", "?&", "&?"):
            assert scrub_log_text(f"{pre}sig=v", ["uri_query_creds_extended"]) == (
                f"{pre}sig=***"
            ), pre
        for pre in ("=", " ", "-", "0", "_", ":"):
            assert scrub_log_text(f"{pre}sig=v", ["uri_query_creds_extended"]) == (
                f"{pre}sig=v"
            ), pre

    def test_long_values_and_long_names_terminate(self) -> None:
        # The O(longest name) name walk per `=` over a 100KB single token:
        # linear, no superlinear blowup, correct mask.
        text = "?" + "a" * 100_000 + "&sig=" + "b" * 100_000
        out = scrub_log_text(text, ["uri_query_creds_extended"])
        assert out == "?" + "a" * 100_000 + "&sig=***"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # The mask keeps the canonical punctuation that follows it: the
            # unquoted value class runs to whitespace or `&`, so without the
            # rule the next round would swallow it and change the value.
            ("access_token=***, next=1", "access_token=***, next=1"),
            ("access_token=***; next=1", "access_token=***; next=1"),
            ("?pwd=***, next=1", "?pwd=***, next=1"),
            ("?pwd=***; next=1", "?pwd=***; next=1"),
            ("?pwd=***,&x=1", "?pwd=***,&x=1"),
            ("?pwd=***;&x=1", "?pwd=***;&x=1"),
            ("password=***, next=1", "password=***, next=1"),
            # A rendered repr's closers, with an optional trailing separator.
            ("dict(password='secret')", "dict(password=***)"),
            ("dict(password='secret'), next=1", "dict(password=***), next=1"),
            ("[password=***]", "[password=***]"),
            # Anything else after the mask is value content: the whole run
            # masks and the pass fails closed.
            ("?pwd=***,next=1", "?pwd=***"),
            ("?pwd=***,secret", "?pwd=***"),
            ("?pwd=***),secret", "?pwd=***"),
            ('?pwd=***,"next=1"', "?pwd=***"),
        ],
    )
    def test_an_already_masked_value_keeps_only_its_canonical_suffix(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, list(LOG_RULES_ALL)) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("?pwd=***, next=1", "?pwd=***, next=1"),
            ("?pwd=***;&x=1", "?pwd=***;&x=1"),
            ("?password=***), next=1", "?password=***), next=1"),
            ("?pwd=***),secret", "?pwd=***"),
        ],
    )
    def test_each_conninfo_rule_owns_the_same_suffix_rule(
        self, text: str, expected: str
    ) -> None:
        # The four names share one pass, so every selection that can reach the
        # value applies the same rule.
        for rules in (LIBPQ, URI_QUERY, URI_QUERY_BARE):
            assert scrub_log_text(text, rules) == expected, (text, rules)

    def test_a_quoted_leg_whose_interior_is_one_correlation_token_is_preserved(
        self,
    ) -> None:
        for text in (
            f"password='{AWS_TOKEN}'",
            f'password="{AWS_TOKEN}"',
            f"?pwd='{SLACK_TOKEN}', next=1",
        ):
            assert scrub_log_text(text, LIBPQ) is text, text
        # The composite value still masks: the quotes do not exempt material
        # beside the token.
        assert scrub_log_text(f"password='x{AWS_TOKEN}'", LIBPQ) == "password=***"

    def test_an_unquoted_value_that_is_one_correlation_token_is_preserved(
        self,
    ) -> None:
        for text in (
            f"password={AWS_TOKEN}",
            f"?pwd={AWS_TOKEN}",
            f"?pwd={AWS_TOKEN}, next=1",
            f"access_token={AWS_TOKEN}&next=1",
        ):
            assert scrub_log_text(text, list(LOG_RULES_ALL)) is text, text
        assert (
            scrub_log_text(f"?pwd={AWS_TOKEN}, password=real", list(LOG_RULES_ALL))
            == f"?pwd={AWS_TOKEN}, password=***"
        )
        # A glued suffix is value content, so the value masks whole.
        assert scrub_log_text(f"password={AWS_TOKEN}secret", LIBPQ) == "password=***"
        # A correlation token is not one of the secret surface's heads without
        # the real prefix: the key rule still masks an uncomposed lookalike.
        assert (
            scrub_log_text(f"password=AIDA~{AWS_TOKEN[5:]}", LIBPQ)
            == "password=***"
        )

    def test_a_near_miss_equals_flood_never_fires_and_borrows(self) -> None:
        # Every `=` in the flood triggers the full longest-first name walk
        # and fails it (the `key` tail of `xkey` anchors on the word char
        # `x`, never `?`/`&`; `pwd2`/`signature` end on a char no name
        # ends on), so nothing fires over 75k near-miss `=`s and the pass
        # is the identity borrow, byte for byte. The measured complexity
        # ceiling for this shape is the timing lane's `extended-eq-flood`
        # cell in tests/test_scrub_log_text_parity.py.
        text = "xkey=v&pwd2=q&signature=s&" * 25_000
        assert scrub_log_text(text, ["uri_query_creds_extended"]) is text

    def test_truncated_escaped_quote_conninfo_tail_masks_and_stays_fixed(self) -> None:
        text = '{"url":"https://x?password=secret\\"'
        expected = '{"url":"https://x?password=***\\"'

        out = scrub_log_text(text)

        assert out == expected
        assert "secret" not in out
        assert scrub_log_text(out) == out
