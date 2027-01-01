"""Model-free property and equivalence gates for ``scrub_log_text``.

Pinned by observable output: character-class helpers agree with ``re``
``\\s`` char by char over the edge alphabet and plant legal credential
payloads and conninfo values exactly where the documented classes
accept them; hypothesis strategies mix planted credentials for every
opt-in lane with arbitrary surrounding text so one-call fixed points,
identity discipline, planted-canary masking, whole-value claims, and
DETAIL-line deletion are exercised on acting inputs rather than no-op
Unicode strings.
"""

from __future__ import annotations

import re

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from scrub_support import (
    EXTENDED_RULE_NAMES,
    URI_QUERY,
    URI_USER,
    URI_USER_FULL,
    assert_one_round_stable,
)
from tors import LOG_RULES_ALL, scrub_log_text

_ANY_TEXT = st.text(
    alphabet=st.characters(max_codepoint=0x10FFFF, exclude_categories=("Cs",)),
    max_size=64,
)


def _is_canonical_port_field_boundary(payload: str) -> bool:
    """Whether `payload` opens with the documented post-colon port boundary.

    The template `a://u:{payload}@h` already satisfies the documented host
    prefix rules. After the first `:`, a canonical port `1..65535` with no
    leading zero followed immediately by `&`, `;`, or `,` and a
    `[A-Za-z_][A-Za-z0-9_.-]*=` key ends a bare origin there.
    """
    match = re.match(
        r"([1-9][0-9]*)[&;,][A-Za-z_][A-Za-z0-9_.-]*=", payload
    )
    return match is not None and 1 <= int(match.group(1)) <= 65535


def _legal_credential_payload(s: str) -> str:
    """A char run the USERINFO password class accepts: no Python whitespace
    (``str.isspace`` is exactly ``re.``'s ``\\s`` set — pinned by
    ``TestCredentialPayloadEquivalence`` below and exhaustively by
    ``test_space_table_exhaustive`` in test_scrub_log_text_parity.py),
    no authority hard terminators (``/``, ``?``, ``#`` and the unencoded
    framing characters ``"``, ``<``, ``>``, ``{``, ``}``, ``[``, ``]``;
    ``@`` and every RFC 3986 sub-delimiter ARE legal inside a password since
    userinfo splits at the last ``@`` in the authority and the log delimiters
    end an authority only before its first ``:``), and no backslash (a
    payload carrying ``\\n``-shaped text belongs to the escaped-DETAIL
    interaction: the fail-closed deletion eats it, pinned by the escaped-DETAIL
    properties, excluded here so the template properties below pin the VALUE
    classes in isolation)."""
    return "".join(
        ch for ch in s if not ch.isspace() and ch not in '/?#"<>{}[]\\'
    )


def _legal_conninfo_value(s: str) -> str:
    """A char run the conninfo value's UNQUOTED token class accepts: no
    Python whitespace, no ``&`` (the class stops there — ``@`` rides along),
    and no backslash (the escaped-DETAIL interaction, as above). Quotes ride
    the token leg except at position zero; the property below strips a
    leading quote run so it exercises that leg in isolation, while retaining
    mid-token and trailing quotes of both kinds."""
    return "".join(ch for ch in s if not ch.isspace() and ch not in "&\\")


class TestCredentialPayloadEquivalence:
    def test_isspace_is_exactly_re_s_over_the_edge_alphabet(self) -> None:
        """Pin the helper's core claim without re-paying the 1.1M-char
        exhaustive loop (that lives in the parity file): over ASCII
        whitespace, the U+001C..U+001F seam, NBSP/U+2028/ZWSP, and the
        credential delimiters, ``ch.isspace()`` agrees with ``re \\s`` and
        the helpers keep a char exactly when the class they model would
        accept it (userinfo password: ``[^\\s/?#\"<>{}\\[\\]]``; conninfo
        token: ``[^\\s&]``)."""
        pat = re.compile(r"\s")
        edge = [
            chr(cp)
            for cp in list(range(0x00, 0x30))
            + [0x7F, 0xA0, 0x1C, 0x1D, 0x1E, 0x1F, 0x2028, 0x2029, 0x200B, 0x3000, 0x093E, 0x24B6]
        ]
        edge += [
            "&",
            "@",
            "a",
            ":",
            "/",
            "?",
            "#",
            "=",
            "*",
            "p",
            "\\",
            "'",
            '"',
            ";",
            ",",
            "(",
            ")",
            "<",
            ">",
            "{",
            "}",
            "[",
            "]",
        ]
        for ch in edge:
            assert ch.isspace() == (pat.match(ch) is not None), repr(ch)
            assert (ch in _legal_credential_payload(ch)) == (
                not ch.isspace() and ch not in '/?#"<>{}[]\\'
            ), repr(ch)
            assert (ch in _legal_conninfo_value(ch)) == (
                not ch.isspace() and ch not in "&\\"
            ), repr(ch)

    @given(_ANY_TEXT)
    @settings(max_examples=200)
    def test_helpers_match_re_classes_char_by_char(self, text: str) -> None:
        pat = re.compile(r"\s")
        for ch in text:
            assert (ch in _legal_credential_payload(ch)) == (
                pat.match(ch) is None and ch not in '/?#"<>{}[]\\'
            ), repr(ch)
            assert (ch in _legal_conninfo_value(ch)) == (
                pat.match(ch) is None and ch not in "&\\"
            ), repr(ch)


@st.composite
def _opt_in_fixed_point_texts(draw: st.DrawFn) -> str:
    """Mix planted credential templates for every opt-in lane with arbitrary
    surrounding text so fixed-point checks reliably exercise acting inputs
    rather than no-op Unicode strings."""
    kind = draw(
        st.sampled_from(
            [
                "bare_query",
                "auth_extended",
                "userinfo",
                "bare_bearer",
                "truncated_pem",
                "combined",
                "arbitrary",
            ]
        )
    )
    if kind == "arbitrary":
        return draw(_ANY_TEXT)

    prefix = draw(st.sampled_from(["", "msg=", "req ", '{"m": "', "\n"]))
    suffix = draw(st.sampled_from(["", " status=200", '"}', "\nNext: ok", " &x=1"]))

    def draw_bare_query() -> str:
        key = draw(st.sampled_from(["key", "token", "secret", "password", "api_key", "pwd"]))
        val = draw(
            st.sampled_from(
                [
                    "s3cret",
                    "'a b'c",
                    '"quoted"',
                    "a/b&:pw@h",
                    "***",
                ]
            )
        )
        extra = draw(st.sampled_from(["", "&token=t2", "&password='x y'z", " host=db password=p2"]))
        return f"{key}={val}{extra}"

    def draw_auth_extended() -> str:
        return draw(
            st.sampled_from(
                [
                    "Authorization: Bearer abcdef123456",
                    "Proxy-Authorization: Basic dXNlcjpwYXNz",
                    'Authorization: Digest username="Mufasa", realm="x", response="abc"',
                    'Authorization: Digest realm="x", username=, response="deadbeef"',
                    "Authorization: Digest realm=\u00a0secret123456",
                    "Authorization: abcdefghijklmnop1234",
                    "Authorization: Bearer Bearer ab1234",
                    r'{"msg": "curl -H \"Authorization: Bearer abcdef\" https://api.example.com/v1"}',
                ]
            )
        )

    def draw_userinfo() -> str:
        return draw(
            st.sampled_from(
                [
                    "https://token@host/api",
                    "postgres://worker@db.internal:5432/prod",
                    "postgres://u:pw@db.internal/prod",
                    "https://token@h postgres://u:pw@db",
                    "x://u:p&pwd='a'/b&x@h",
                    "pg://token@h\\nDETAIL:x@h')",
                ]
            )
        )

    def draw_bare_bearer() -> str:
        return draw(
            st.sampled_from(
                [
                    "Bearer status-secret",
                    "Bearer ab1234",
                    '\\"Bearer dG9rZW4=\\"',
                    "Authorization: Bearer short Bearer ab1234",
                ]
            )
        )

    def draw_truncated_pem() -> str:
        return draw(
            st.sampled_from(
                [
                    "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA",
                    "-----BEGIN PRIVATE KEY-----\nMIIB",
                ]
            )
        )

    if kind == "bare_query":
        lead = draw(st.sampled_from(["", "?", "&", prefix]))
        return f"{lead}{draw_bare_query()}{suffix}"
    if kind == "auth_extended":
        return f"{prefix}{draw_auth_extended()}{suffix}"
    if kind == "userinfo":
        return f"{prefix}{draw_userinfo()}{suffix}"
    if kind == "bare_bearer":
        return f"{prefix}{draw_bare_bearer()}{suffix}"
    if kind == "truncated_pem":
        return f"{prefix}{draw_truncated_pem()}{suffix}"

    # Combined: assemble multiple opt-in credential shapes in one payload.
    parts = [
        draw_bare_query(),
        draw_auth_extended(),
        draw_userinfo(),
        draw_bare_bearer(),
    ]
    if draw(st.booleans()):
        parts.append(draw_truncated_pem())
    return "\n".join(parts) + suffix


class TestHypothesisInvariants:
    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_one_call_is_a_value_fixed_point(self, text: str) -> None:
        # The call absorbs its own rounds: a second public call never finds
        # one more redaction (the old contract was "convergent, reapply").
        once = scrub_log_text(text)
        assert scrub_log_text(once) == once

    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_the_userinfo_fast_path_lane_is_a_one_call_fixed_point(
        self, text: str
    ) -> None:
        # The userinfo fast path (password mode, full mode, or both together)
        # skips the confirming round on the premise that its mask re-matches
        # only itself. This asserts the premise through the public entry point,
        # so a mask change that makes any fast-path selection need another
        # round fails rather than returning an intermediate redaction.
        for rules in (URI_USER, URI_USER_FULL, ["uri_userinfo", "uri_userinfo_full"]):
            once = scrub_log_text(text, rules)
            assert scrub_log_text(once, rules) == once, rules

    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_the_extended_rule_reaches_its_fixed_point_in_one_call(self, text: str) -> None:
        # The extended lane's own spelling: the identity return is the
        # ORIGINAL object and never lies (a borrowed object is
        # byte-identical), the converse does NOT hold — a fired `***`
        # replacement can be value-equal and still return a fresh object
        # (pinned literally below) — and one call is already the fixed point
        # (the lane's `***` splice re-matches its own value class).
        once = scrub_log_text(text, ["uri_query_creds_extended"])
        assert scrub_log_text(once, ["uri_query_creds_extended"]) == once
        if once == text and "***" not in text:
            # With no mask already present, a value-equal result cannot be a
            # fired replacement, so the no-fire path must preserve identity.
            assert once is text

    @example(text="key='a b'c&token=tok123")
    @example(text='Authorization: Digest realm="x", username=, response="deadbeef"')
    @example(text="Authorization: Bearer Bearer ab1234")
    @example(text="https://token@h postgres://u:pw@db")
    @example(text="Bearer status-secret")
    @example(text="-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA")
    @example(
        text=(
            "key=s3cret&token=t1\n"
            "Authorization: abcdefghijklmnop1234\n"
            "https://token@host\n"
            "Bearer status-secret"
        )
    )
    @given(_opt_in_fixed_point_texts())
    @settings(max_examples=300)
    def test_the_opt_in_rules_are_one_call_fixed_points(self, text: str) -> None:
        # Every opt-in rule and fused opt-in combination reaches its value
        # fixed point in one public call, so a caller never reapplies the
        # scrub and never sees an intermediate redaction.
        for rules in (
            ["uri_query_creds_bare"],
            ["auth_headers_extended"],
            ["auth_headers", "bare_bearer", "auth_headers_extended"],
            ["uri_userinfo_passwordless"],
            ["uri_userinfo", "uri_userinfo_passwordless"],
            ["uri_userinfo_full"],
            ["bare_bearer"],
            ["pem_key_truncated"],
            ["uri_query_creds_bare", "libpq_conninfo_creds"],
            LOG_RULES_ALL,
        ):
            once = scrub_log_text(text, rules)
            assert scrub_log_text(once, rules) == once, rules

    @given(
        name=st.sampled_from(EXTENDED_RULE_NAMES),
        anchor=st.sampled_from(("?", "&")),
        canary=st.text(
            alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=8, max_size=16
        ),
        tail=st.sampled_from(("", "&x=1", "&next=1", " end")),
    )
    @settings(max_examples=150, deadline=None, derandomize=True)
    def test_the_extended_rule_masks_planted_query_canaries_and_stays_fixed(
        self, name: str, anchor: str, canary: str, tail: str
    ) -> None:
        text = f"page=0{anchor}{name}={canary}{tail}"
        out = scrub_log_text(text, ["uri_query_creds_extended"])
        assert out == f"page=0{anchor}{name}=***{tail}", (text, out)
        assert scrub_log_text(out, ["uri_query_creds_extended"]) == out, (text, out)
        assert_one_round_stable(text, "uri_query_creds_extended", expected=out)

    @given(_ANY_TEXT)
    @settings(max_examples=200)
    def test_an_extended_key_value_never_survives_the_default_chain(self, text: str) -> None:
        # Redaction completeness: an alnum payload planted behind each
        # extended key shape never survives the full chain. The mask may keep
        # only the canonical trailing punctuation it is a fixed point on (a
        # repr closer, a comma or a semicolon), so the residue between the
        # mask and the next field is examined for payload bytes rather than
        # compared whole.
        payload = _legal_conninfo_value(text).lstrip("'\"")
        if not payload:
            return
        for name in EXTENDED_RULE_NAMES:
            out = scrub_log_text(f"?{name}={payload}&x=1")
            prefix = f"?{name}=***"
            assert out.startswith(prefix), (name, payload, out)
            residue = out.removeprefix(prefix)
            assert residue.endswith("&x=1"), (name, payload, out)
            assert all(ch in ",;)]}" for ch in residue.removesuffix("&x=1")), (
                name,
                payload,
                out,
            )
            assert scrub_log_text(out) == out, (name, payload)

    def test_the_param_mask_unblocks_a_userinfo_match_in_the_same_call(self) -> None:
        """Cross-rule multi-pass interaction absorbed by one call: the
        first-pass param value eats the ``/`` that was capping the userinfo
        password run (``p&pwd=a`` stops at the ``/``), so a later internal
        pass's password run reaches the ``@`` and the userinfo rule fires. The
        public value is the fixed point."""
        text = "x://u:p&pwd=a/b&x@h"
        once = scrub_log_text(text)
        assert once == "x://u:***@h"
        assert scrub_log_text(once) == once

    def test_a_two_value_changing_round_corner_converges_in_one_call(self) -> None:
        # The quoted conninfo value masks its glued tail, deleting the `/`
        # that capped the userinfo password run; the userinfo rule then fires
        # on the next round. Two value-changing rounds before the fixed point,
        # pinned so a future one-round "optimization" cannot ship a partial
        # redaction.
        text = "x://u:p&pwd='a'/b&x@h"
        once = scrub_log_text(text)
        assert once == "x://u:***@h"
        assert scrub_log_text(once) == once

    def test_a_single_rule_other_than_userinfo_still_converges_in_one_call(self) -> None:
        # No blanket single-rule fast path: conninfo masks its glued quote
        # suffix in one round, but the lane stays on the bounded loop.
        text = "?pwd='a b'c&x=1"
        assert scrub_log_text(text, URI_QUERY) == "?pwd=***&x=1"
        assert_one_round_stable(text, "uri_query_creds", expected="?pwd=***&x=1")

    def test_the_fired_equal_fixed_point_is_not_the_identity_object(self) -> None:
        # Clean input is the identity object; a fired splice that happens to
        # be value-equal (``***`` re-matching itself) returns a fresh, equal
        # string. The two cases are distinct, and both are stable in one
        # call.
        clean = "job 42 finished in 1.2s"
        assert scrub_log_text(clean) is clean
        fired = "?pwd=***"
        masked = scrub_log_text(fired, URI_QUERY)
        assert masked == fired
        assert masked is not fired
        assert scrub_log_text(masked, URI_QUERY) == masked

    @pytest.mark.parametrize("rules", [None, LOG_RULES_ALL, *[[n] for n in LOG_RULES_ALL]])
    def test_the_stable_masked_value_is_a_fixed_point_under_every_lane(
        self, rules: list[str] | None
    ) -> None:
        # The cap's fail-closed value is itself stable, so a caller that
        # re-scrubs it never sees it change (and every lane agrees).
        assert scrub_log_text("***", rules) == "***"

    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_the_userinfo_mask_always_claims_the_whole_password(self, text: str) -> None:
        # The exact masked shape, not a substring check: `_legal_credential_payload`
        # excludes backslashes so the template exercises the userinfo value class
        # in isolation (fixed scheme/username/separator, `@` right after the
        # payload), so the output is exactly the masked template whatever the
        # payload (a short payload like `a` or `*` would trivially "survive" a
        # substring check inside the scaffold or the `***` itself).
        #
        # One payload class is deliberately NOT masked: a canonical port followed
        # immediately by `&`/`;`/`,` and a `key=` is lexically a bare origin with
        # a glued log field, so the userinfo rule leaves the whole template
        # untouched. That class asserts the exact boundary outcome instead of
        # being silently filtered; percent-encoding the delimiter restores the
        # password reading and is covered by the named unit cases above.
        payload = _legal_credential_payload(text)
        template = f"a://u:{payload}@h"
        if not payload or _is_canonical_port_field_boundary(payload):
            assert scrub_log_text(template, URI_USER) == template
        else:
            assert scrub_log_text(template, URI_USER) == "a://u:***@h"

    @given(
        text=_ANY_TEXT,
        sep=st.sampled_from(["\\n", "\\r\\n", "\\r\\r\\n"]),
        gutter=st.sampled_from(["", "  ", "\t", "| ", "+ ", "    +   | ", "\t| ", "||+"]),
        detail_tail=st.sampled_from(["x@h", "no-at", "  Key (email)=(a@b)", "secret-row"]),
    )
    @settings(max_examples=300)
    def test_the_userinfo_escaped_detail_boundary_always_masks_and_drops_detail(
        self, text: str, sep: str, gutter: str, detail_tail: str
    ) -> None:
        # Combined userinfo + escaped-DETAIL: with any legal password payload
        # before any accepted escaped-DETAIL spelling (plain, CRLF, double-\r,
        # guttered) and any DETAIL tail (with or without `@`), `uri_userinfo`
        # masks the password unconditionally before `pg_detail_lines` drops the
        # DETAIL tail, leaving `"a://u:***')"`.
        payload = _legal_credential_payload(text)
        if payload:
            assert (
                scrub_log_text(f"a://u:{payload}{sep}{gutter}DETAIL:{detail_tail}')")
                == "a://u:***')"
            )
        else:
            # Empty password before `\n`/`\r\n`: nothing to mask; DETAIL still
            # drops. Under `\r\r\n`, the leading `\r` precedes `\r\nDETAIL:` and
            # masks to `***`.
            want = "a://u:***')" if sep == "\\r\\r\\n" else "a://u:')"
            assert scrub_log_text(f"a://u:{sep}{gutter}DETAIL:{detail_tail}')") == want

    @example(text='a"b')
    @example(text="a'b")
    @example(text='0""')
    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_the_param_mask_always_claims_the_whole_value(self, text: str) -> None:
        # Same reasoning: the template carries no `@` at all, so the
        # userinfo pass can never fire inside it, and the conninfo value's
        # token leg — whatever an escaped-DETAIL deletion leaves of it,
        # though the payload class excludes backslashes so none fires
        # here — is always masked whole (the quoted leg's shapes are
        # pinned literally in TestLibpqConninfoCreds and by the property
        # checks).
        payload = _legal_conninfo_value(text).lstrip("'\"")
        if payload:
            assert scrub_log_text(f"?password={payload}&x=1") == "?password=***&x=1"
        else:
            assert scrub_log_text("?password=&x=1") == "?password=&x=1"  # empty: no mask

    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_a_detail_line_never_survives(self, text: str) -> None:
        payload = text.replace("\n", "")
        if not payload:
            return
        # The whole DETAIL line (prefix spaces through end of line) goes,
        # leaving exactly the surrounding lines and the blank line behind.
        assert scrub_log_text(f"x\nDETAIL:{payload}\ny") == "x\n\ny"
