"""The docs' worked examples, pinned: the output literals this suite covers
from README.md, docs/api.md, docs/documents.md, docs/index.md, and
docs/recipe-transcripts.md are re-derived here against the built extension, the
``test_diff_opcodes_lines.py::TestReconstruction::test_readme_worked_example``
discipline. The README says "the output above is what they actually
return"; this file is what keeps that sentence true: a behavior change
that would turn a documented example into a lie fails here first, before
the docs drift. Literals are copied byte-exact from the docs, including
the trailing spaces the docs show (the recipe's Priya sentence slice
ends in one: UAX #29 SB10/SB11 attach a terminator's trailing space to
the preceding sentence). If one of these ever fails after an
intentional change, the docs and this pin move together, in the same
commit.
"""

from __future__ import annotations

import ast
import asyncio
import binascii
import json
import subprocess
import sys
import time
import uuid as stdlib_uuid
from pathlib import Path

import pytest

import tors
import tors.aio
from documents import (
    ENGINES_DIR,
    generate_docx_images,
    generate_pdf_link,
    pdf_from_objects,
    pdf_page_objects,
)


class TestReadmeExamples:
    def test_chat_thread_spliced_hierarchy(self) -> None:
        thread = (
            "Ana: kickoff at nine.\n"
            "Ben: We briefed the U.S. team on the numbers. They asked for a follow-up.\n"
            "Ana: done."
        )
        chunks = tors.chunk_hierarchical(thread, 40, ["\n", None])
        assert chunks == [(0, 21), (22, 59), (59, 95), (96, 106)]
        assert [thread[s:e] for s, e in chunks] == [
            "Ana: kickoff at nine.",
            "Ben: We briefed the U.S. team on the ",
            "numbers. They asked for a follow-up.",
            "Ana: done.",
        ]


class TestApiReferenceExamples:
    def test_decode_auto_examples(self) -> None:
        assert tors.decode_auto(b"\xff\xfeh\x00i\x00") == "hi"
        assert tors.decode_auto(
            b"\xff\xfe\x00\x00" + "A".encode("utf-32-le"), return_encoding=True
        ) == ("A", "UTF-32LE")
        assert tors.decode_auto("naïve café €".encode("windows-1252")) == "naïve café €"

    def test_strip_html_tags_examples(self) -> None:
        assert tors.strip_html_tags("<p>Tom &amp; <b>Jerry</b></p>") == "Tom & Jerry"
        assert (
            tors.strip_html_tags("<div>a</div>   <div>b</div>", collapse_whitespace=True)
            == "a b"
        )
        assert (
            tors.strip_html_tags("<p>Hello</p><p>World</p>", tag_separator=" ")
            == "Hello World"
        )
        assert (
            tors.strip_html_tags("<p>Hello</p><p>World</p>", tag_separator="\n")
            == "Hello\nWorld"
        )

    def test_strip_accents_examples(self) -> None:
        # docs/api.md's strip_accents section, both output literals pinned
        # byte-exact: the Hangul syllables survive, the Latin accent folds,
        # and an already-decomposed accent folds the same way.
        assert tors.strip_accents("한글 café") == "한글 cafe"
        assert tors.strip_accents("e" + chr(0x0301)) == "e"

    def test_grapheme_bounds_examples(self) -> None:
        # docs/api.md's grapheme_bounds section: the CRLF plus ZWJ row (the
        # cluster spans, not byte offsets) and the NFD slice round trip, both
        # byte-exact.
        assert tors.grapheme_bounds("a\r\n\U0001f469\u200d\U0001f52c") == [
            (0, 1),
            (1, 3),
            (3, 6),
        ]
        text = "cafe\u0301"
        assert [text[start:end] for start, end in tors.grapheme_bounds(text)] == [
            "c",
            "a",
            "f",
            "e\u0301",
        ]

    def test_grapheme_bounds_iter_example(self) -> None:
        # The streaming spelling's worked row from the same section.
        assert list(tors.grapheme_bounds_iter("a\r\nb")) == [(0, 1), (1, 3), (3, 4)]

    def test_word_bounds_filter_examples(self) -> None:
        # docs/api.md's word_bounds section: the default contiguous partition
        # plus the two filtered modes over the same text, pinned byte-exact.
        # "non_whitespace" drops the space segment but keeps punctuation;
        # "alphanumeric" keeps only the two words (the segmentation crate's
        # own selection, not str.isalnum()).
        text = "Hello, world!"
        assert tors.word_bounds(text) == [(0, 5), (5, 6), (6, 7), (7, 12), (12, 13)]
        assert tors.word_bounds(text, filter="non_whitespace") == [
            (0, 5),
            (5, 6),
            (7, 12),
            (12, 13),
        ]
        assert tors.word_bounds(text, filter="alphanumeric") == [(0, 5), (7, 12)]

    def test_word_bounds_iter_filter_example(self) -> None:
        # The streaming spelling's filtered row from the same section: the
        # same sequence the list API returns for the same filter.
        text = "Hello, world!"
        expected = tors.word_bounds(text, filter="alphanumeric")
        assert expected == [(0, 5), (7, 12)]
        assert list(tors.word_bounds_iter(text, filter="alphanumeric")) == expected

    def test_word_count_filter_examples(self) -> None:
        # docs/api.md's word_count section: the count spelling tracks the
        # same filter, pinned against the bounds list for every mode.
        text = "Hello, world!"
        assert tors.word_count(text) == 5
        assert tors.word_count(text, filter="alphanumeric") == 2
        for mode in ("all", "non_whitespace", "alphanumeric"):
            assert tors.word_count(text, filter=mode) == len(
                tors.word_bounds(text, filter=mode)
            )

    def test_truncate_suffix_to_bounds_examples(self) -> None:
        assert tors.truncate_suffix_to_bounds("cats are cute", 9) == "are cute"
        assert (
            tors.truncate_suffix_to_bounds("One. Two. Three.", 12, boundary="sentence")
            == "Two. Three."
        )
        assert tors.truncate_suffix_to_bounds("cats are cute", 6, boundary="grapheme") == "e cute"

    def test_truncate_to_bytes_examples(self) -> None:
        assert tors.truncate_to_bytes("cats are cute", 12, boundary="word") == "cats are"
        assert (
            tors.truncate_to_bytes("One. Two. Three.", 10, boundary="sentence") == "One. Two."
        )
        assert tors.truncate_to_bytes("中文测试", 5) == "中"
        assert tors.truncate_to_bytes("abcdef", 5, ellipsis="…") == "ab…"

    def test_chunk_text_and_chunk_text_iter_overlap_examples(self) -> None:
        # docs/api.md's chunk_text section, both output literals pinned
        # byte-exact: the lossless default and the overlap=3 shape whose
        # snapped starts (5, 14, 23) all survive the decline-the-snap
        # lookahead unchanged (each transition's re-cut ends strictly past
        # the predecessor's end, so none of the three snaps is declined).
        text = "cats are cute and cats are fun"
        assert tors.chunk_text(text, 12) == [(0, 8), (8, 17), (17, 26), (26, 30)]
        assert tors.chunk_text(text, 12, overlap=3) == [(0, 8), (5, 17), (14, 26), (23, 30)]
        assert list(tors.chunk_text_iter(text, 12)) == [(0, 8), (8, 17), (17, 26), (26, 30)]

    def test_chunk_to_budget_and_chunk_to_offsets_examples(self) -> None:
        # docs/api.md's token-budget section: the simple split-based
        # counter keeps the example runnable with no third-party
        # tokenizer, and every output literal is pinned byte-exact
        # (including each chunk's trailing space, since this packer does not
        # trim; the budget measured the text as it is).
        def word_counter(text: str) -> int:
            return len(text.split())

        text = "One. Two. Three. Four."
        assert tors.chunk_to_budget(text, word_counter, max_tokens=2) == [
            (0, 10),
            (10, 22),
        ]
        assert [text[s:e] for s, e in tors.chunk_to_budget(text, word_counter, max_tokens=2)] == [
            "One. Two. ",
            "Three. Four.",
        ]
        assert tors.chunk_to_budget(text, word_counter, max_tokens=2, overlap=1) == [
            (0, 10),
            (5, 17),
            (10, 22),
        ]
        assert [
            text[s:e] for s, e in tors.chunk_to_budget(text, word_counter, max_tokens=2, overlap=1)
        ] == ["One. Two. ", "Two. Three. ", "Three. Four."]
        assert tors.chunk_to_budget("a b c d e f g h", word_counter, max_tokens=3) == [
            (0, 6),
            (6, 12),
            (12, 15),
        ]
        spans = tors.word_bounds(text, filter="non_whitespace")
        assert spans == [(0, 3), (3, 4), (5, 8), (8, 9), (10, 15), (15, 16), (17, 21), (21, 22)]
        assert tors.chunk_to_offsets(text, spans, max_tokens=4, overlap=2) == [
            (0, 10),
            (5, 17),
            (10, 22),
        ]

    def test_scrub_limit_examples(self) -> None:
        # docs/api.md's "Input limits on the scrubbers" section: the same
        # literals and the same refusals.
        assert tors.scrub_log_text("postgres://u:pw@h", max_input_chars=17) == (
            "postgres://u:***@h"
        )
        with pytest.raises(
            ValueError, match="max_input_chars exceeded: more than 8 characters"
        ):
            tors.scrub_log_text("postgres://u:pw@h", max_input_chars=8)
        assert (
            tors.scrub_secrets(
                "AKIAIOSFODNN7EXAMPLE",
                max_input_chars=4,
                on_limit_exceeded="redact",
                overflow_replacement="[too long]",
            )
            == "[too long]"
        )
        with pytest.raises(
            ValueError, match="max_input_chars exceeded: more than 2 characters"
        ):
            tors.scrub_pii_report("a@b.co", max_input_chars=2)

    def test_scrub_log_text_detail_dsn_and_repr_examples(self) -> None:
        # docs/api.md's scrub_log_text section, pinned the same way: the
        # literals the doc shows, every rules= spelling included.
        detail = (
            "JobError: duplicate key\n"
            "DETAIL:  Key (idempotency_key)=(customer-4417-a3f2) already exists.\n"
            "HINT: unchanged"
        )
        assert tors.scrub_log_text(detail) == "JobError: duplicate key\n\nHINT: unchanged"
        dsn = "connect dsn=postgresql://worker:S3cr3t-x9@db.internal:5432/prod?password=fallback"
        assert tors.scrub_log_text(dsn) == (
            "connect dsn=postgresql://worker:***@db.internal:5432/prod?password=***"
        )
        assert (
            tors.scrub_log_text(
                "JobError('duplicate key\\nDETAIL:  Key (idempotency_key)=(customer-4417) exists.')"
            )
            == "JobError('duplicate key')"
        )
        assert (
            tors.scrub_log_text(
                "connect dsn=postgresql://worker:S3cr3t-x9@db.internal:5432/prod",
                ["uri_userinfo"],
            )
            == "connect dsn=postgresql://worker:***@db.internal:5432/prod"
        )
        # Canonical-order escaped-DETAIL boundary examples in docs/api.md:
        for example in (
            "pg://u:p\\nDETAIL:x@h')",
            "pg://u:hunter2\\n    +   | DETAIL:x@h')",
            "pg://u:hunter2\\nDETAIL:no-at')",
            "pg://u:pw@h\\nDETAIL:  Key (email)=(a@b)')",
        ):
            assert tors.scrub_log_text(example) == "pg://u:***')"
        assert (
            tors.scrub_log_text("https://example.com:8080\\nDETAIL:connection refused')")
            == "https://example.com:***')"
        )
        assert (
            tors.scrub_log_text("pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')")
            == "pg://u:***@db:5432/app')"
        )
        assert (
            tors.scrub_log_text("https://example.com:8080/api\\nDETAIL:connection refused')")
            == "https://example.com:8080/api')"
        )
        assert (
            tors.scrub_log_text("pg://u:pw@db?x=1\\nDETAIL:x@h')")
            == "pg://u:***@db?x=1')"
        )
        assert (
            tors.scrub_log_text("pg://u:pw@db#f\\nDETAIL:x@h')")
            == "pg://u:***@db#f')"
        )
        assert (
            tors.scrub_log_text("pg://u:pw@h \\nDETAIL:x@h')")
            == "pg://u:***@h ')"
        )
        assert (
            tors.scrub_log_text("pg://u:pw/app\\nDETAIL:x@h')")
            == "pg://u:pw/app')"
        )
        assert (
            tors.scrub_log_text("pg://u:pw?x=1\\nDETAIL:x@h')")
            == "pg://u:pw?x=1')"
        )
        assert (
            tors.scrub_log_text("pg://u:pw#f\\nDETAIL:x@h')")
            == "pg://u:pw#f')"
        )
        assert (
            tors.scrub_log_text("pg://u:s3cret \\nDETAIL:x@h')")
            == "pg://u:s3cret ')"
        )

    def test_scrub_log_text_optin_lanes_examples(self) -> None:
        # docs/api.md's opt-in lane examples, pinned byte-exact: the
        # widest userinfo mode masks a passwordless authority whole, and the
        # bare-token lane masks the short credential `auth_headers` spares.
        assert (
            tors.scrub_log_text(
                "connect postgres://worker@db.internal:5432/prod",
                ["uri_userinfo_full"],
            )
            == "connect postgres://***@db.internal:5432/prod"
        )
        assert (
            tors.scrub_log_text("retry with Bearer status-secret", ["bare_bearer"])
            == "retry with Bearer ***"
        )
        assert (
            tors.scrub_log_text("Bearer 1234567890", ["bare_bearer_strict"])
            == "Bearer ***"
        )
        assert (
            tors.scrub_log_text("Bearer credentials missing", ["bare_bearer_strict"])
            == "Bearer *** missing"
        )
        assert (
            tors.scrub_log_text("bearer authentication required", ["bare_bearer_strict"])
            == "bearer *** required"
        )
        assert (
            tors.scrub_log_text("Authorization: opaque_tok", ["auth_headers_strict"])
            == "Authorization: ***"
        )
        assert (
            tors.scrub_log_text("Authorization=opaque_tok", ["auth_headers_strict"])
            == "Authorization=***"
        )
        assert (
            tors.scrub_log_text("x-api-key: sk-live-1", ["api_key_headers"])
            == "x-api-key: ***"
        )

    def test_scrub_log_text_repr_escaped_container_examples(self) -> None:
        # docs/api.md's repr-escaped container and nested escape examples.
        assert (
            tors.scrub_log_text(
                'Authorization: Bearer token="raw-secret"', ["auth_headers"]
            )
            == "Authorization: Bearer ***"
        )
        for rules in (["auth_headers_strict"], "all"):
            assert (
                tors.scrub_log_text(
                    'Authorization: Bearer token="raw-secret"', rules
                )
                == "Authorization: Bearer ***"
            )
        assert (
            tors.scrub_log_text(
                '{"hdr": "Authorization: foo\\\\", "next": "safe"}', "all"
            )
            == '{"hdr": "Authorization: ***", "next": "safe"}'
        )
        assert (
            tors.scrub_log_text('"Authorization: foo\\\\" status=200', "all")
            == '"Authorization: ***" status=200'
        )
        assert (
            tors.scrub_log_text('curl -H "Authorization: token=\\\\" https://x', "all")
            == 'curl -H "Authorization: ***'
        )
        cookie = repr(
            {
                "payload": json.dumps(
                    {
                        "msg": 'hdr Cookie: sid="a", b="raw-secret"',
                        "next": "safe",
                    }
                )
            }
        )
        cookie_expected = repr(
            {"payload": json.dumps({"msg": "hdr Cookie: ***", "next": "safe"})}
        )
        assert tors.scrub_log_text(cookie) == cookie_expected
        assert (
            tors.scrub_log_text(
                '{"msg":"hdr Cookie: sid=abc\\\\","level":"INFO"}',
                ["cookie_headers"],
            )
            == '{"msg":"hdr Cookie: ***","level":"INFO"}'
        )
        assert (
            tors.scrub_log_text(
                'access_token=\\\\"raw-secret\\\\"', ["oauth_tokens"]
            )
            == "access_token=***"
        )

    def test_scrub_log_text_api_key_comma_ows_list_examples(self) -> None:
        # docs/api.md's `api_key_headers` bullet: a bare or quoted RFC 9110
        # comma-OWS list masks its elements while trailing fields, anchors,
        # closers, closer-led lists, and preserved prefixes keep their
        # boundaries.
        for text, expected in (
            ("x-api-key: k1, k2", "x-api-key: ***"),
            ("x-api-key: k1, k2, k3", "x-api-key: ***"),
            ("x-api-key: k1, k2 request_id=abc", "x-api-key: *** request_id=abc"),
            ("x-api-key=k2, k3&next=1", "x-api-key=***&next=1"),
            ("x-api-key: k1, , k2", "x-api-key: ***"),
            ("x-api-key: ,", "x-api-key: ,"),
            ("x-api-key: , ,", "x-api-key: , ,"),
            ('x-api-key: , "k2"', "x-api-key: ***"),
            ("x-api-key: ***, k2", "x-api-key: ***, ***"),
            (
                "x-api-key: ***, , github~0123456789ab",
                "x-api-key: ***, , github~0123456789ab",
            ),
            ("x-api-key: k1, Cookie: sid=1", "x-api-key: ***"),
            ("x-api-key: k1, k2=pad", "x-api-key: ***, k2=pad"),
            ('x-api-key: "k1", k2', 'x-api-key: ***'),
            ('x-api-key: k1, "k2"', 'x-api-key: ***'),
            ('x-api-key: k1, "k2", k3', 'x-api-key: ***'),
            ("x-api-key: k1, (k2), k3", "x-api-key: ***), k3"),
        ):
            assert tors.scrub_log_text(text, ["api_key_headers"]) == expected, text
        assert (
            tors.scrub_log_text("Authorization: Bearer k1, k2", ["auth_headers_strict"])
            == "Authorization: Bearer ***, k2"
        )
        assert tors.scrub_log_text("x-api-key: k1, k2") == "x-api-key: k1, k2"

    def test_scrub_log_text_uri_query_headers_and_correlation_status_tails(
        self,
    ) -> None:
        # docs/api.md URI-query header boundaries, active-owner api_key
        # delegation, narrow HTTP status diagnostics, and correlation tails.
        for name in (
            "x-goog-api-key",
            "x_goog_api_key",
            "x-api-key",
            "x_api_key",
            "api-key",
            "api_key",
        ):
            text = f"GET https://x/v1?{name}=tok_secret rejected"
            expected = f"GET https://x/v1?{name}=*** rejected"
            for rules in (["api_key_headers"], "all"):
                assert tors.scrub_log_text(text, rules) == expected, (name, rules)
                assert tors.scrub_log_text(expected, rules) == expected, (name, rules)
        for name in ("proxy-authorization", "proxy_authorization", "authorization"):
            text = f"GET https://x/v1?{name}=tok_secret rejected"
            expected = f"GET https://x/v1?{name}=***"
            for rules in (["auth_headers_strict"], "all"):
                assert tors.scrub_log_text(text, rules) == expected, (name, rules)
                assert tors.scrub_log_text(expected, rules) == expected, (name, rules)
        for text, rules, expected in (
            (
                "GET https://x/v1?x-api-key=tok_secret (401 Unauthorized)",
                "all",
                "GET https://x/v1?x-api-key=*** (401 Unauthorized)",
            ),
            (
                'GET https://x/v1?api_key=S "401 Unauthorized"',
                ["api_key_headers"],
                'GET https://x/v1?api_key=*** "401 Unauthorized"',
            ),
            (
                "GET https://x/v1?authorization=Bearer%20tok_secret rejected",
                ["auth_headers_strict"],
                "GET https://x/v1?authorization=***",
            ),
            (
                "GET https://x/v1?authorization=Bearer tok123\\trejected",
                ["auth_headers_strict"],
                "GET https://x/v1?authorization=Bearer ***\\trejected",
            ),
            (
                "?authorization=tok, retrying",
                ["auth_headers_strict"],
                "?authorization=***",
            ),
            (
                "?authorization=tok1,tok2 rejected",
                ["auth_headers_strict"],
                "?authorization=***",
            ),
            (
                "GET https://x/v1?authorization=Bearer tok123\trejected",
                ["auth_headers_strict"],
                "GET https://x/v1?authorization=Bearer ***\trejected",
            ),
            (
                "GET https://x/v1?api_key=tok, retrying",
                ["api_key_headers"],
                "GET https://x/v1?api_key=***, retrying",
            ),
            (
                r"GET https://x?api_key=\tSECRETMARK42",
                ["api_key_headers"],
                r"GET https://x?api_key=\t***",
            ),
            (
                r"GET https://x?api_key=\tSECRETMARK42",
                None,
                "GET https://x?api_key=***",
            ),
            (
                r"GET https://x?authorization=\tBearer SECRETMARK42",
                ["auth_headers_strict"],
                r"GET https://x?authorization=\tBearer ***",
            ),
            (
                "?api_key=*** rejected",
                ["api_key_headers"],
                "?api_key=*** rejected",
            ),
            (
                "?api_key=*** rejected",
                "all",
                "?api_key=*** rejected",
            ),
            (
                'GET https://x?api_key="a&token=secret" rejected',
                "all",
                'GET https://x?api_key="***" rejected',
            ),
            (
                'GET https://x?api_key="tok_secret"SECRETMARK rejected',
                "all",
                "GET https://x?api_key=*** rejected",
            ),
            (
                'GET https://x?api_key="a"SECRETMARK;password=secret", "status": 401',
                "all",
                'GET https://x?api_key=***", "status": 401',
            ),
        ):
            assert tors.scrub_log_text(text, rules) == expected, text
            assert tors.scrub_log_text(expected, rules) == expected, text
        fixed = "?api_key=***"
        for rules in (["api_key_headers"], "all"):
            assert tors.scrub_log_text(fixed, rules) is fixed, rules
        for rules in (None, ["uri_query_creds_extended"], ["uri_query_creds_bare"]):
            assert tors.scrub_log_text(fixed, rules) is not fixed, rules
        assert tors.scrub_log_text(fixed, ["uri_query_creds"]) is fixed
        for text, expected in (
            (
                '{"url": "https://x?api_key=tok", "status": 401}',
                '{"url": "https://x?api_key=***", "status": 401}',
            ),
            (
                '{"url":"https://x?api_key=abc;password=secret", "status": 401}',
                '{"url":"https://x?api_key=***", "status": 401}',
            ),
        ):
            for rules in (["api_key_headers"], "all"):
                out = tors.scrub_log_text(text, rules)
                assert out == expected, text
                assert json.loads(out) == json.loads(expected), text
                assert "secret" not in out, text
        compact = '{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}'
        compact_expected = (
            '{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}'
        )
        out = tors.scrub_log_text(compact, "all")
        assert out == compact_expected, compact
        assert json.loads(out) == json.loads(compact_expected), compact
        assert "secret" not in out, compact
        assert (
            tors.scrub_log_text(
                "curl -H 'GET https://x/v1?api_key=tok_secret' https://y", "all"
            )
            == "curl -H 'GET https://x/v1?api_key=***' https://y"
        )
        token = "Bearer~2cfeea2142b1"
        correlation = f"Authorization: {token} :: 401"
        for rules in (["auth_headers_strict"], "all"):
            assert tors.scrub_log_text(correlation, rules) == correlation, rules
        for suffix in (
            " :: 401 Unauthorized",
            " :: 401, retrying",
            " :: 401; retrying",
            " :: 401 :: 502",
            " rejected",
            " :: status=401",
        ):
            text = f"Authorization: {token}{suffix}"
            assert tors.scrub_log_text(text, "all") == text, suffix
        assert (
            tors.scrub_log_text(f"Authorization: {token}&hunter2secret", "all")
            == f"Authorization: {token}&***"
        )
        for text, expected in (
            (f"Authorization: {token} Bearer secret_token_123456", f"Authorization: {token} ***"),
            (
                f"Authorization: {token} github~0123456789ab&hunter2secret",
                f"Authorization: {token} ***",
            ),
            (f"Authorization: {token} ***secret", f"Authorization: {token} ***"),
            (f"Authorization: {token} :: SECRETMARK42", f"Authorization: {token} ***"),
            (f"Authorization: {token} :: 401 : ) )SECRETMARK42", f"Authorization: {token} ***"),
        ):
            assert tors.scrub_log_text(text, "all") == expected, text
        assert (
            tors.scrub_log_text(f"Authorization: {token} Cookie: sid=secret123", "all")
            == f"Authorization: {token} Cookie: ***"
        )
        assert (
            tors.scrub_log_text(
                f"Authorization: {token} Cookie: sid=secret123", ["auth_headers_strict"]
            )
            == f"Authorization: {token} ***"
        )
        for rules in (
            ["auth_headers"],
            ["auth_headers_extended"],
            ["auth_headers_strict"],
            "all",
        ):
            literal = "Authorization: Bearer super_secret_token_987654321 :: 401"
            assert tors.scrub_log_text(literal, rules) == "Authorization: Bearer *** :: 401", rules
            assert (
                tors.scrub_log_text("Authorization: Bearer *** :: 401", rules)
                == "Authorization: Bearer *** :: 401"
            ), rules
        for text, rules, expected in (
            ('{"Authorization": "Bearer~2cfeea2142b1 :: 401"}', "all", '{"Authorization": "***"}'),
            (
                "curl -H 'Authorization: Bearer~2cfeea2142b1 :: 401' https://x",
                "all",
                "curl -H 'Authorization: ***' https://x",
            ),
            ("Authorization: Bearer : ) )SECRETMARK42", "all", "Authorization: Bearer ***"),
            ("Authorization: Bearer :&&SECRETMARK42", "all", "Authorization: Bearer ***"),
            ("Authorization: Bearer : ]SECRETMARK42", "all", "Authorization: Bearer ***"),
            ("x-api-key: : ) )SECRETMARK42", ["api_key_headers"], "x-api-key: ***"),
        ):
            assert tors.scrub_log_text(text, rules) == expected, text

    def test_scrub_log_text_auth_header_strict_boundary_examples(self) -> None:
        # docs/api.md's auth_headers_strict bullet, pinned byte-exact: a
        # known-scheme credential ends at the RFC 9110 single-credential
        # boundary, so trailing diagnostic prose survives while nested,
        # unclosed, and closer-led shapes stay fail-closed.
        assert len(tors.AUTH_HEADER_SCHEMES) == 19
        assert tors.AUTH_HEADER_SCHEMES[-1] == "Hawk"
        for text, expected in (
            (
                "Authorization: Bearer super-secret-jwt db connection dropped",
                "Authorization: Bearer *** db connection dropped",
            ),
            (
                "Authorization: Digest response=deadbeef db connection dropped",
                "Authorization: Digest *** db connection dropped",
            ),
            (
                'Authorization: Hawk id="abc", mac="secret" db connection dropped',
                "Authorization: Hawk *** db connection dropped",
            ),
            (
                'Authorization: Bearer "secret" db prose',
                "Authorization: Bearer *** db prose",
            ),
            ('Authorization: Bearer "unclosed secret', "Authorization: Bearer ***"),
            ("Authorization: Bearer )secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer Bearer 1234567890", "Authorization: Bearer ***"),
            ("Authorization: Bearer Token status=500", "Authorization: Bearer ***"),
            ("Authorization: Bearer Token expired", "Authorization: Bearer ***"),
            # An exact *** and a correlation token are the whole credential, so
            # both are one-round fixed points; a glued suffix masks whole.
            ("Authorization: Bearer ***", "Authorization: Bearer ***"),
            (
                "Authorization: Bearer github~abc1234def56",
                "Authorization: Bearer github~abc1234def56",
            ),
            ("Authorization: Bearer ***secret", "Authorization: Bearer ***"),
            (
                "Authorization: Bearer github~abc1234def56secret",
                "Authorization: Bearer ***",
            ),
        ):
            assert tors.scrub_log_text(text, ["auth_headers_strict"]) == expected, text
        # The scheme-less and unknown-scheme values the table does not vouch
        # for keep failing closed, with the documented grammar exceptions.
        for text, expected in (
            ('Authorization: Signature id="abc",mac="SECRET"', "Authorization: ***"),
            ("Authorization: Signature id=abc, mac=SECRET", "Authorization: ***"),
            (
                'Authorization: Signature id="unclosed,mac="SECRET',
                "Authorization: ***",
            ),
            ('Authorization: CustomScheme token="SECRET"', "Authorization: ***"),
            ("Authorization: opaque_tok status=500", "Authorization: ***"),
            ("Authorization: my_secret_token ***", "Authorization: ***"),
            (
                '{"Authorization": "Bearer *** secret"}',
                '{"Authorization": "Bearer ***"}',
            ),
            ("Authorization: *** trailing", "Authorization: *** ***"),
        ):
            assert tors.scrub_log_text(text, ["auth_headers_strict"]) == expected, text
        # The disclosed residual class: material after a resolved credential is
        # indistinguishable from prose, so it stays under the strict lane.
        for text, expected in (
            (
                "Authorization: Bearer secret1 secret2",
                "Authorization: Bearer *** secret2",
            ),
            (
                "Authorization: Bearer *** secretmaterial",
                "Authorization: Bearer *** secretmaterial",
            ),
            (
                'Authorization: Bearer *** "secret"',
                'Authorization: Bearer *** "secret"',
            ),
            (
                "Authorization: Bearer github~abc1234def56 trailing",
                "Authorization: Bearer github~abc1234def56 trailing",
            ),
            (
                "Authorization: Bearer CustomScheme secret-value",
                "Authorization: Bearer *** secret-value",
            ),
            (
                "Proxy-Authorization: Digest dXNlcjpwYXNz api_\u212aey=hunter2",
                "Proxy-Authorization: Digest *** api_\u212aey=hunter2",
            ),
        ):
            assert tors.scrub_log_text(text, ["auth_headers_strict"]) == expected, text
        # An auth lane selected alongside the strict one masks the credential
        # the strict lane leaves behind its disclosed residual, and a staged
        # CompiledRedactor applies each stage once instead of reaching the
        # public multi-round fixed point.
        nested = "Authorization: Bearer *** Bearer 1234567890"
        assert tors.scrub_log_text(nested, ["auth_headers_strict"]) is nested
        assert (
            tors.scrub_log_text(nested, "all")
            == "Authorization: Bearer *** Bearer ***"
        )
        staged = tors.CompiledRedactor(
            [
                tors.Rule.builtin("extended", "log:auth_headers_extended", stage=0),
                tors.Rule.builtin("strict", "log:auth_headers_strict", stage=1),
            ]
        )
        for text, staged_output, strict_output in (
            (
                "Authorization: Bearer Token status=500",
                "Authorization: Bearer *** status=500",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token mac=secret",
                "Authorization: Bearer *** mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token Bearer: abcdef",
                "Authorization: Bearer *** Bearer: abcdef",
                "Authorization: Bearer *** abcdef",
            ),
        ):
            assert staged.scrub(text) == staged_output, text
            assert (
                tors.scrub_log_text(text, ["auth_headers_strict"]) == strict_output
            ), text

    def test_scrub_log_text_auth_header_strict_unknown_scheme_examples(self) -> None:
        # docs/api.md's `auth_headers_strict` bullet on the unknown-scheme
        # fail-closed boundary: a bare comma-OWS list and a bare first token's
        # non-anchor field mask whole, while comma-only values, record-tail
        # commas, the known-scheme comma boundary, repr quotes, and query `&`
        # keep their documented shapes.
        for text, expected in (
            ("Authorization: CustomScheme k1, k2", "Authorization: ***"),
            ("Authorization: CustomScheme k1, status=200", "Authorization: ***"),
            ("Authorization: opaque_tok status=200", "Authorization: ***"),
            (
                "Authorization: CustomScheme token=secret status=200",
                "Authorization: *** status=200",
            ),
            (
                "Authorization: CustomScheme k1, k2 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: opaque_tok access_token=secret",
                "Authorization: ***",
            ),
            ("Authorization: opaque_tok, next=1", "Authorization: ***, next=1"),
            ("Authorization: ,,", "Authorization: ,,"),
            ("Authorization: Bearer k1, k2", "Authorization: Bearer ***, k2"),
            ("Authorization: Bearer abc==", "Authorization: Bearer ***"),
            ("Authorization: CustomScheme dXNlcjpwYXNz=", "Authorization: ***"),
            ("Authorization: CustomScheme dXNlcjpwYXNz==", "Authorization: ***"),
            (
                "Error('failed Authorization: opaque_tok' status=200)",
                "Error('failed Authorization: ***' status=200)",
            ),
            ("Authorization: & status=200", "Authorization: & status=200"),
            (
                "Authorization=foo&bar token=secret",
                "Authorization=***&bar token=secret",
            ),
            ("Authorization: opaque_tok&next=1", "Authorization: ***&next=1"),
            ("Authorization: CustomScheme abc&", "Authorization: ***&"),
            ("Authorization: Cookie: sid=secret123", "Authorization: ***"),
            (
                "Authorization: Bearer x-api-key: secret123",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: access_token=prefix secret123",
                "Authorization: ***",
            ),
        ):
            assert tors.scrub_log_text(text, ["auth_headers_strict"]) == expected, text
            assert (
                tors.scrub_log_text(expected, ["auth_headers_strict"]) == expected
            ), f"not a fixed point: {expected}"
        # The padded token68 unification is class-wide: the api_key_headers
        # lane masks a padding-shaped element too (docs/api.md's padded
        # token68 disclosure).
        for text in ("x-api-key: prefix abc=", "x-api-key: prefix abc=="):
            assert tors.scrub_log_text(text, ["api_key_headers"]) == "x-api-key: ***"
        # Active-owner paired examples from docs/api.md.
        for text, rules, expected in (
            (
                "Authorization: Cookie: sid=secret123",
                ["auth_headers_strict", "cookie_headers"],
                "Authorization: Cookie: ***",
            ),
            (
                "Authorization: Bearer access_token=prefix",
                ["auth_headers_strict", "oauth_tokens"],
                "Authorization: Bearer access_token=***",
            ),
            (
                "Authorization: CustomScheme access_token=secret",
                "all",
                "Authorization: *** access_token=***",
            ),
            (
                "x-api-key: Cookie: "
                + '\"sid=secret123\"',
                ["api_key_headers"],
                "x-api-key: ***",
            ),
            (
                'x-api-key: Cookie: "sid=secret123"',
                ["api_key_headers", "cookie_headers"],
                'x-api-key: Cookie: "***"',
            ),
            (
                "x-api-key: access_token=secret123",
                ["api_key_headers", "oauth_tokens"],
                "x-api-key: access_token=***",
            ),
            (
                "x-api-key: access_token=prefix secret123",
                ["api_key_headers", "oauth_tokens"],
                "x-api-key: ***",
            ),
            (
                "x-api-key: Authorization: Bearer secret123",
                ["api_key_headers", "auth_headers_strict"],
                "x-api-key: Authorization: Bearer ***",
            ),
        ):
            assert tors.scrub_log_text(text, rules) == expected, text

    def test_scrub_log_text_documented_frame_punctuation_and_empty_quotes(self) -> None:
        # docs/api.md's strict punctuation, container-bracket, and empty-quote
        # grammar rows, pinned byte-exact with their fixed points and controls.
        strict = ["auth_headers_strict"]
        keys = ["api_key_headers"]
        for text, rules, expected in (
            ("Authorization: &mac=TOPSECRET123", strict, "Authorization: ***"),
            (
                "Authorization: &mac=TOPSECRET123&next=1",
                strict,
                "Authorization: ***&next=1",
            ),
            (
                "Authorization: &mac=TOPSECRET123 status=200",
                strict,
                "Authorization: *** status=200",
            ),
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                strict,
                "Authorization: Bearer ***",
            ),
            ("Authorization: & status=200", strict, "Authorization: & status=200"),
            ("authorization=&next=1", strict, "authorization=&next=1"),
            ("Authorization: opaque_tok&next=1", strict, "Authorization: ***&next=1"),
            (
                "Proxy-Authorization: ] mac=TOPSECRET123",
                strict,
                "Proxy-Authorization: ***",
            ),
            (
                "Proxy-Authorization: ] mac=TOPSECRET123 status=200",
                strict,
                "Proxy-Authorization: *** status=200",
            ),
            ("(Authorization: ) status=200", strict, "(Authorization: ) status=200"),
            (
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
                "all",
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
            ),
            (
                "[(Authorization: Bearer secret), (x-api-key: )] status=200",
                "all",
                "[(Authorization: Bearer ***), (x-api-key: )] status=200",
            ),
            ("(Authorization: )) status=200", strict, "(Authorization: ***"),
            (
                "if a < b, Proxy-Authorization: > mac=TOPSECRET123",
                strict,
                "if a < b, Proxy-Authorization: ***",
            ),
            (
                "log=[warn; Proxy-Authorization: ] mac=TOPSECRET123",
                strict,
                "log=[warn; Proxy-Authorization: ***",
            ),
            (
                "Authorization: Bearer , TOPSECRET123",
                strict,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer , TOPSECRET123 status=200",
                strict,
                "Authorization: Bearer *** status=200",
            ),
            (
                "Authorization: Bearer Token , TOPSECRET123",
                strict,
                "Authorization: Bearer ***, TOPSECRET123",
            ),
            ("Authorization: ;;", strict, "Authorization: ;;"),
            ("x-api-key: ;;", keys, "x-api-key: ;;"),
            ("x-api-key: ;&next=1", keys, "x-api-key: ***&next=1"),
            (
                "Authorization: ;&mac=TOPSECRET123",
                strict,
                "Authorization: ***&mac=TOPSECRET123",
            ),
            ("Authorization: ; &mac=TOPSECRET123", strict, "Authorization: ***"),
            ("Authorization: ; ] mac=TOPSECRET123", strict, "Authorization: ***"),
            (
                '{"msg": "Authorization: ""Zq9SecretMarker"}',
                strict,
                '{"msg": "Authorization: ***"}',
            ),
            (
                '{"msg": "x-api-key: ""Zq9SecretMarker"}',
                keys,
                '{"msg": "x-api-key: ***"}',
            ),
            (
                '{"msg": "Authorization: Bearer ""Zq9SecretMarker"}',
                strict,
                '{"msg": "Authorization: Bearer ***"}',
            ),
            (
                'curl -H "Authorization: ""Zq9SecretMarker"',
                strict,
                'curl -H "Authorization: ***"',
            ),
            ('Authorization: ) "" status=200', strict, "Authorization: ***"),
            (
                '(Authorization: ) "" status=200',
                strict,
                '(Authorization: ) "" status=200',
            ),
            ('Authorization: ) ""', strict, 'Authorization: ) ""'),
            (
                'Authorization: Bearer "" db prose',
                strict,
                'Authorization: Bearer "" db prose',
            ),
            (
                'Authorization: *** "" TOPSECRET123',
                strict,
                "Authorization: *** ***",
            ),
            (
                'Authorization: CustomScheme "" TOPSECRET123',
                strict,
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme k1, "value"',
                strict,
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme k1, "k2" extra_secret',
                strict,
                "Authorization: ***",
            ),
            (
                'authorization=CustomScheme k1, "k2" extra_secret&status=500',
                strict,
                "authorization=***&status=500",
            ),
            (
                "Authorization: Bearer Token &mac=TOPSECRET123",
                strict,
                "Authorization: Bearer *** &mac=TOPSECRET123",
            ),
            (
                "Authorization: *** &mac=TOPSECRET123",
                strict,
                "Authorization: *** &mac=TOPSECRET123",
            ),
        ):
            out = tors.scrub_log_text(text, rules)
            assert out == expected, f"{text!r} under {rules!r}: {out!r}"
            assert tors.scrub_log_text(out, rules) == out, f"{text!r} is not a fixed point"
            if "Zq9SecretMarker" in text:
                assert "Zq9SecretMarker" not in out
            if "TOPSECRET123" in text and "TOPSECRET123" not in expected:
                assert "TOPSECRET123" not in out

    def test_scrub_log_text_auth_header_strict_allow_prefixes_examples(self) -> None:
        # docs/api.md's allowlist section: allow_prefixes splits bare comma-OWS
        # list elements on the strict lane, while quoted values and #auth-param
        # lists stay one candidate that masks or exempts whole.
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "auth",
                    "log:auth_headers_strict",
                    allow_prefixes=["CustomScheme public-"],
                )
            ]
        )
        assert redactor.scrub("Authorization: CustomScheme public-a, secret-b") == (
            "Authorization: CustomScheme public-a, ***"
        )
        assert redactor.scrub('Authorization: CustomScheme "public-a, secret-b"') == (
            "Authorization: ***"
        )
        assert redactor.scrub("Authorization: CustomScheme public-a=1, secret-b=2") == (
            "Authorization: CustomScheme public-a=1, secret-b=2"
        )

    def test_scrub_log_text_ported_origin_boundaries(self) -> None:
        # docs/api.md's `uri_userinfo` bullet: a canonical port glued to a
        # `key=` field ends a bare origin there, while a port-shaped password,
        # an email-shaped username, a non-`key=` tail, and a non-canonical
        # port keep the documented outcome.
        for text in (
            "url=https://example.test:8080&email=ada@example.test",
            "url=https://example.test:8080;email=ada@example.test",
            "url=https://example.test:8080,email=ada@example.test",
        ):
            assert tors.scrub_log_text(text, ["uri_userinfo"]) is text, text
        assert (
            tors.scrub_log_text(
                "https://token@host:8080&email=ada@example.test",
                ["uri_userinfo_passwordless"],
            )
            == "https://***@host:8080&email=ada@example.test"
        )
        # Non-canonical port spellings do not rewind the userinfo-ending `@`.
        non_canonical = "https://token@host:08080&email=ada@example.test"
        assert tors.scrub_log_text(non_canonical, ["uri_userinfo_passwordless"]) is non_canonical
        assert (
            tors.scrub_log_text(non_canonical, ["uri_userinfo"])
            == "https://token@host:***@example.test"
        )
        assert (
            tors.scrub_log_text(non_canonical, ["uri_userinfo_full"])
            == "https://***@example.test"
        )
        for text, expected in (
            (
                "https://user:8080&email=ada@example.test",
                "https://user:8080&email=ada@example.test",
            ),
            (
                "https://user@contoso.com:8080&email=ada@example.test",
                "https://user@contoso.com:8080&email=ada@example.test",
            ),
            (
                "https://u:p@S3CRET:8080&k=v@host",
                "https://u:***@host",
            ),
            (
                "dsn=postgres://user:pass@db.internal:5432&email=ada@example.test",
                "dsn=postgres://user:***@example.test",
            ),
        ):
            assert tors.scrub_log_text(text, ["uri_userinfo"]) == expected, text
        # Percent-encoding the delimiter keeps the credential reading.
        assert (
            tors.scrub_log_text(
                "https://user:8080%26email=ada@example.test", ["uri_userinfo"]
            )
            == "https://user:***@example.test"
        )

    def test_scrub_log_text_uri_userinfo_full_boundaries(self) -> None:
        # docs/api.md's `uri_userinfo_full` bullet: the widest mode masks the
        # whole userinfo, truncates fail-closed only after a real candidate,
        # leaves empty authorities and non-URI userinfo alone, and leaves a
        # `host:port` authority alone unless a pathless one is glued to the
        # escaped `DETAIL:` marker that makes it indistinguishable from
        # `user:password`.
        for text, expected in [
            ("https://token@host", "https://***@host"),
            ("postgres://user:pass@host", "postgres://***@host"),
            ("https://u:p@ss\\nDETAIL:", "https://***\\nDETAIL:"),
            ("postgres://user:secret\\nDETAIL:", "postgres://***\\nDETAIL:"),
            ("https://token@h\\nDETAIL:", "https://***\\nDETAIL:"),
            (
                "https://example.com:8080\\nDETAIL:connection refused",
                "https://***\\nDETAIL:connection refused",
            ),
        ]:
            assert tors.scrub_log_text(text, ["uri_userinfo_full"]) == expected, text
        for text in (
            "https://example.com\\nDETAIL:",
            "https://@host\\nDETAIL:",
            "https://:\\nDETAIL:",
            "https://@host",
            "https://:@host",
            "mailto:a@b",
            "https://example.com:8080",
            "https://example.com:8080/api",
        ):
            assert tors.scrub_log_text(text, ["uri_userinfo_full"]) is text, text

    def test_scrub_log_text_bare_bearer_examples(self) -> None:
        # docs/api.md's `bare_bearer` bullet and its disclosed tradeoffs: a
        # hyphenated word after a capitalized scheme matches, lowercase prose
        # and a plain single word stay, and a header frame or an existing mask
        # never fires.
        assert (
            tors.scrub_log_text(
                "Bearer non-transferable under the license", ["bare_bearer"]
            )
            == "Bearer *** under the license"
        )
        for text in (
            "bearer status-secret",
            "bearer of bad news",
            "Bearer secretword",
            "Bearer Authorization: Bearer short",
            "Bearer ***",
            "Basic dXNlcjpwYXNz",
        ):
            assert tors.scrub_log_text(text, ["bare_bearer"]) is text, text

    def test_scrub_log_text_bare_bearer_punctuation_delimiter_examples(self) -> None:
        # docs/api.md's `bare_bearer` bullet on the widened right boundary: a
        # credential ends at prose punctuation (`!`, `?`, `#`, `&`, `|`), a
        # literal escaped whitespace spelling, or a direct `:` that closes the
        # phrase, while reserved `key:` anchors keep their name for the
        # downstream rules and each disclosed residual keeps its text.
        for text, expected in (
            ("upstream said Bearer abc123secret: token expired",
             "upstream said Bearer ***: token expired"),
            ("retry with Bearer abc123secret!", "retry with Bearer ***!"),
            ("Bearer abc123secret#", "Bearer ***#"),
            ("Bearer abc123secret?", "Bearer ***?"),
            ("Bearer abc123secret|", "Bearer ***|"),
            ("Bearer abc123secret!!", "Bearer ***!!"),
            (r"Bearer abc123secret\ntail", r"Bearer ***\ntail"),
            ("Bearer YWJjMTIz==:", "Bearer ***:"),
            ("Bearer YWJjMTIz==!", "Bearer ***!"),
            ('"Bearer abc123secret"!', '"Bearer ***"!'),
            ('"Bearer abc123secret"&k=v', '"Bearer ***"&k=v'),
            ("'Bearer abc123secret'#frag", "'Bearer ***'#frag"),
            # A direct colon ends the run when it closes the phrase.
            ("Bearer abc123secret: ", "Bearer ***: "),
            ("Bearer abc123secret:\n", "Bearer ***:\n"),
        ):
            assert tors.scrub_log_text(text, ["bare_bearer"]) == expected, text
        # Value content that only looks like a boundary: a colon followed by
        # token material, and the rejected characters that never end a run.
        for text in (
            "Bearer host:8080",
            "Bearer user:pass",
            "Bearer https://example.com",
            'Bearer key:"val"',
            "Bearer abc123secret:expired",
            'Bearer realm=`cmd`',
            "Bearer abc123secret@",
            "Bearer abc123secret%",
        ):
            assert tors.scrub_log_text(text, ["bare_bearer"]) is text, text
        # Reserved colon-anchored names keep their name, so opting in cannot
        # hide a value the downstream cookie, API-key, OAuth, and KV rules
        # already scrub (the hyphenated proxy spellings keep their anchor but
        # no full-preset lane masks the plain value behind them); the
        # underscore spellings are not reserved and mask as tokens.
        for text in (
            "Bearer access_token: secret",
            "Bearer Set-Cookie: sid=secret",
            "Bearer x-api-key: secret",
            "Bearer x-proxy-authorization: secret",
            "Bearer my-proxy-authorization: secret",
        ):
            assert tors.scrub_log_text(text, ["bare_bearer"]) is text, text
        # These hyphenated suffix spellings have no lane that owns their plain
        # values, so the surviving anchors must hold in the full preset too.
        for text in (
            "Bearer x-proxy-authorization: secret",
            "Bearer my-proxy-authorization: secret",
            "Bearer foo-authorization: secret",
        ):
            assert tors.scrub_log_text(text, "all") is text, text
        assert (
            tors.scrub_log_text("Bearer x-proxy_authorization: secret", ["bare_bearer"])
            == "Bearer ***: secret"
        )
        assert (
            tors.scrub_log_text("Bearer my_authorization: secret", ["bare_bearer"])
            == "Bearer ***: secret"
        )
        assert (
            tors.scrub_log_text("Bearer access_token: secret", "all")
            == "Bearer access_token: ***"
        )
        # The assignment anchors gained the auth and API-key header names:
        # the anchor survives so the header lanes under LOG_RULES_ALL still
        # mask the value behind it.
        assert (
            tors.scrub_log_text("Bearer x-api-key=!secret", "all")
            == "Bearer x-api-key=***"
        )
        assert (
            tors.scrub_log_text("Bearer api_key= secret", "all")
            == "Bearer api_key= ***"
        )
        # A punctuation delimiter or escaped whitespace after a closing quote
        # ends the value only inside a frame that matches the scheme's opening
        # quote, so an unframed challenge parameter stays whole.
        assert (
            tors.scrub_log_text(r'\"Bearer dG9rZW4=\"!', ["bare_bearer"])
            == r'\"Bearer ***\"!'
        )
        for text in (
            'Bearer realm="!admin"',
            'Bearer realm="#1"',
            'Bearer realm="&all"',
            r'Bearer realm="\nval"',
        ):
            assert tors.scrub_log_text(text, ["bare_bearer"]) is text, text

    def test_scrub_log_text_bare_bearer_residual_examples(self) -> None:
        # docs/api.md's and SECURITY.md's disclosed residuals: the lexical
        # boundaries the lane cannot cross, pinned so a silent widening is a
        # visible failure.
        # Under LOG_RULES_DEFAULT an unencoded space ends the query value at
        # the space, leaving the token exposed; the opt-in lane or
        # percent-encoding closes it.
        query = "url=https://api.test/cb?auth=Bearer abc123secret&"
        default_out = tors.scrub_log_text(query)
        assert default_out == "url=https://api.test/cb?auth=*** abc123secret&"
        assert "abc123secret" in default_out
        assert (
            tors.scrub_log_text(query, "all")
            == "url=https://api.test/cb?auth=*** ***&"
        )
        assert "abc123secret" not in tors.scrub_log_text(query, "all")
        assert (
            tors.scrub_log_text("url=https://api.test/cb?auth=Bearer%20abc123secret&")
            == "url=https://api.test/cb?auth=***&"
        )
        # A colon immediately before a closing quote does not close the
        # phrase, and an unreserved token-shaped key before a phrase-closing
        # colon masks the key, not the value.
        assert (
            tors.scrub_log_text('{"msg":"Bearer abc123secret:"}', ["bare_bearer"])
            == '{"msg":"Bearer abc123secret:"}'
        )
        assert (
            tors.scrub_log_text("Bearer custom_key: value", ["bare_bearer"])
            == "Bearer ***: value"
        )
        # A backtick never ends a run and never opens a quote frame.
        assert tors.scrub_log_text("Bearer abc123secret`", ["bare_bearer"]) == (
            "Bearer abc123secret`"
        )

    def test_scrub_log_text_assignment_anchors_and_presets_examples(self) -> None:
        # docs/api.md's assignment-anchor, escaped-frame, and string-preset
        # examples, pinned byte-exact.
        assert (
            tors.scrub_log_text('Bearer access_token="my-real-oauth-secret-value"', "all")
            == 'Bearer access_token="***"'
        )
        challenge = 'WWW-Authenticate: Bearer realm="admin", error="invalid_token"'
        assert tors.scrub_log_text(challenge, ["bare_bearer"]) == challenge
        assert tors.scrub_log_text(r"\"Bearer dG9rZW4=\"", ["bare_bearer"]) == r"\"Bearer ***\""
        assert tors.scrub_log_text("Bearer status-secret", "all") == "Bearer ***"

    def test_scrub_log_text_convergence_corner_is_final_in_one_call(self) -> None:
        # docs/api.md's one-call fixed-point contract: the corner needs
        # several internal rounds, but the first returned value is already
        # fully redacted and stable.
        text = "x://u:p&pwd=a/b&x@h"
        assert tors.scrub_log_text(text) == "x://u:***@h"
        assert tors.scrub_log_text(tors.scrub_log_text(text)) == "x://u:***@h"

    def test_scrub_log_text_auth_anchor_preservation_examples(self) -> None:
        # docs/api.md's auth anchor delegation and active-owner examples,
        # pinned byte-exact: strict subsumption, default owner closure, the
        # exact-*** fixed point, standalone non-regression, paired owner
        # preservation, mid-value PEM preservation, outer closers, and the
        # independent bare lanes.
        assert (
            tors.scrub_log_text("Authorization: Bearer x-api-key: secret123", "all")
            == "Authorization: Bearer x-api-key: ***"
        )
        assert (
            tors.scrub_log_text("Authorization: Bearer Cookie: sid=secret123")
            == "Authorization: Bearer Cookie: ***"
        )
        assert (
            tors.scrub_log_text("Authorization: Bearer ***Cookie: sid=secret123")
            == "Authorization: Bearer ***Cookie: ***"
        )
        assert (
            tors.scrub_log_text(
                "Authorization: Bearer Cookie:sid=secret123", ["auth_headers"]
            )
            == "Authorization: Bearer ***"
        )
        assert (
            tors.scrub_log_text(
                "Authorization: Bearer Cookie:sid=secret123",
                ["auth_headers", "cookie_headers"],
            )
            == "Authorization: Bearer Cookie:***"
        )
        assert (
            tors.scrub_log_text(
                "Authorization: Bearer tok/-----BEGIN PRIVATE KEY-----\n"
                "BODY\n-----END PRIVATE KEY-----"
            )
            == "Authorization: Bearer ***"
        )
        assert (
            tors.scrub_log_text("Authorization: Bearer access_token : secret123")
            == "Authorization: Bearer access_token : ***"
        )
        for text in (
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer x-api-key=secret123",
            "Authorization: Bearer Authorization=opaque_tok",
        ):
            assert tors.scrub_log_text(text) == "Authorization: Bearer ***", text
        assert (
            tors.scrub_log_text(
                "Authorization: Cookie: plainsecretvalue", ["auth_headers_strict"]
            )
            == "Authorization: ***"
        )
        assert (
            tors.scrub_log_text(
                "Bearer abcdef123456/-----BEGIN PRIVATE KEY-----", ["bare_bearer"]
            )
            == "Bearer ***/-----BEGIN PRIVATE KEY-----"
        )
        assert (
            tors.scrub_log_text("(Authorization: Bearer abcdef123456)", "all")
            == "(Authorization: Bearer ***)"
        )
        assert (
            tors.scrub_log_text("bearer foo-bearer ab1234", "all") == "bearer *** ***"
        )

    def test_scrub_log_text_auth_headers_bare_scheme_examples(self) -> None:
        # docs/api.md's auth_headers bullet, pinned byte-exact: behind the
        # header name the scheme identifies the credential, while a bare
        # scheme has no frame, so the value must clear 16 UTF-8 bytes and
        # carry an ASCII digit — prose and short credentials stay.
        assert tors.scrub_log_text("Bearer ghp_0123456789abcdef", ["auth_headers"]) == (
            "Bearer ***"
        )
        for text in ["bearer of bad news", "Basic dXNlcjpwYXNz"]:
            assert tors.scrub_log_text(text, ["auth_headers"]) is text, text

    def test_scrub_log_text_auth_header_name_and_separator_examples(self) -> None:
        # docs/api.md's auth_headers bullet on the proxy spellings and the
        # flattened `key=value` separator.
        assert (
            tors.scrub_log_text("proxy_authorization: Bearer x", ["auth_headers"])
            == "proxy_authorization: Bearer ***"
        )
        assert (
            tors.scrub_log_text("proxy_authorization=Bearer x", ["auth_headers"])
            == "proxy_authorization=Bearer ***"
        )
        assert (
            tors.scrub_log_text("authorization=Bearer abc&next=1", ["auth_headers"])
            == "authorization=Bearer ***&next=1"
        )
        for text in ["my_proxy_authorization: Bearer x", "my_authorization=Bearer x"]:
            assert tors.scrub_log_text(text, ["auth_headers"]) is text, text

    def test_scrub_log_text_composed_value_examples(self) -> None:
        # docs/api.md's fixed-point and composed-value examples: an
        # already-masked value keeps the canonical punctuation after it, and a
        # value that is already one `scrub_secrets` correlation token is left
        # alone rather than masked again.
        assert tors.scrub_log_text("dict(password='secret')") == "dict(password=***)"
        assert (
            tors.scrub_log_text("access_token=***, next=1", ["uri_query_creds_bare"])
            == "access_token=***, next=1"
        )
        for text in (
            "?sig=AKIA~d46f248e6407&next=1",
            "password='AKIA~d46f248e6407'",
            "Authorization: Bearer~72035ff4e252",
        ):
            assert tors.scrub_log_text(text) == text, text

    def test_scrub_log_text_cookie_headers_and_aws_secret_examples(self) -> None:
        assert tors.scrub_log_text("Cookie: sid=abc; theme=dark") == "Cookie: ***"
        assert (
            tors.scrub_log_text(
                'Set-Cookie: sid="abc"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly'
            )
            == "Set-Cookie: ***"
        )
        assert (
            tors.scrub_log_text(
                "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            )
            == "AWS_SECRET_ACCESS_KEY=***"
        )
        for text in ["cookie: chocolate chip", '{"cookie": "enabled"}']:
            assert tors.scrub_log_text(text) is text, text

    def test_scrub_log_text_quoted_strict_header_list_examples(self) -> None:
        # docs/api.md's quoted and mixed strict header list examples for both
        # `api_key_headers` and `auth_headers_strict`, including preserved
        # prefixes, wrapper quotes, escaped openers, and the closer-led control.
        keys = ["api_key_headers"]
        strict = ["auth_headers_strict"]
        for text, rules, expected in (
            ('x-api-key: "KEY_ONE", "KEY_TWO"', keys, "x-api-key: ***"),
            ("x-api-key: k1, \"k2\"", keys, "x-api-key: ***"),
            ('x-api-key: k1, "k2", k3', keys, "x-api-key: ***"),
            ('x-api-key: k1, " secret"', keys, "x-api-key: ***"),
            ("x-goog-api-key: k1,k1; \"k2\",\"k2\"", keys, "x-goog-api-key: ***"),
            ('x-api-key: "***", "KEY_TWO"', keys, 'x-api-key: "***", ***'),
            ('x-api-key: "***", "***"', keys, 'x-api-key: "***", "***"'),
            ('x-api-key: "KEY_ONE"extra', keys, "x-api-key: ***"),
            ("x-api-key: \"KEY_ONE\"extra, \"KEY_TWO\"", keys, "x-api-key: ***"),
            (
                "curl -H 'x-api-key: \"KEY_ONE\"' https://x",
                keys,
                "curl -H 'x-api-key: \"***\"' https://x",
            ),
            (
                "curl -H 'x-api-key: \"KEY_ONE\", status=500' https://x",
                keys,
                "curl -H 'x-api-key: \"***\", status=500' https://x",
            ),
            (
                "curl -H 'x-api-key: \"KEY_ONE\", \"KEY_TWO\"' https://x",
                keys,
                "curl -H 'x-api-key: ***' https://x",
            ),
            (
                "curl -H 'x-api-key: \"KEY_ONE\"extra' https://x",
                keys,
                "curl -H 'x-api-key: ***' https://x",
            ),
            (r"r'x-api-key: k1, \"k2\"'", keys, "r'x-api-key: ***'"),
            (r"r'x-api-key: k1, \"secret'", keys, "r'x-api-key: ***'"),
            (r"r'x-api-key: k1, \"'", keys, r"r'x-api-key: ***, \"'"),
            (r"x-api-key: k1, \"", keys, r"x-api-key: ***, \""),
            ("x-api-key: k1, (k2), k3", keys, "x-api-key: ***), k3"),
            ('Authorization: "KEY_ONE", "KEY_TWO"', strict, "Authorization: ***"),
            ('Authorization: k1, "k2"', strict, "Authorization: ***"),
            ('Authorization: CustomScheme k1, "k2"', strict, "Authorization: ***"),
            (
                'Authorization: CustomScheme k1, "a status=SECRET"',
                strict,
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme k1, "value"',
                strict,
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme k1, "k2" extra_secret',
                strict,
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme k1, "next": "safe"}',
                strict,
                'Authorization: ***, "next": "safe"}',
            ),
            ("Authorization: ***, \"k2\"", strict, "Authorization: ***, ***"),
        ):
            out = tors.scrub_log_text(text, rules)
            assert out == expected, (text, rules)
            assert tors.scrub_log_text(out, rules) == out, text
            for marker in ("KEY_ONE", "KEY_TWO", "extra_secret"):
                if marker not in expected:
                    assert marker not in out, text

    def test_scrub_log_text_cookie_comma_joined_quoted_examples(self) -> None:
        # docs/api.md's `cookie_headers` bullet: comma-joined quoted cookies mask
        # whole, quoted-key record boundaries and newlines stay intact, and an
        # unprovable suffix is fail-closed.
        cookie = ["cookie_headers"]
        for text, expected in (
            ('Cookie: theme="dark", session=SECRETVALUE', "Cookie: ***"),
            ('Cookie: a="1", b="SECRET", c=SECRET2', "Cookie: ***"),
            ('Cookie: a="foo\', bar", b=SECRET', "Cookie: ***"),
            (
                'Cookie: prefs="v1", "opaque_cookie_val", session=SECRETVALUE',
                "Cookie: ***",
            ),
            ('Cookie: theme="dark", "user": "ada"', 'Cookie: ***, "user": "ada"'),
            ('Cookie: theme="dark", status=500', "Cookie: ***"),
            (
                'Cookie: theme="dark"\r\nHost: example.com',
                "Cookie: ***\r\nHost: example.com",
            ),
            (
                r'Cookie: theme="a\\", session=SECRET',
                "Cookie: ***",
            ),
        ):
            out = tors.scrub_log_text(text, cookie)
            assert out == expected, text
            assert tors.scrub_log_text(out, cookie) == out, text
            assert "SECRET" not in out, text
        json_text = '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}'
        json_out = tors.scrub_log_text(json_text, cookie)
        assert json_out == '{"msg": "hdr Cookie: ***", "user": "ada"}'
        assert json.loads(json_out) == {"msg": "hdr Cookie: ***", "user": "ada"}
        repr_text = "{'msg': 'hdr Cookie: theme=\"dark\", session=SECRET', 'user': 'ada'}"
        repr_out = tors.scrub_log_text(repr_text, cookie)
        assert repr_out == "{'msg': 'hdr Cookie: ***', 'user': 'ada'}"
        assert ast.literal_eval(repr_out) == {"msg": "hdr Cookie: ***", "user": "ada"}

    def test_scrub_log_text_serialized_header_array_examples(self) -> None:
        # docs/api.md's serialized multi-value header array section: every
        # documented lane and serializer round-trips, per-element
        # allowlists/replacements/max_spans apply, and the explicit deferrals
        # stay pinned to their legacy results.
        for text, rules, expected in (
            (
                '{"x-api-key": ["TOPSECRET1231", "TOPSECRET1232"], "user": "ada"}',
                ["api_key_headers"],
                '{"x-api-key": ["***", "***"], "user": "ada"}',
            ),
            (
                '{"set-cookie": ["session=TOPSECRET123; Path=/", "user": "ada"}',
                ["cookie_headers"],
                '{"set-cookie": ["***", "user": "ada"}',
            ),
            (
                '{"set-cookie": ["session=TOPSECRET123; Path=/"], "user": "ada"}',
                ["cookie_headers"],
                '{"set-cookie": ["***"], "user": "ada"}',
            ),
            (
                "{'set-cookie': ['session=TOPSECRET123; Path=/'], 'user': 'ada'}",
                ["cookie_headers"],
                "{'set-cookie': ['***'], 'user': 'ada'}",
            ),
            (
                '{"cookie": ["analytics", "functional"]}',
                ["cookie_headers"],
                '{"cookie": ["analytics", "functional"]}',
            ),
            (
                '{"cookie": ["analytics", "session=SECRET"], "user": "ada"}',
                ["cookie_headers"],
                '{"cookie": ["analytics", "***"], "user": "ada"}',
            ),
            (
                '{"cookie": ["failed to parse Cookie: sid=SECRET", "a=1"]}',
                ["cookie_headers"],
                '{"cookie": ["failed to parse Cookie: ***", "***"]}',
            ),
            (
                '{"cookie": ["analytics", {"cookie": ["msg: Cookie: sid=SECRET"]}]}',
                ["cookie_headers"],
                '{"cookie": ["analytics", {"cookie": ["msg: Cookie: ***"]}]}',
            ),
            (
                '{"authorization": ["Bearer A", "Bearer B"], "user": "ada"}',
                ["auth_headers"],
                '{"authorization": ["Bearer ***", "Bearer ***"], "user": "ada"}',
            ),
            (
                '{"authorization": ["Bearer t1", "Custom t2"], "user": "ada"}',
                ["auth_headers_strict"],
                '{"authorization": ["Bearer ***", "***"], "user": "ada"}',
            ),
            (
                '{"authorization": ["DPoP t1", "prose"], "user": "ada"}',
                ["auth_headers_extended"],
                '{"authorization": ["DPoP ***", "prose"], "user": "ada"}',
            ),
            (
                '{"authorization": ["msg: Authorization: Bearer SECRET", "Bearer OTHER"]}',
                ["auth_headers"],
                '{"authorization": ["msg: Authorization: Bearer ***", "Bearer ***"]}',
            ),
            (
                '{"x-api-key": [123, null, true, false, "secret"], "user": "ada"}',
                ["api_key_headers"],
                '{"x-api-key": [123, null, true, false, "***"], "user": "ada"}',
            ),
            (
                '{"x-api-key": [{"token": "x"}], "user": "ada"}',
                ["api_key_headers"],
                '{"x-api-key": [{"token": "***"}], "user": "ada"}',
            ),
            (
                '{"x-api-key": ["A", "user": "ada"}',
                ["api_key_headers"],
                '{"x-api-key": ["***", "user": "ada"}',
            ),
            (
                '{"x-api-key": ["A",}',
                ["api_key_headers"],
                '{"x-api-key": ["***",}',
            ),
            (
                '{"x-api-key": []}',
                ["api_key_headers"],
                '{"x-api-key": []}',
            ),
            (
                '{"authorization": ["Bearer ***"]}',
                ["auth_headers"],
                '{"authorization": ["Bearer ***"]}',
            ),
            (
                '{"authorization": ["Bearer Cookie: sid=SECRET"]}',
                None,
                '{"authorization": ["Bearer Cookie: ***"]}',
            ),
        ):
            out = tors.scrub_log_text(text) if rules is None else tors.scrub_log_text(text, rules)
            assert out == expected, (text, rules)
            assert (
                tors.scrub_log_text(out) if rules is None else tors.scrub_log_text(out, rules)
            ) == out, text
        obj = {"x-api-key": ["a", "b"], "user": "ada"}
        expected_obj = {"x-api-key": ["***", "***"], "user": "ada"}
        serializers = {
            "compact": (json.dumps(obj), json.dumps(expected_obj)),
            "pretty_lf": (json.dumps(obj, indent=2), json.dumps(expected_obj, indent=2)),
            "pretty_crlf": (
                json.dumps(obj, indent=2).replace("\n", "\r\n"),
                json.dumps(expected_obj, indent=2).replace("\n", "\r\n"),
            ),
            "repr": (repr(obj), repr(expected_obj)),
            "depth1": (json.dumps(json.dumps(obj)), json.dumps(json.dumps(expected_obj))),
            "repr_dumps": (repr(json.dumps(obj)), repr(json.dumps(expected_obj))),
            "depth2": (
                repr({"payload": json.dumps(obj, indent=2)}),
                repr({"payload": json.dumps(expected_obj, indent=2)}),
            ),
        }
        for serializer, (text, expected) in serializers.items():
            out = tors.scrub_log_text(text, ["api_key_headers"])
            assert out == expected, serializer
            assert tors.scrub_log_text(out, ["api_key_headers"]) == out, serializer
            if serializer in ("compact", "pretty_lf", "pretty_crlf"):
                assert json.loads(out) == expected_obj
            elif serializer in ("repr",):
                assert ast.literal_eval(out) == expected_obj
            elif serializer == "depth1":
                assert json.loads(json.loads(out)) == expected_obj
            elif serializer == "repr_dumps":
                assert json.loads(ast.literal_eval(out)) == expected_obj
            else:
                assert json.loads(ast.literal_eval(out)["payload"]) == expected_obj
        allowed = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "keys",
                    "log:api_key_headers",
                    allow_prefixes=["public-"],
                    allow_exact=["also-ok"],
                )
            ]
        )
        allowed_text = '{"x-api-key": ["public-a", "secret-1", "also-ok"], "user": "ada"}'
        assert allowed.scrub(allowed_text) == (
            '{"x-api-key": ["public-a", "***", "also-ok"], "user": "ada"}'
        )
        tight = tors.CompiledRedactor(
            [tors.Rule.builtin("keys", "log:api_key_headers")], max_spans=1
        )
        one = '{"x-api-key": ["secret-1"], "user": "ada"}'
        assert tight.scrub(one) == '{"x-api-key": ["***"], "user": "ada"}'
        two = '{"x-api-key": ["secret-1", "secret-2"], "user": "ada"}'
        with pytest.raises(ValueError, match="max_spans"):
            tight.scrub(two)
        tokenized = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "keys",
                    "log:api_key_headers",
                    replace=tors.Replace.token("tok"),
                )
            ]
        )
        token_text = '{"x-api-key": ["SECRETALPHA", "SECRETBETA"], "user": "ada"}'
        tokenized_out = json.loads(tokenized.scrub(token_text))["x-api-key"]
        assert tokenized_out[0] != tokenized_out[1]
        assert all(value.startswith("tok~") for value in tokenized_out)
        # The explicit out-of-scope deferral examples keep their legacy shapes.
        for text, rules, expected in (
            ('{"access_token": ["t1", "t2"]}', "all", '{"access_token": ***"t1", "t2"]}'),
            ("map[Set-Cookie:[x=1]]", "all", "map[Set-Cookie:[x=1]]"),
            ("x-api-key: [k1]", ["api_key_headers"], "x-api-key: ***]"),
            (
                "{'x-api-key': ('k1', 'k2')}",
                ["api_key_headers"],
                "{'x-api-key': ***)}",
            ),
            (
                '{"authorization": ["msg: Authorization: Bearer ***"]}',
                ["auth_headers"],
                '{"authorization": ["msg: Authorization: Bearer ***"]}',
            ),
        ):
            out = tors.scrub_log_text(text, rules)
            assert out == expected, (text, rules)
            assert tors.scrub_log_text(out, rules) == out, text

    def test_scrub_log_text_extended_key_set_examples(self) -> None:
        # docs/api.md's extended-key-set examples (uri_query_creds_extended,
        # the default chain's widest key set), pinned byte-exact: the
        # Azure-SAS/api-key shapes mask by default, and the base rule
        # selected explicitly still answers only the shared six.
        url = (
            "GET https://api.internal/v1?sv=2020&sig=sha%3Dabc&api_key=kk123"
            "&sas_token=tok&x=1"
        )
        assert tors.scrub_log_text(url) == (
            "GET https://api.internal/v1?sv=2020&sig=***&api_key=***&sas_token=***&x=1"
        )
        assert tors.scrub_log_text(
            "GET https://api.internal/v1?sig=sha%3Dabc&api_key=kk123",
            ["uri_query_creds"],
        ) == "GET https://api.internal/v1?sig=sha%3Dabc&api_key=kk123"

    def test_chunk_by_lines_log_windows(self) -> None:
        log = (
            "INFO boot\nINFO ready\n\nWARN disk at 90%\n"
            "ERROR io failure\nINFO retry ok\n\nINFO shutdown"
        )
        assert tors.chunk_by_lines(log, 2) == [(0, 20), (22, 55), (56, 84)]
        # the api.md chunk_by_lines_iter section's example, pinned directly
        # (not only transitively through the streaming-parity tests): the
        # iterator must yield the doc's literal list on the same `log`
        assert list(tors.chunk_by_lines_iter(log, 2)) == [(0, 20), (22, 55), (56, 84)]
        assert tors.chunk_by_lines(log, 2, overlap=1) == [
            (0, 20),
            (10, 38),
            (22, 55),
            (39, 69),
            (56, 84),
        ]
        # the overlap slice the doc calls out by content: the repeated
        # whole line plus the blank line riding along after it
        assert log[10:38] == "INFO ready\n\nWARN disk at 90%"

    def test_chunk_by_paragraphs_iter_minutes_windows(self) -> None:
        # docs/api.md's chunk_by_paragraphs_iter section, pinned the same
        # way: the literals the doc shows, list and iter spelling alike.
        minutes = (
            "Attendees: Ada, Grace, Edsger.\n\n"
            "Grace: parser rewrite halves latency.\n\n"
            "Edsger: spec drift question, unresolved.\n\n"
            "Next sync moves to Thursday."
        )
        assert tors.chunk_by_paragraphs(minutes, 2) == [(0, 69), (71, 141)]
        assert list(tors.chunk_by_paragraphs_iter(minutes, 2)) == [(0, 69), (71, 141)]
        assert list(tors.chunk_by_paragraphs_iter(minutes, 2, overlap=1)) == [
            (0, 69),
            (32, 111),
            (71, 141),
        ]
        # the overlap slice the doc calls out by content: the repeated
        # whole paragraph, the blank-line gap riding along after it, and
        # the next chunk's first paragraph
        assert minutes[32:111] == (
            "Grace: parser rewrite halves latency.\n\nEdsger: spec drift question, unresolved."
        )

    def test_chunk_hierarchical_thread(self) -> None:
        thread = (
            "Nathan: kicking off the sync.\n"
            "Priya: We briefed the U.S. team on the numbers. "
            "They asked for a follow-up meeting. The budget holds.\n"
            "Nathan: done."
        )
        assert tors.chunk_hierarchical(thread, 60, ["\n", None]) == [
            (0, 29),
            (30, 78),
            (78, 131),
            (132, 145),
        ]

    def test_minhash_near_dup_gate_example(self) -> None:
        # docs/api.md's minhash_signature section, the near-dup-gate
        # example: the agreement-fraction expression the doc shows, its
        # three pinned outputs (the head elements, the near pair's
        # estimate, the unrelated pair's zero), and the empty-set sentinel
        # row, re-derived against the built extension.
        original = (
            "The quarterly oil sample interval for field outages was adjusted after the "
            "bushing torque specifications changed. Maintenance windows now close within "
            "fourteen days. "
        )
        edited = (
            "The monthly oil sample interval for field outages was adjusted after the "
            "insulator torque specifications changed. Maintenance windows now close within "
            "fourteen days. "
        )
        unrelated = "Pack my box with five dozen liquor jugs."
        a = tors.minhash_signature(original)
        b = tors.minhash_signature(edited)
        u = tors.minhash_signature(unrelated)
        assert a[:3] == [151086443443351341, 59387643775660493, 132191052063639682]
        assert sum(x == y for x, y in zip(a, b, strict=True)) / len(a) == 0.6015625
        assert sum(x == y for x, y in zip(a, u, strict=True)) / len(a) == 0.0
        assert tors.minhash_signature("")[:3] == [
            18446744073709551615,
            18446744073709551615,
            18446744073709551615,
        ]

    def test_minhash_engines_bbit_and_weighted_examples(self) -> None:
        # docs/api.md's minhash_signature section additions (the
        # superminhash engine, b-bit compression, minhash_jaccard) and the
        # weighted sections, pinned byte-exact: the head rows, the
        # agreement estimates, the corrected b-bit estimate, the
        # frequency-aware weighted estimates, and the empty-multiset
        # sentinel, re-derived against the built extension.
        original = (
            "The quarterly oil sample interval for field outages was adjusted after the "
            "bushing torque specifications changed. Maintenance windows now close within "
            "fourteen days. "
        )
        edited = (
            "The monthly oil sample interval for field outages was adjusted after the "
            "insulator torque specifications changed. Maintenance windows now close within "
            "fourteen days. "
        )
        unrelated = "Pack my box with five dozen liquor jugs."
        a = tors.minhash_signature(original, method="superminhash")
        b = tors.minhash_signature(edited, method="superminhash")
        u = tors.minhash_signature(unrelated, method="superminhash")
        assert a[:3] == [4604327572203814138, 4597025172440591026, 4616236539331891061]
        assert sum(x == y for x, y in zip(a, b, strict=True)) / len(a) == 0.59375
        assert sum(x == y for x, y in zip(a, u, strict=True)) / len(a) == 0.0
        full_a = tors.minhash_signature(original)
        assert full_a[:3] == [151086443443351341, 59387643775660493, 132191052063639682]
        assert tors.minhash_jaccard(full_a, tors.minhash_signature(edited)) == 0.6015625
        masked_a = tors.minhash_signature(original, bits=8)
        assert masked_a[:3] == [45, 205, 130]
        assert len(masked_a) == 128
        assert tors.minhash_jaccard(masked_a, tors.minhash_signature(edited, bits=8), bits=8) == 0.6
        assert tors.minhash_jaccard(full_a, tors.minhash_signature(unrelated)) == 0.0
        # The weighted sections' example: the frequency-aware estimates
        # and the empty-multiset sentinel.
        c = tors.weighted_minhash_signature("waste oil sample", num_perm=128)
        d = tors.weighted_minhash_signature("waste waste waste oil oil sample", num_perm=128)
        binary_pair = zip(
            tors.minhash_signature("waste oil sample", shingle_size=1),
            tors.minhash_signature("waste waste waste oil oil sample", shingle_size=1),
            strict=True,
        )
        assert sum(x == y for x, y in binary_pair) / 128 == 1.0
        assert tors.minhash_weighted_jaccard(c, d) == 0.515625
        e = tors.weighted_minhash_signature("waste oil sample sludge", num_perm=128)
        assert tors.minhash_weighted_jaccard(c, e) == 0.765625
        assert tors.minhash_weighted_jaccard(c, c) == 1.0
        assert tors.weighted_minhash_signature("", num_perm=2) == [18446744073709551615] * 4

    def test_unescaped_scan_json_renderings(self) -> None:
        # docs/api.md's contains_unescaped/find_unescaped section, pinned
        # directly (the literals the doc shows, both spellings): the real
        # NUL escape and the literal text differ only in the backslash run
        # before the shared six bytes — offset 2 vs -1, True vs False.
        assert tors.find_unescaped(b'"a\\u0000b"', b"\\u0000") == 2
        assert tors.find_unescaped(b'"a\\\\u0000b"', b"\\u0000") == -1
        assert tors.contains_unescaped(b'"a\\\\u0000b"', b"\\u0000") is False
        assert tors.contains_unescaped(b'"a\\u0000b"', b"\\u0000") is True

    def test_utf8_byte_len_examples(self) -> None:
        # docs/api.md's utf8_byte_len section, pinned directly (the
        # literals the doc shows): the mixed-content example rows and the
        # byte-cap gate the section is motivated by, spelled at its
        # 64 KiB MAX_RESULT_BYTES boundary.
        assert tors.utf8_byte_len("caf\u00e9") == 5
        assert tors.utf8_byte_len("\U0001f600") == 4
        serialized_result = "k" * (64 * 1024 + 1)
        assert tors.utf8_byte_len(serialized_result) > 64 * 1024  # the gate trips
        serialized_result = "k" * 64 * 1024
        assert tors.utf8_byte_len(serialized_result) <= 64 * 1024  # the gate passes

    def test_utf16_byte_len_examples(self) -> None:
        # docs/api.md's utf16_byte_len section, pinned directly: the
        # example rows (BMP codepoints, the surrogate pair, the CJK row
        # whose UTF-8 count diverges) and the NVARCHAR(140) column-cap
        # gate the section is motivated by, spelled at its exact 280-byte
        # boundary (140 UTF-16 units).
        assert tors.utf16_byte_len("caf\u00e9") == 8
        assert tors.utf16_byte_len("\U0001f600") == 4
        assert tors.utf16_byte_len("\u6771\u4eac") == 4
        assert tors.utf8_byte_len("\u6771\u4eac") == 6  # the contrast the doc draws
        assert tors.utf16_byte_len("\u6771\u4eac") < tors.utf8_byte_len("\u6771\u4eac")
        s = "k" * 140  # exactly 140 units: the gate passes
        assert tors.utf16_byte_len(s) <= 280
        s = "k" * 140 + "\U0001f600"  # 141 units (the astral codepoint is a
        # PAIR): the gate trips
        assert tors.utf16_byte_len(s) > 280

    def test_strip_controls_mode_examples(self) -> None:
        # docs/api.md's strip_controls section, one literal per mode,
        # pinned byte-exact: the c0 example's trailing space is the
        # no-edge-strip contract, and the nonprintable example is the
        # ZWSP + NBSP collapse the mode exists for. The ANSI and deletion
        # examples pin the two newer policies against the same runtime.
        assert tors.strip_controls("score: 4\x00\x01great\x7f") == "score: 4 great "
        assert (
            tors.strip_controls("score\u200b: 4\u00a0great", mode="nonprintable")
            == "score : 4 great"
        )
        assert (
            tors.strip_controls("render\x1b[31mred\x1b[0m text", strip_ansi=True)
            == "renderred text"
        )
        assert (
            tors.strip_controls("line one\x00\x00line two", replacement="")
            == "line oneline two"
        )

    def test_b64_codec_examples(self) -> None:
        # docs/api.md's b64_encode_bytes and b64_decode sections: the four
        # encode modes' literals, the three decode-mode literals, and the
        # strict-padding-bits pair the sections show, pinned byte-exact. The
        # default-mode literals are the unchanged stdlib parity spellings.
        assert tors.b64_encode_bytes(b"foob") == "Zm9vYg=="
        assert tors.b64_encode_bytes(b"foob", padding=False) == "Zm9vYg"
        assert tors.b64_encode_bytes(b"\xfb\xff\xbf") == "+/+/"
        assert tors.b64_encode_bytes(b"\xfb\xff\xbf", urlsafe=True) == "-_-_"
        assert tors.b64_decode("Zm9vYg", padding=False) == b"foob"
        assert tors.b64_decode("Zg", padding=False) == b"f"
        assert tors.b64_decode("-_8", urlsafe=True, padding=False) == b"\xfb\xff"
        assert tors.b64_decode("Zg==", strict_padding_bits=True) == b"f"
        with pytest.raises(binascii.Error, match="Incorrect padding"):
            tors.b64_decode("Zh==", strict_padding_bits=True)

    def test_strip_unstorable_examples(self) -> None:
        # docs/api.md's strip_unstorable section, pinned byte-exact: the
        # storable-and-unchanged literal keeps object identity, and the
        # surrogate is deleted rather than replaced by U+FFFD.
        assert tors.strip_unstorable("line one\x00line two") == "line oneline two"
        unchanged = "keep \t\r\n and \ufffd"
        assert tors.strip_unstorable(unchanged) is unchanged
        assert tors.strip_unstorable("a\ud800b") == "ab"


    def test_scrub_log_text_unknown_scheme_frame_and_allowlist_examples(self) -> None:
        # docs/api.md's known-table, ambiguous whole-value, diagnostic-tail,
        # wrapper/escaped, and fused-allowlist worked examples.
        for rules in (None, ["auth_headers_extended"], ["auth_headers_strict"], "all"):
            assert tors.scrub_log_text(
                "Authorization: AWS4-HMAC-SHA256 tok123", rules
            ) == "Authorization: AWS4-HMAC-SHA256 ***", rules
            assert tors.scrub_log_text(
                "Authorization: ABCD4-HMAC-SHA256 tok123", rules
            ) == "Authorization: ***", rules
            assert tors.scrub_log_text(
                "Authorization: AbcdefGhijKlmnop status=200", rules
            ) == "Authorization: ***", rules
            assert tors.scrub_log_text(
                "Authorization: CustomSchemeSignature token=secret status=200",
                rules,
            ) == "Authorization: *** status=200", rules
        for rules in (None, ["auth_headers_extended"]):
            assert tors.scrub_log_text(
                "Authorization: CustomSchemeSignature tok123 :: 401", rules
            ) == "Authorization: *** :: 401", rules
            assert tors.scrub_log_text(
                "Authorization: CustomScheme token=secret status=200", rules
            ) == "Authorization: CustomScheme *** status=200", rules
            assert tors.scrub_log_text(
                '"Authorization: "CustomScheme SECRETALPHA123"', rules
            ) == '"Authorization: "CustomScheme ***"', rules
            assert tors.scrub_log_text(
                '{"msg": "Authorization: \\"CustomScheme SECRET123\\""}',
                rules,
            ) == '{"msg": "Authorization: \\"CustomScheme ***\\""}', rules
        for rules in (["auth_headers_strict"], "all"):
            assert tors.scrub_log_text(
                "Authorization: CustomScheme token=secret status=200", rules
            ) == "Authorization: *** status=200", rules
            assert tors.scrub_log_text(
                '"Authorization: "CustomScheme SECRETALPHA123"', rules
            ) == '"Authorization: ***"', rules
            assert tors.scrub_log_text(
                '{"msg": "Authorization: \\"CustomScheme SECRET123\\""}',
                rules,
            ) == '{"msg": "Authorization: \\"***\\""}', rules
        for rules in (
            ["auth_headers_extended"],
            ["auth_headers_strict"],
            "all",
        ):
            assert tors.scrub_log_text(
                '{"msg": "Authorization: \\"Bearer SECRET123\\""}', rules
            ) == '{"msg": "Authorization: \\"Bearer ***"}', rules
        assert json.loads(
            tors.scrub_log_text(
                '{"msg": "Authorization: \\"CustomScheme SECRET123\\""}',
                ["auth_headers_strict"],
            )
        ) == {"msg": 'Authorization: "***"'}

        text = "Authorization: CustomScheme public-a=1, secret-b=2"
        strict = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "auth",
                    "log:auth_headers_strict",
                    allow_prefixes=["CustomScheme public-"],
                )
            ]
        )
        assert strict.scrub(text) == text
        assert strict.scrub_report(text) == {
            "text": text,
            "counts": {},
            "spans": [],
        }
        fused = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "auth",
                    "log:all",
                    allow_prefixes=["CustomScheme public-"],
                )
            ]
        )
        assert fused.scrub(text) == "Authorization: CustomScheme ***"
        assert fused.scrub_report(text) == {
            "text": "Authorization: CustomScheme ***",
            "counts": {"auth": 1},
            "spans": [{"start": 28, "end": 50, "rule": "auth", "label": "auth"}],
        }


class TestHashingExamples:
    """docs/api.md's hashing-section examples, pinned the same way: the
    webhook-signature and ETag-check literals the doc shows are re-derived
    here against the built extension."""

    def test_webhook_signature_example(self) -> None:
        import hmac as hmac_module

        secret = "whsec_3f9d2a8c"
        payload = '{"event":"invoice.paid","id":"evt_88213","amount":4200}'
        expected = tors.hmac_sha256_hex(secret, payload)
        assert expected == "43ec3b86ee42fdcf9640ded30e94104b4a11b9fd43f1624b30471f7b13e76a12"
        assert hmac_module.compare_digest(expected, tors.hmac_sha256_hex(secret, payload))

    def test_etag_check_example(self) -> None:
        body = tors.normalize("line one  \n\n\n\nline two\r\n")
        assert body == "line one\n\nline two"
        assert tors.md5_hex(body) == "487f5cc2c45cc57e638d9fce8c33d95c"
        # the declared-ETag comparison the doc shows
        assert tors.md5_hex(body) == "487f5cc2c45cc57e638d9fce8c33d95c"

    def test_webhook_b64_signature_example(self) -> None:
        # the api.md raw-digest subsection's base64-signature webhook
        # example, pinned the same way: the digest spelling,
        # urlsafe-b64-encoded, and the compare_digest verification the doc
        # shows (never ==, in any signature-verification example)
        import base64
        import hmac as hmac_module

        secret = base64.b64decode("whsec_3f9d2a8c".partition("_")[2])
        # the doc spells this as a str + .encode("utf-8"); the literal here
        # is the same bytes
        signed_content = (
            b'msg_5fXn0.1731634200.{"event":"invoice.paid","id":"evt_88213","amount":4200}'
        )
        signature = base64.urlsafe_b64encode(tors.hmac_sha256_digest(secret, signed_content))
        assert signature == b"q8IyxOXFC_mgdZj-GSqtTl2vj3eTIgMM0HQQ-FfRQVw="
        assert hmac_module.compare_digest(
            signature,
            base64.urlsafe_b64encode(tors.hmac_sha256_digest(secret, signed_content)),
        )

    def test_advisory_lock_int_example(self) -> None:
        # the api.md digest-sliced advisory-lock int, pinned to the doc's
        # literal
        lock_id = int.from_bytes(tors.sha256_digest("tenant:42:resource:7")[:8], "big")
        assert lock_id == 15284293306093710542

    def test_labelled_derivation_chain_example(self) -> None:
        # the api.md labelled derivation chain, pinned to the doc's hex
        # literal
        root = b"root-key-material"
        subkey = tors.hmac_sha256_digest(
            tors.hmac_sha256_digest(root, "tors/db-session-key"), "user:42"
        )
        assert subkey.hex() == ("cc3ccddeaa0718afe52e67b9011b49dfe29ae01571495a75e17eea1f59f6e7b6")


class TestContentHashExamples:
    """docs/api.md's ``tors.content_hash`` section: the dedup-key example
    (equal content, any key order, one hash) and the cache-key example,
    their literal hex digests pinned the same way every other docs example
    here is (the README's "the output above is what they actually return"
    discipline)."""

    def test_dedup_key_example(self) -> None:
        a = {"title": "Q3 outage report", "severity": "high", "tags": ["grid", "north"]}
        b = {"tags": ["grid", "north"], "severity": "high", "title": "Q3 outage report"}
        assert tors.content_hash(a) == tors.content_hash(b)
        expected = "558be2127fa557b06ffd3dd0735697e14022546c969c6c37b01cf6278a178cf2"
        assert tors.content_hash(a) == expected

    def test_cache_key_example(self) -> None:
        request = {
            "model": "guss-9",
            "messages": [{"role": "user", "text": "Summarize the Q3 report."}],
        }
        expected = "b0df18f8e089f15fb56fa51c241151213e67b82e7b656de29b1bafedb3785464"
        assert tors.content_hash(request) == expected

    def test_jcs_spec_example(self) -> None:
        """The spec="jcs" spelling the section documents: byte-identical
        with hashlib.sha256 over canonical_json_jcs's text, distinct from
        the default spec's stdlib-form digest for the same object."""
        import hashlib

        obj = {"name": "café", "qty": 3, "price": 1.25, "tags": ["a", "b"]}
        assert tors.content_hash(obj, spec="jcs") == hashlib.sha256(
            tors.canonical_json_jcs(obj).encode("utf-8")
        ).hexdigest()
        assert tors.content_hash(obj) != tors.content_hash(obj, spec="jcs")


class TestCanonicalJsonJcsExamples:
    """docs/api.md's ``tors.canonical_json_jcs`` section: the sorted-keys,
    UTF-16-key-order, number-spelling, and hashing literals pinned
    byte-exact against the live extension, plus the documented async
    usage through the real tors.aio entry point."""

    def test_sorted_keys_example(self) -> None:
        assert tors.canonical_json_jcs({"b": 2, "a": 1}) == '{"a":1,"b":2}'

    def test_utf16_key_order_examples(self) -> None:
        # z (U+007A), é (U+00E9), 😀 (UTF-16 D83D DE00): the astral key's
        # surrogate code units keep it last.
        assert tors.canonical_json_jcs({"z": 1, "é": 2, "\U0001f600": 3}) == (
            '{"z":1,"é":2,"\U0001f600":3}'
        )
        # The section's sorting trap: ？ is U+FF1F, a smaller codepoint
        # than U+1F600, but its single UTF-16 unit (FF1F) sorts above
        # the astral key's first unit (D83D).
        assert tors.canonical_json_jcs({"？": 1, "\U0001f600": 2}) == (
            '{"\U0001f600":2,"？":1}'
        )

    def test_number_spellings_example(self) -> None:
        assert tors.canonical_json_jcs([-0.0, 0.1, 1e20, 1e21, 1e-7, 2**53 - 1]) == (
            "[0,0.1,100000000000000000000,1e+21,1e-7,9007199254740991]"
        )

    def test_content_hash_parity_example(self) -> None:
        import hashlib

        obj = {"name": "café", "qty": 3, "price": 1.25, "tags": ["a", "b"]}
        assert tors.canonical_json_jcs(obj) == (
            '{"name":"café","price":1.25,"qty":3,"tags":["a","b"]}'
        )
        assert tors.content_hash(obj, spec="jcs") == hashlib.sha256(
            tors.canonical_json_jcs(obj).encode("utf-8")
        ).hexdigest()

    def test_async_usage_example(self) -> None:
        """The aio spellings both sections' Async paragraphs document,
        through the real tors.aio entry point (imported explicitly: the
        facade is its own module, as docs/async.md instructs)."""
        import asyncio

        import tors.aio

        obj = {"name": "café", "qty": 3, "price": 1.25, "tags": ["a", "b"]}

        async def run() -> None:
            assert await tors.aio.canonical_json_jcs(obj) == (
                tors.canonical_json_jcs(obj)
            )
            assert await tors.aio.content_hash(obj, spec="jcs") == (
                tors.content_hash(obj, spec="jcs")
            )

        asyncio.run(run())


class TestScrubPiiExamples:
    """docs/api.md's scrub_pii section, pinned the same way: the two
    worked examples' literal outputs (default rules, default salt — the
    digests are deterministic, so a behavior change that would turn the
    doc into a lie fails here first), plus the two re-fire-corner
    inputs' convergence the section's idempotence paragraph describes."""

    def test_rejection_excerpt_example(self) -> None:
        assert tors.scrub_pii(
            "unknown candidate fungai.chetima@example.com called from +14155552671 twice"
        ) == ("unknown candidate @example.com~3aa8d1d0bb1a called from +14~115f5ee5ea90 twice")

    def test_domestic_number_with_spare_digit_run_example(self) -> None:
        # The domestic spelling's token prefix is "+1 " (the third code
        # point is the space), and the bare digit run survives the "+"
        # anchoring.
        assert tors.scrub_pii("ring +1 (415) 555-2671 about ticket 4096") == (
            "ring +1 ~dc750721a848 about ticket 4096"
        )

    def test_the_refire_corner_inputs_converge_as_documented(self) -> None:
        for text in ("a@b.co9@x.yz", "x@b.co@w.vu"):
            once = tors.scrub_pii(text)
            twice = tors.scrub_pii(once)
            assert tors.scrub_pii(twice) is twice


class TestScrubSecretsExamples:
    def test_aws_and_slack_token_examples(self) -> None:
        # docs/api.md's scrub_secrets section, pinned byte-exact: the
        # AWS example's key is Amazon's own documented example spelling
        # (IAM's "Manage access keys" page); the Slack token is
        # synthesized.
        assert (
            tors.scrub_secrets(
                # The full shape is assembled at runtime (push protection
                # scans the pushed blobs); the example's key is Amazon's
                # own documented spelling (IAM's "Manage access keys"
                # page).
                f"deploy used {'AKIA' 'IOSFODNN7EXAMPLE'} and nothing else"
            )
            == "deploy used AKIA~d46f248e6407 and nothing else"
        )
        token = "xox" "b-123456789012-1234567890123-abcdefghijklmnop"
        assert (
            tors.scrub_secrets(f"bot token {token} in the log")
            == "bot token xoxb~10708077e3b8 in the log"
        )

    def test_the_stripe_report_example(self) -> None:
        # The full shapes are assembled at runtime (push protection
        # scans the pushed blobs); the example's keys are the vendors'
        # documented spellings.
        live = "sk_live_" "4eC39HqLyjWDarjtT1zdp7dc"
        test = "sk_test_" "51AbCdEfGhIjKlMnOpQrStUvw"
        rep = tors.scrub_secrets_report(f"live {live} test {test}")
        assert rep["text"] == "live sk_live_~ef9505bb1efc test sk_test_~7e3d266c1b3e"
        assert rep["redacted"] == {"stripe_live": 1, "stripe_test": 1}
        assert rep["spans"] == [
            {"type": "stripe_live", "start": 5, "end": 37},
            {"type": "stripe_test", "start": 43, "end": 76},
        ]

    def test_the_scrub_log_text_secret_tokens_example(self) -> None:
        token = "xox" "b-123456789012-1234567890123-abcdefghijklmnop"
        assert (
            tors.scrub_log_text(f"auth {token} ok", ["secret_tokens"])
            == "auth *** ok"
        )


class TestFoldExamples:
    """docs/api.md's folding family, pinned literal by literal."""

    def test_has_visible_ink_examples(self) -> None:
        assert tors.has_visible_ink("") is False
        assert tors.has_visible_ink("   \t\r\n") is False
        assert tors.has_visible_ink("\u3164\u2800\u200b\u034f") is False
        assert tors.has_visible_ink("\u00a0") is False
        assert tors.has_visible_ink(" \u3164my agent\u200b ") is True
        assert tors.has_visible_ink("日本語") is True

    def test_strip_invisible_examples(self) -> None:
        assert tors.strip_invisible("a\u200bb\u00adc") == "abc"
        assert tors.strip_invisible("a\tb\nc") == "abc"
        plain = "plain ascii"
        assert tors.strip_invisible(plain) is plain

    def test_fold_with_offsets_examples(self) -> None:
        folded = tors.fold_with_offsets("Ｆｕｌｌ\u200bwidth。")
        assert folded.original == "Ｆｕｌｌ\u200bwidth。"
        assert folded.text == "Fullwidth."
        assert folded.origins == [0, 1, 2, 3, 5, 6, 7, 8, 9, 10]
        assert tors.fold_with_offsets("plain text", mode="ascii_printable").origins is None
        assert (
            tors.fold_with_offsets("Ｆｕｌｌ\u200bwidth。", mode="ascii_printable").text
            == "width"
        )
        assert (
            tors.fold_with_offsets("4111\u20631111\n\uff21", mode="nfkc_default_ignorable").text
            == "41111111\nA"
        )
        assert (
            tors.fold_with_offsets("admİn\u3164\u200b。", mode="nfkc_renderless").text
            == "admin."
        )
        with pytest.raises(ValueError, match=r"folded output exceeds max_chars \(1024\)"):
            tors.fold_with_offsets("\ufdfa" * 100, max_chars=1024)
        with pytest.raises(
            ValueError,
            match=(
                "fold_fullstop=True requires mode='nfkc_invisible', "
                "mode='nfkc_default_ignorable', or mode='nfkc_renderless'"
            ),
        ):
            tors.fold_with_offsets("x", mode="ascii_printable", fold_fullstop=True)
        assert (
            tors.fold_with_offsets(
                "ref Straße‐1234", mode="minimal", fold_typographic=True, casefold=True
            ).text
            == "ref strasse-1234"
        )
        assert tors.fold_with_offsets("admİn", mode="compact_alnum", casefold=True).text == "admin"
        short = tors.fold_with_offsets("a  b", mode="minimal", collapse_whitespace=True)
        assert (short.text, short.origins, short.origin_ends) == ("a b", [0, 1, 3], [1, 3, 4])
        assert tors.unfold_spans(short, [(1, 2)]) == [(1, 3)]

    def test_unfold_spans_example(self) -> None:
        folded = tors.fold_with_offsets("Ｆｕｌｌ\u200bwidth。")
        assert tors.unfold_spans(folded, [{"start": 0, "end": 4, "type": "word"}]) == [
            {"start": 0, "end": 4, "type": "word"}
        ]


class TestCompiledRedactorExamples:
    """docs/api.md's CompiledRedactor section, pinned literal by literal."""

    @staticmethod
    def _taskq() -> tors.CompiledRedactor:
        return tors.CompiledRedactor(
            [
                tors.Rule.prefix(
                    "hold_token", ["sk-", "pk-"], min_tail=7, tail_charset="token_dot"
                ),
                tors.Rule.context(
                    "bare_auth",
                    ["bearer", "basic", "token"],
                    [tors.Seg.run("non_ws_delim", min=16)],
                    sep_chars=" \t",
                    max_sep_bytes=4,
                    validator="has_digit",
                ),
            ]
        )

    def test_taskq_examples(self) -> None:
        taskq = self._taskq()
        assert taskq.scrub("account=sk-12345678") == "account=***"
        assert taskq.scrub("ask-12345678") == "ask-12345678"
        assert taskq.scrub("Bearer tok1234567890abcdef") == "Bearer ***"
        assert taskq.scrub("token revocation-algorithm") == "token revocation-algorithm"
        assert taskq.find_spans("account=sk-12345678 and Bearer tok1234567890abcdef") == [
            {"start": 8, "end": 19, "rule": "hold_token", "label": "hold_token"},
            {"start": 24, "end": 50, "rule": "bare_auth", "label": "bare_auth"},
        ]
        assert taskq.scrub_report("account=sk-12345678") == {
            "text": "account=***",
            "counts": {"hold_token": 1},
            "spans": [{"start": 8, "end": 19, "rule": "hold_token", "label": "hold_token"}],
        }
        assert (len(taskq), taskq.contains("sk-12345678"), taskq.contains("nothing here")) == (
            2,
            True,
            False,
        )

    def test_api_key_query_fixed_point_spans_match_active_owner_example(self) -> None:
        for spec in ("log:api_key_headers", "log:all", "log:uri_query_creds"):
            redactor = tors.CompiledRedactor([tors.Rule.builtin("cred", spec)])
            for text in ("?api_key=***", "?api_key=*** rejected"):
                assert redactor.scrub(text) == text, (spec, text)
                assert redactor.find_spans(text) == [], (spec, text)
                assert redactor.scrub_report(text)["spans"] == [], (spec, text)
                assert redactor.contains(text) is False, (spec, text)
        for spec in (
            "log:default",
            "log:uri_query_creds_extended",
            "log:uri_query_creds_bare",
        ):
            redactor = tors.CompiledRedactor([tors.Rule.builtin("cred", spec)])
            assert redactor.find_spans("?api_key=***") == [
                {"start": 9, "end": 12, "rule": "cred", "label": "cred"}
            ], spec
            assert redactor.contains("?api_key=***") is True, spec
        all_rules = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
        assert all_rules.scrub(
            '{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}'
        ) == (
            '{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}'
        )
        assert all_rules.scrub(
            '{"url":"https://x?api_key=abc;password=secret", "status": 401}'
        ) == '{"url":"https://x?api_key=***", "status": 401}'
        assert all_rules.scrub(
            "Authorization: Bearer super_secret_token_987654321 :: 401"
        ) == "Authorization: Bearer *** :: 401"

    def test_warden_staged_example(self) -> None:
        warden = tors.CompiledRedactor(
            [
                tors.Rule.builtin("userinfo", "log:uri_userinfo", stage=0),
                tors.Rule.segment(
                    "fs_path",
                    [tors.Seg.literal("/"), tors.Seg.delimited("/", "path_seg")],
                    left_boundary={"exclude": {"chars": ":/0123456789"}},
                    right_boundary="none",
                    allow_prefixes=["/v1/", "/admin/", "/api/"],
                    replace="[removed]",
                    stage=1,
                ),
            ]
        )
        assert warden.scrub("https://user:pass@host/var/app/file.py") == (
            "https://user:***@host[removed]"
        )
        assert warden.scrub("https://user:pass@host/v1/file.py") == (
            "https://user:***@host/v1/file.py"
        )

    def test_phone_stage_beside_bare_bearer_example(self) -> None:
        worker = tors.CompiledRedactor(
            [
                tors.Rule.builtin("bearer", "log:bare_bearer", stage=0),
                tors.Rule.builtin("phone", "pii:contact_phone", stage=0),
            ]
        )
        assert worker.scrub("Bearer opaque-token-1234567890abcdef") == "Bearer ***"
        assert worker.scrub("Bearer abc+4155552671xyz") == "Bearer ***"

    def test_composed_builtin_anchor_preservation_examples(self) -> None:
        # docs/api.md's composed shared-owner examples, pinned byte-exact:
        # same-stage and multi-stage builtins preserve each other's anchors,
        # standalone compiled auth keeps the non-regression, and log:all
        # allowlists keep the anchor while judging the secret.
        same_stage = tors.CompiledRedactor(
            [
                tors.Rule.builtin("auth", "log:auth_headers"),
                tors.Rule.builtin("keys", "log:api_key_headers"),
            ]
        )
        assert same_stage.scrub("Authorization: Bearer x-api-key: secret123") == (
            "Authorization: Bearer x-api-key: ***"
        )
        staged = tors.CompiledRedactor(
            [
                tors.Rule.builtin("auth", "log:auth_headers", stage=0),
                tors.Rule.builtin("cookie", "log:cookie_headers", stage=1),
            ]
        )
        assert staged.scrub("Authorization: Bearer Cookie: sid=secret123") == (
            "Authorization: Bearer Cookie: ***"
        )
        standalone = tors.CompiledRedactor(
            [tors.Rule.builtin("auth", "log:auth_headers")]
        )
        assert standalone.scrub("Authorization: Bearer Cookie:sid=secret123") == (
            "Authorization: Bearer ***"
        )
        all_preset = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
        assert all_preset.scrub("Authorization: Bearer Cookie: sid=secret123") == (
            "Authorization: Bearer Cookie: ***"
        )
        allow_secret = tors.CompiledRedactor(
            [tors.Rule.builtin("all", "log:all", allow_exact=["secret123"])]
        )
        assert allow_secret.scrub("Authorization: Bearer x-api-key: secret123") == (
            "Authorization: Bearer x-api-key: secret123"
        )
        allow_anchor = tors.CompiledRedactor(
            [tors.Rule.builtin("all", "log:all", allow_exact=["x-api-key:"])]
        )
        assert allow_anchor.scrub("Authorization: Bearer x-api-key: secret123") == (
            "Authorization: Bearer x-api-key: ***"
        )

    def test_optin_log_builtin_examples(self) -> None:
        # docs/api.md's `log:` builtin examples for the two opt-in lanes.
        worker = tors.CompiledRedactor(
            [
                tors.Rule.builtin("userinfo_full", "log:uri_userinfo_full"),
                tors.Rule.builtin("bearer", "log:bare_bearer"),
            ]
        )
        assert worker.scrub(
            "connect postgres://worker@db.internal:5432/prod with Bearer status-secret"
        ) == "connect postgres://***@db.internal:5432/prod with Bearer ***"

    def test_builtin_namespace_preset_examples(self) -> None:
        # docs/api.md's builtin preset example and its single-pass divergence
        # note for `log:all`.
        family = tors.CompiledRedactor(
            [
                tors.Rule.builtin("log", "log:all"),
                tors.Rule.builtin("secrets", "secret:all"),
                tors.Rule.builtin(
                    "pii", "pii:all", allow_exact=["public@example.com"]
                ),
            ]
        )
        assert family.scrub("Bearer status-secret card 4111111111111111") == (
            "Bearer *** card ***"
        )
        preset = tors.CompiledRedactor([tors.Rule.builtin("family", "log:all")])
        divergent = "https://u:p@h\\nDETAIL:secret"
        assert preset.scrub(divergent) == "https://******"
        assert tors.scrub_log_text(divergent, rules="all") == "https://***"

    def test_token_salt_goldens(self) -> None:
        def build(salt: str | None) -> str:
            return tors.CompiledRedactor(
                [
                    tors.Rule.prefix(
                        "token", ["secret"], min_tail=6, replace=tors.Replace.token("tok")
                    )
                ],
                salt=salt,
            ).scrub("secret1234567890")

        assert build(None) == "tok~a53aa2d1d971"
        assert build("") == "tok~23f4d99f562b"
        assert build("custom") == "tok~571dab0e0062"

    def test_budget_refusal_messages(self) -> None:
        with pytest.raises(ValueError, match="rules must hold at most 256 entries"):
            tors.CompiledRedactor(
                [tors.Rule.prefix("p", ["sk-"], min_tail=4) for _ in range(300)]
            )
        with pytest.raises(ValueError, match="mask_capture requires a rule that defines"):
            tors.CompiledRedactor(
                [tors.Rule.builtin("b", "log:jwt_tokens", replace=tors.Replace.mask_capture())]
            )
        with pytest.raises(ValueError, match="sep_chars must not contain a newline"):
            tors.CompiledRedactor(
                [
                    tors.Rule.context(
                        "c", ["dob"], [tors.Seg.digits(8)], sep_chars=" \n"
                    )
                ]
            )
        with pytest.raises(ValueError, match="max_spans exceeded: more than 1 redactions"):
            tors.CompiledRedactor(
                [tors.Rule.prefix("p", ["sk-"], min_tail=4)], max_spans=1
            ).scrub("sk-aaaa sk-bbbb")

    def test_cennan_folded_example(self) -> None:
        cennan = tors.CompiledRedactor(
            [
                tors.Rule.prefix(
                    "cennan_pat", ["wa-", "w-"], min_tail=32, tail_charset="token_dot"
                ),
                tors.Rule.prefix(
                    "cennan_minted", ["cn-"], min_tail=56, tail_charset="token_dot"
                ),
            ]
        )
        token = "w-\u200b" + "a" * 32
        assert cennan.scrub(token) == token
        assert cennan.scrub_folded(token, mode="ascii_printable") == "***"
        assert (
            cennan.scrub_folded("cn-123456\u2014789012." + "b" * 43, mode="ascii_printable")
            == "***"
        )

    def test_jwt_monotonic_folded_example(self) -> None:
        # docs/api.md's scrub_folded monotonicity example, both literals
        # pinned: the renderless fold drops the tab, so the raw lane is what
        # keeps the boundary that makes the JWT a token.
        jwt_rules = tors.CompiledRedactor([tors.Rule.builtin("jwt", "log:jwt_tokens")])
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + "A" * 43
        assert jwt_rules.scrub("x\t" + jwt) == "x\t***"
        assert jwt_rules.scrub_folded("x\t" + jwt, mode="renderless") == "x\t***"

    def test_staged_monotonic_folded_example(self) -> None:
        # docs/api.md's cross-stage scrub_folded example, both literals pinned:
        # the control-dropping fold collapses the line while still masking the
        # later value.
        staged = tors.CompiledRedactor(
            [
                tors.Rule.builtin("oauth", "log:oauth_tokens", stage=0),
                tors.Rule.kv(
                    "password",
                    ["password"],
                    anchors=["header", "conninfo"],
                    allow_spaces=True,
                    stage=1,
                ),
            ]
        )
        text = "access_token: tok123\npassword: pwd123"
        assert staged.scrub(text) == "access_token: ***\npassword: ***"
        assert (
            staged.scrub_folded(text, mode="ascii_printable")
            == "access_token: ***"
        )

    def test_matched_labels_examples(self) -> None:
        # docs/api.md's classification examples, both literals pinned.
        classifier = tors.CompiledRedactor(
            [
                tors.Rule.prefix("sk", ["sk-"], min_tail=4, label="credential"),
                tors.Rule.kv("password", ["password"], label="credential"),
                tors.Rule.builtin("jwt", "log:jwt_tokens", label="token"),
            ]
        )
        assert classifier.matched_labels("account=sk-12345678&password=hunter2") == [
            "credential"
        ]
        assert classifier.matched_labels("nothing sensitive here") == []
        assert classifier.scrub_report("account=sk-12345678")["counts"] == {"sk": 1}

        cennan = tors.CompiledRedactor(
            [tors.Rule.prefix("cennan_pat", ["w-"], min_tail=32, tail_charset="token_dot")]
        )
        token = "w-\u200b" + "a" * 32
        assert cennan.matched_labels(token) == []
        assert cennan.matched_labels_folded(token, mode="ascii_printable") == ["cennan_pat"]

    def test_cennan_contains_folded_example(self) -> None:
        cennan = tors.CompiledRedactor(
            [
                tors.Rule.prefix(
                    "cennan_pat", ["wa-", "w-"], min_tail=32, tail_charset="token_dot"
                )
            ]
        )
        token = "w-\u200b" + "a" * 32
        assert cennan.contains(token) is False
        assert cennan.contains_folded(token, mode="ascii_printable") is True
        assert cennan.contains_folded("nothing \u200bhere", mode="ascii_printable") is False

    def test_input_limit_and_overflow_policy_examples(self) -> None:
        budgeted = tors.CompiledRedactor(
            [tors.Rule.prefix("sk", ["sk-"], min_tail=4)],
            max_input_chars=8,
        )
        assert budgeted.scrub("sk-abc12") == "***"
        for entry_point in (budgeted.scrub, budgeted.contains):
            with pytest.raises(
                ValueError, match="max_input_chars exceeded: more than 8 characters"
            ):
                entry_point("sk-abc123")

        closed = tors.CompiledRedactor(
            [tors.Rule.prefix("sk", ["sk-"], min_tail=4)],
            max_input_chars=8,
            on_limit_exceeded="redact",
            overflow_replacement="[too long]",
        )
        assert closed.scrub("sk-abc123") == "[too long]"
        assert closed.contains("sk-abc123") is True
        with pytest.raises(ValueError, match="max_input_chars exceeded: more than 8 characters"):
            closed.find_spans("sk-abc123")
        assert len(closed.scrub("\U0001f510" * 8)) == 8
        assert closed.scrub("\U0001f510" * 9) == "[too long]"

    def test_url_rule_examples(self) -> None:
        # docs/api.md's Kind `url` section, every output literal pinned.
        redactor = tors.CompiledRedactor([tors.Rule.url("link")])
        assert redactor.scrub("GET https://example.com/a?b=1#c then http://other.test/x") == (
            "GET *** then ***"
        )
        assert redactor.scrub("http://a.test/x ftp://b.test/y https://c.test/z") == (
            "*** ftp://b.test/y ***"
        )

        internal = tors.CompiledRedactor(
            [tors.Rule.url("link", allow_hosts=["docs.example.com", "*.internal.test"])]
        )
        assert internal.scrub("see https://docs.example.com/a?b=1 now") == (
            "see https://docs.example.com/a?b=1 now"
        )
        assert internal.scrub("see https://a.b.internal.test/x now") == (
            "see https://a.b.internal.test/x now"
        )
        assert internal.scrub("see https://internal.test/x now") == "see *** now"
        assert internal.scrub("see https://admin:hunter2@docs.example.com/ now") == "see *** now"
        assert internal.scrub("see https://docs.example.com.evil.com/x now") == "see *** now"
        allowed_outer = "bounce https://docs.example.com/r?next=https://secret.test/x end"
        assert internal.scrub(allowed_outer) == allowed_outer
        assert (
            internal.scrub("bounce https://metrics.example.com/r?next=https://secret.test/x end")
            == "bounce *** end"
        )

    def test_rounds_examples(self) -> None:
        # docs/api.md's Rounds section, the cascade and the two refusals.
        def cascade(max_rounds: int) -> tors.CompiledRedactor:
            return tors.CompiledRedactor(
                [
                    tors.Rule.literals(
                        "origin", ["PLACEHOLDER"], stage=1, replace="http://b.test"
                    ),
                    tors.Rule.url("link", replace=tors.Replace.drop()),
                ],
                max_rounds=max_rounds,
            )

        assert cascade(1).scrub("PLACEHOLDER") == "http://b.test"
        assert cascade(2).scrub("PLACEHOLDER") == ""

        doubler_specs = [
            {"kind": "literals", "name": "double", "literals": ["a"], "replace": "aa"}
        ]
        doubler = tors.CompiledRedactor(doubler_specs, max_rounds=2)
        with pytest.raises(
            ValueError,
            match=r'still changing after 2 rounds \(rule "double" in stage 0\)',
        ) as refused:
            doubler.scrub("a")
        assert refused.value.kind == "round_limit_exceeded"
        redacting = tors.CompiledRedactor(
            doubler_specs,
            max_rounds=2,
            on_limit_exceeded="redact",
            overflow_replacement="[overflow]",
        )
        assert redacting.scrub("a") == "[overflow]"
        with pytest.raises(ValueError) as report_refused:
            redacting.scrub_report("a")
        assert report_refused.value.kind == "round_limit_exceeded"

    def test_find_spans_folded_example(self) -> None:
        cennan = tors.CompiledRedactor(
            [
                tors.Rule.prefix(
                    "cennan_pat", ["wa-", "w-"], min_tail=32, tail_charset="token_dot"
                )
            ]
        )
        token = "w-\u200b" + "a" * 32
        assert cennan.find_spans(token) == []
        assert cennan.find_spans_folded(token, mode="ascii_printable") == [
            {"start": 0, "end": 35, "rule": "cennan_pat", "label": "cennan_pat"}
        ]
        assert cennan.scrub_folded(token, mode="ascii_printable") == "***"
        assert cennan.find_spans_folded("nothing \u200bhere", mode="ascii_printable") == []
        assert cennan.find_spans_folded("\U0001f510" + token, mode="nfkc_invisible") == [
            {"start": 1, "end": 36, "rule": "cennan_pat", "label": "cennan_pat"}
        ]


class TestCompiledKeyMatcherExamples:
    """docs/api.md's CompiledKeyMatcher section, pinned literal by literal."""

    def test_wfa_matcher_examples(self) -> None:
        matcher = tors.CompiledKeyMatcher(
            [
                "authorization",
                "cookie",
                "password",
                "passwd",
                "secret",
                "token",
                "credential",
                "credentials",
                "session",
                "api.key",
                "api-key",
                "api_key",
                "apikey",
                "email",
            ]
        )
        assert matcher.is_sensitive("http.request.header.authorization") is True
        assert matcher.matching_key("http.request.header.authorization") == "authorization"
        assert matcher.is_sensitive("gen_ai.session.id") is True
        assert matcher.is_sensitive("user.email") is True
        assert matcher.is_sensitive("tokenizer.version") is False
        assert matcher.matching_key("tokenizer.version") is None

    def test_match_mode_examples(self) -> None:
        assert (
            tors.CompiledKeyMatcher(["token"], match_mode="exact").matching_key("x.token")
            is None
        )
        assert (
            tors.CompiledKeyMatcher(["token"], match_mode="substring").matching_key(
                "x.tokenizer"
            )
            == "token"
        )
        with pytest.raises(ValueError, match="keys and exact_keys cannot both be empty"):
            tors.CompiledKeyMatcher([])

    def test_segmentation_option_examples(self) -> None:
        camel = tors.CompiledKeyMatcher(["api", "token"], split_camel_case=True)
        assert (camel.matching_key("userApiKey"), camel.matching_key("v2Token")) == (
            "api",
            "token",
        )
        assert camel.matching_key("userapikey") is None
        camel_only = tors.CompiledKeyMatcher(["api"], separators="", split_camel_case=True)
        assert camel_only.matching_key("userApiKey") == "api"
        equivalent = tors.CompiledKeyMatcher(["api_key"], separator_equivalence=True)
        assert (
            equivalent.matching_key("x-api-key"),
            equivalent.matching_key("x.api.key"),
        ) == ("api_key", "api_key")
        assert equivalent.matching_key("apikey") is None
        composed = tors.CompiledKeyMatcher(
            ["api_key"], split_camel_case=True, separator_equivalence=True
        )
        assert (
            composed.matching_key("xApiKey"),
            composed.matching_key("x-api-key.v1"),
        ) == ("api_key", "api_key")
        exact = tors.CompiledKeyMatcher(
            ["api_key"], match_mode="exact", separator_equivalence=True
        )
        assert (
            exact.matching_key("api-key"),
            exact.matching_key("api.key"),
        ) == ("api_key", "api_key")
        assert exact.matching_key("x-api-key") is None
        with pytest.raises(
            ValueError, match="separator_equivalence requires exact or segment matching"
        ):
            tors.CompiledKeyMatcher(
                ["api_key"], match_mode="substring", separator_equivalence=True
            )

    def test_case_fold_examples(self) -> None:
        folded = tors.CompiledKeyMatcher(
            ["passwd", "api_key", "admin"], case_fold="unicode"
        )
        assert (
            folded.matching_key("x.pa\u017fswd"),
            folded.matching_key("api_\u212aey"),
        ) == ("passwd", "api_key")
        assert (
            folded.matching_key("ADM\u0130N"),
            folded.matching_key("adm\u0131n"),
        ) == ("admin", "admin")
        assert folded.matching_key("pa\u017f\u017f\u017fwd") is None
        assert tors.CompiledKeyMatcher(["passwd"]).matching_key("pa\u017fswd") is None

        sharp_s = tors.CompiledKeyMatcher(["ss", "\u00df"], case_fold="unicode")
        assert (
            sharp_s.matching_key("\u1e9e"),
            sharp_s.matching_key("\u00df"),
            sharp_s.matching_key("SS"),
        ) == ("\u00df", "\u00df", "ss")

        folded_separator = tors.CompiledKeyMatcher(
            ["a\u017fb"], separators="s", separator_equivalence=True, case_fold="unicode"
        )
        assert folded_separator.matching_key("aSb") == "a\u017fb"

        camel = tors.CompiledKeyMatcher(
            ["apikey"],
            split_camel_case=True,
            separator_equivalence=True,
            case_fold="unicode",
        )
        assert camel.matching_key("xApi\u212aey") == "apikey"
        assert (
            tors.CompiledKeyMatcher(
                ["key"],
                split_camel_case=True,
                separator_equivalence=True,
                case_fold="unicode",
            ).matching_key("xApi\u212aey")
            is None
        )

        with pytest.raises(ValueError, match='case_fold="unicode" requires case_insensitive=true'):
            tors.CompiledKeyMatcher(["a"], case_insensitive=False, case_fold="unicode")

    def test_limit_examples(self) -> None:
        capped = tors.CompiledKeyMatcher(["token"], max_input_chars=8)
        assert capped.is_sensitive("x.token") is True
        with pytest.raises(
            ValueError, match="max_input_chars exceeded: more than 8 characters"
        ):
            capped.matching_key("http.request.header.token")

        closed = tors.CompiledKeyMatcher(
            ["token"], max_input_chars=8, on_limit_exceeded="match"
        )
        assert closed.is_sensitive("http.request.header.token") is True
        with pytest.raises(
            ValueError, match="max_input_chars exceeded: more than 8 characters"
        ):
            closed.matching_key("http.request.header.token")


class TestCompiledPatternsExamples:
    """docs/api.md's ``tors.CompiledPatterns`` membership and overlap
    examples, pinned literal by literal."""

    def test_membership_overlap_and_replace_examples(self) -> None:
        compiled = tors.CompiledPatterns(["cat", "catalogue"])
        assert compiled.contains("no animals here") is False
        assert (
            compiled.replace_many("the cat sat", {"cat": "dog", "catalogue": "library"})
            == "the dog sat"
        )
        assert compiled.replace_all("the cat sat", "[REDACTED]") == "the [REDACTED] sat"

        overlapping = tors.CompiledPatterns(["aa", "aba"])
        assert overlapping.find("aaba") == [(0, 2, 0)]
        assert overlapping.find_overlapping("aaba") == [(0, 2, 0), (1, 4, 1)]
        assert overlapping.find_overlapping("aaba", max_matches=2) == [(0, 2, 0), (1, 4, 1)]
        with pytest.raises(ValueError) as raised:
            overlapping.find_overlapping("aaba", max_matches=1)
        assert raised.value.kind == "match_limit_exceeded"


class TestCompiledRegexExamples:
    """docs/api.md's ``tors.CompiledRegex`` examples, pinned literal by
    literal."""

    def test_pattern_scan_and_replace_examples(self) -> None:
        ticket = tors.CompiledRegex(r"\b[A-Z]{3}-\d{4}\b")
        assert ticket.is_match("fixed in ABC-1234 today") is True
        assert ticket.search("see ABC-1234 and XYZ-9") == (4, 12)
        assert ticket.find_spans("see ABC-1234, then DEF-5678") == [(4, 12), (19, 27)]
        assert ticket.find_spans("see ABC-1234 and DEF-5678", start=10) == [(17, 25)]
        assert ticket.replace_all("see ABC-1234", "[ticket]") == "see [ticket]"
        assert ticket.replace_all("ABC-1234 and DEF-5678", "$1") == "$1 and $1"

        version = tors.CompiledRegex(r"v\d+(?:\.\d+)+", case_insensitive=True)
        assert version.find_spans("V1.2 then v10.20.30") == [(0, 4), (10, 19)]

        assert (
            repr(tors.CompiledRegex("^x", multi_line=True))
            == "CompiledRegex('^x', multi_line=True)"
        )

    def test_the_redos_example_returns_false(self) -> None:
        hostile = tors.CompiledRegex(r"(a+)+b")
        assert hostile.is_match("a" * 200_000) is False

    def test_the_refusal_examples(self) -> None:
        with pytest.raises(ValueError, match="look-around"):
            tors.CompiledRegex(r"a(?=b)")
        with pytest.raises(ValueError, match="45000-byte size limit"):
            tors.CompiledRegex(r"\w", size_limit=45_000)


class TestRedactorBuilderExamples:
    """docs/api.md's Rule/Seg/Replace section, pinned literal by literal."""

    def test_prefix_builder_mapping_and_replacements(self) -> None:
        assert tors.Rule.prefix("sk", ["sk-"], min_tail=4) == {
            "kind": "prefix",
            "name": "sk",
            "prefixes": ["sk-"],
            "min_tail": 4,
            "max_tail": None,
            "maximal": True,
            "tail_charset": "token",
            "case_insensitive": False,
            "left_boundary": "token",
            "right_boundary": "none",
            "escape_carveouts": False,
            "validator": None,
            "allow_prefixes": [],
            "allow_exact": [],
            "allow_case_insensitive": False,
            "label": None,
            "priority": 0,
            "stage": 0,
            "replace": None,
        }
        assert (
            tors.CompiledRedactor([tors.Rule.prefix("sk", ["sk-"], min_tail=4)]).scrub(
                "a sk-abc12345 b"
            )
            == "a *** b"
        )
        assert (
            tors.CompiledRedactor(
                [
                    tors.Rule.prefix(
                        "sk", ["sk-"], min_tail=4, replace=tors.Replace.mask_capture()
                    )
                ]
            ).scrub("a sk-abc12345 b")
            == "a sk-*** b"
        )
        assert (
            tors.CompiledRedactor(
                [
                    tors.Rule.prefix(
                        "sk",
                        ["sk-"],
                        min_tail=4,
                        replace=tors.Replace.template("[{label}|{rule}]"),
                    )
                ]
            ).scrub("sk-abc12345")
            == "[sk|sk]"
        )

    def test_segment_capture_and_kv_preserve_key_examples(self) -> None:
        assert (
            tors.CompiledRedactor(
                [
                    tors.Rule.segment(
                        "ticket",
                        [
                            tors.Seg.literal("#"),
                            tors.Seg.run("digits", min=1, max=4, capture=True),
                        ],
                        replace=tors.Replace.mask_capture("###"),
                    )
                ]
            ).scrub("ticket #1234")
            == "ticket ####"
        )
        assert (
            tors.CompiledRedactor([tors.Rule.kv("password", ["password"])]).scrub(
                "password=hunter2&ok=1"
            )
            == "password=***&ok=1"
        )
        assert (
            tors.CompiledRedactor(
                [
                    tors.Rule.kv(
                        "password",
                        ["password"],
                        anchors=["json"],
                        allow_spaces=True,
                        quote_modes=["double"],
                    )
                ]
            ).scrub('{"password": "hunter2"}')
            == '{"password": "***"}'
        )
        assert (
            tors.CompiledRedactor(
                [tors.Rule.kv("password", ["password"], preserve_key=False)]
            ).scrub("password=hunter2")
            == "***"
        )
        assert (
            tors.CompiledRedactor(
                [tors.Rule.kv("api_key", ["api_key"], separator_equivalence=True)]
            ).scrub("api-key=secret1&api.key=secret2&x-api-key=keep")
            == "api-key=***&api.key=***&x-api-key=keep"
        )
        assert (
            tors.CompiledRedactor(
                [
                    tors.Rule.literals(
                        "known", ["cg-secret-one", "cg-secret-two"], case_insensitive=True
                    )
                ]
            ).scrub("CG-SECRET-ONE and cg-secret-two")
            == "*** and ***"
        )
        assert (
            tors.CompiledRedactor([tors.Rule.literals("known", ["foo", "foo_bar"])]).scrub(
                "foo_bar"
            )
            == "***"
        )


class TestTranscriptRecipeExamples:
    def test_section_1_thread_spliced_hierarchy(self) -> None:
        thread = (
            "Nathan: kicking off the sync.\n"
            "Priya: We briefed the U.S. team on the numbers. "
            "They asked for a follow-up meeting. The budget holds.\n"
            "Nathan: done."
        )
        chunks = tors.chunk_hierarchical(thread, 60, ["\n", None])
        assert chunks == [(0, 29), (30, 78), (78, 131), (132, 145)]
        assert [thread[s:e] for s, e in chunks] == [
            "Nathan: kicking off the sync.",
            # trailing space, exactly as the recipe shows it: the sentence
            # segmenter attaches it to the preceding sentence
            "Priya: We briefed the U.S. team on the numbers. ",
            "They asked for a follow-up meeting. The budget holds.",
            "Nathan: done.",
        ]
        # the doc's abbreviation contrast: the naive ". " literal list
        # severs "U.S" at (30, 55); the splice does not
        assert tors.chunk_hierarchical(thread, 40, ["\n", ". ", " "])[1] == (30, 55)
        assert thread[30:55] == "Priya: We briefed the U.S"
        assert tors.chunk_hierarchical(thread, 40, ["\n", None])[1] == (30, 69)
        assert thread[30:69] == "Priya: We briefed the U.S. team on the "
        # the count-based twin: two content lines per window
        assert tors.chunk_by_lines(thread, 2) == [(0, 131), (132, 145)]

    def test_section_2_parse_webvtt_and_render_cues(self) -> None:
        import tors.documents

        vtt = (
            "WEBVTT\n"
            "\n"
            "NOTE\n"
            "Weekly sync summary\n"
            "\n"
            "00:00:01.000 --> 00:00:04.000\n"
            "<v Nathan>Welcome to the weekly sync.\n"
            "\n"
            "00:00:04.000 --> 00:00:09.500\n"
            "<v Priya>Thanks. We briefed the U.S. team on the numbers yesterday, and "
            "they asked for a follow-up meeting. The budget holds.\n"
            "\n"
            "00:00:09.500 --> 00:00:12.000\n"
            "<v Nathan>Great. Let's aim for Thursday then."
        )
        report = tors.documents.document_structure(data=vtt.encode())
        assert report.format == "vtt"
        structure = report.payload
        assert type(structure).__name__ == "VttStructure"
        assert structure.notes == ["Weekly sync summary"]
        assert [
            (cue.index, cue.start_ms, cue.end_ms, cue.speaker, cue.text)
            for cue in structure.cues
        ] == [
            (0, 1000, 4000, "Nathan", "Welcome to the weekly sync."),
            (
                1,
                4000,
                9500,
                "Priya",
                "Thanks. We briefed the U.S. team on the numbers yesterday, and they "
                "asked for a follow-up meeting. The budget holds.",
            ),
            (2, 9500, 12000, "Nathan", "Great. Let's aim for Thursday then."),
        ]
        fmt, markdown = tors.documents.to_markdown(data=vtt.encode())
        assert fmt is tors.documents.Format.VTT
        assert markdown == (
            "**Nathan:** Welcome to the weekly sync.\n\n"
            "**Priya:** Thanks. We briefed the U.S. team on the numbers yesterday, and "
            "they asked for a follow-up meeting. The budget holds.\n\n"
            "**Nathan:** Great. Let's aim for Thursday then."
        )

    def test_section_3_parse_srt_and_render_text(self) -> None:
        import tors.documents

        srt = (
            "1\n"
            "00:00:01,000 --> 00:00:04,000\n"
            "Welcome to the weekly sync.\n"
            "\n"
            "2\n"
            "00:00:04,000 --> 00:00:09,500\n"
            "Thanks. We briefed the U.S. team on the numbers yesterday, and they "
            "asked for a follow-up meeting. The budget holds."
        )
        report = tors.documents.document_structure(data=srt.encode())
        assert report.format == "srt"
        structure = report.payload
        assert (structure.header, structure.notes) == (None, [])
        assert [
            (cue.cue_id, cue.start_ms, cue.end_ms, cue.speaker, cue.text)
            for cue in structure.cues
        ] == [
            ("1", 1000, 4000, None, "Welcome to the weekly sync."),
            (
                "2",
                4000,
                9500,
                None,
                "Thanks. We briefed the U.S. team on the numbers yesterday, and they "
                "asked for a follow-up meeting. The budget holds.",
            ),
        ]
        fmt, text = tors.documents.to_text(data=srt.encode())
        assert fmt is tors.documents.Format.SRT
        assert text == (
            "Welcome to the weekly sync.\n\n"
            "Thanks. We briefed the U.S. team on the numbers yesterday, and they "
            "asked for a follow-up meeting. The budget holds."
        )

    def test_section_4_compose_oversized_cue_with_base_tors(self) -> None:
        import tors.documents

        srt = (
            "1\n"
            "00:00:01,000 --> 00:00:04,000\n"
            "Welcome to the weekly sync.\n"
            "\n"
            "2\n"
            "00:00:04,000 --> 00:00:09,500\n"
            "Thanks. We briefed the U.S. team on the numbers yesterday, and they "
            "asked for a follow-up meeting. The budget holds."
        )
        structure = tors.documents.document_structure(data=srt.encode()).payload
        cue = structure.cues[1].text
        assert tors.sentence_bounds(cue) == [(0, 8), (8, 99), (99, 116)]
        assert [cue[start:end] for start, end in tors.sentence_bounds(cue)] == [
            "Thanks. ",
            "We briefed the U.S. team on the numbers yesterday, and they asked for a "
            "follow-up meeting. ",
            "The budget holds.",
        ]
        assert tors.chunk_hierarchical(cue, 60) == [(0, 8), (8, 68), (68, 116)]
        assert [cue[start:end] for start, end in tors.chunk_hierarchical(cue, 60)] == [
            "Thanks. ",
            "We briefed the U.S. team on the numbers yesterday, and they ",
            "asked for a follow-up meeting. The budget holds.",
        ]


class TestDocumentsTranscriptExamples:
    """docs/documents.md's WebVTT and SRT worked examples and docs/api.md's
    transcript structure, conversion, and sniff examples, re-derived against
    the built extension."""

    def test_documents_worked_vtt_example(self) -> None:
        import tors.documents

        vtt = (
            b"WEBVTT Kind: captions\nLanguage: en-US\n\n"
            b"NOTE\nWeekly sync summary\n\n"
            b"00:00:01.000 --> 00:00:02.000\n<v Alice>Hello &amp; welcome</v>\n\n"
            b"00:00:03.000 --> 00:00:04.000\n<v Alice>Hi <v Bob>there</v></v>"
        )
        report = tors.documents.document_structure(data=vtt)
        assert report.format == "vtt"
        structure = report.payload
        assert isinstance(structure, tors.documents.VttStructure)
        assert structure.header == "Kind: captions\nLanguage: en-US"
        assert structure.notes == ["Weekly sync summary"]
        first, second = structure.cues
        assert (first.index, first.start_ms, first.end_ms, first.speakers, first.text) == (
            0,
            1000,
            2000,
            ["Alice"],
            "Hello & welcome",
        )
        assert first.speaker == "Alice"
        assert (second.speakers, second.speaker, second.text) == (
            ["Alice", "Bob"],
            None,
            "Hi there",
        )
        assert tors.documents.to_markdown(data=vtt) == (
            tors.documents.Format.VTT,
            "**Alice:** Hello & welcome\n\nHi there",
        )
        assert tors.documents.to_text(data=vtt) == (
            tors.documents.Format.VTT,
            "Alice: Hello & welcome\n\nHi there",
        )

    def test_documents_worked_srt_example(self) -> None:
        import tors.documents

        srt = (
            b"1\n00:00:01,000 --> 00:00:02,000\n"
            b"Fish &amp; Chips <b>bold</b> & raw\n\n"
            b"2\n00:00:03,000 --> 00:00:04,000\n"
            b"{\\an8}Top line<br>second line"
        )
        report = tors.documents.document_structure(data=srt)
        assert report.format == "srt"
        structure = report.payload
        assert isinstance(structure, tors.documents.VttStructure)
        assert structure.header is None
        assert structure.notes == []
        assert [
            (cue.index, cue.cue_id, cue.start_ms, cue.end_ms, cue.speakers, cue.text)
            for cue in structure.cues
        ] == [
            (0, "1", 1000, 2000, [], "Fish &amp; Chips bold & raw"),
            (1, "2", 3000, 4000, [], "Top line\nsecond line"),
        ]
        assert tors.documents.to_text(data=srt) == (
            tors.documents.Format.SRT,
            "Fish &amp; Chips bold & raw\n\nTop line\nsecond line",
        )

    def test_api_document_structure_transcript_examples(self) -> None:
        import tors.documents

        transcript = (
            b"WEBVTT Kind: captions\nLanguage: en-US\n\n"
            b"00:00:01.000 --> 00:00:02.000\n<v Alice>Hello &amp; welcome</v>\n"
        )
        report = tors.documents.document_structure(data=transcript)
        assert report.format == "vtt"
        payload = report.payload
        assert isinstance(payload, tors.documents.VttStructure)
        assert payload.header == "Kind: captions\nLanguage: en-US"
        cue = payload.cues[0]
        assert (cue.start_ms, cue.end_ms, cue.speakers, cue.speaker, cue.text) == (
            1000,
            2000,
            ["Alice"],
            "Alice",
            "Hello & welcome",
        )
        assert tors.documents.to_markdown(data=transcript) == (
            tors.documents.Format.VTT,
            "**Alice:** Hello & welcome",
        )

        srt = b"1\n00:00:01,000 --> 00:00:02,000\nFish &amp; Chips <b>bold</b>\n"
        assert tors.documents.to_text(data=srt) == (
            tors.documents.Format.SRT,
            "Fish &amp; Chips bold",
        )

    def test_api_sniff_transcript_examples(self) -> None:
        import tors.documents

        assert tors.documents.sniff(b"WEBVTT\n\n...") is tors.documents.Format.VTT
        assert (
            tors.documents.sniff(b"1\n00:00:01,000 --> 00:00:02,000\nHi\n")
            is tors.documents.Format.SRT
        )


class TestRandomGenerationExamples:
    """docs/api.md's random-generation section, pinned: the seeded examples
    are deterministic, so their literals are exact pins; the unseeded
    example (a fresh OS draw every call) and the uuid7 timestamp
    round-trip are pinned by shape, exactly the split the doc's own
    comments state. If one of these fails after an intentional change, the
    doc and this pin move together, in the same commit."""

    def test_family_intro_examples(self) -> None:
        # "len(tors.random_hex(32)) / # 32": the unseeded spelling's shape —
        # 32 asks for 32 characters now, the length-first contract.
        assert len(tors.random_hex(32)) == 32
        # The deterministic spelling's literal (the 32-char hex-key example).
        assert tors.random_hex(32, seed=42) == "861225d7151bf9b14a3617ab9b534d19"

    def test_random_string_example(self) -> None:
        assert tors.random_string(12, "abcdef", seed=42) == "dcabacecacae"

    def test_random_b62_example(self) -> None:
        assert tors.random_b62(22, seed=0) == "1yrBtE6FUlG59Zjj3K2vVn"

    def test_random_b64url_example(self) -> None:
        # The 43-char token (the JWT-sig shape): one length parameter, no
        # padded= spelling — the example moved with the contract.
        assert tors.random_b64url(43, seed=7) == "Bi8SLaf0s_a4pi-vqthbTaOstZjDweDcEC5hW7S_CNp"

    def test_uuid4_example(self) -> None:
        assert tors.uuid4(seed=42) == "7848b5d7-11bc-4883-9963-17a3f9c90269"

    def test_uuid7_timestamp_round_trip_example(self) -> None:
        # The doc's caller-visible contract: the canonical string's first
        # two dash-free groups decode to the call's Unix epoch
        # milliseconds. Shape-pinned (the draw and the clock are both
        # live), the same ±5s window tests/test_random.py asserts.
        before = time.time() * 1000
        value = tors.uuid7()
        after = time.time() * 1000
        assert len(value) == 36
        assert value[14] == "7"
        ts = int(value[:8] + value[9:13], 16)
        assert before - 5_000 <= ts <= after + 5_000

    def test_uuid4_bytes_bytes_uuid4_bytes_example(self) -> None:
        # The bytes spellings' contract line, pinned: uuid4_bytes(seed=s)
        # is exactly the 16 bytes whose canonical hyphenated form is
        # uuid4(seed=s) — the doc's "one construction, two return
        # spellings" claim, at the doc's own example seed.
        raw = tors.uuid4_bytes(seed=42)
        assert len(raw) == 16
        assert stdlib_uuid.UUID(bytes=raw) == stdlib_uuid.UUID(tors.uuid4(seed=42))

    def test_uuid7_bytes_consumer_shape_examples(self) -> None:
        # The doc's two consumer shapes, pinned: the stdlib constructor
        # over the raw bytes carries version and variant through, and the
        # .hex()[:12] slice is the timestamp prefix (the u[:8] + u[9:13]
        # field's own bytes), both within the ±5s clock window.
        u = stdlib_uuid.UUID(bytes=tors.uuid7_bytes())
        assert (u.version, u.variant) == (7, stdlib_uuid.RFC_4122)
        before = time.time() * 1000
        prefix = tors.uuid7_bytes().hex()[:12]
        after = time.time() * 1000
        assert len(prefix) == 12
        assert before - 5_000 <= int(prefix, 16) <= after + 5_000


class TestRankFusionExamples:
    """docs/api.md's rank-fusion / IR-metrics section, pinned the same
    way: the fusion vector (with its tie and its cross-list votes) and
    the metric literals the doc shows, re-derived against the built
    extension."""

    def test_rank_fuse_tie_and_cross_list_votes_example(self) -> None:
        fused = tors.rank_fuse(
            [
                ["cat-a", "dog-b", "bird-c"],
                ["dog-b", "cat-a"],
                ["bird-c"],
            ]
        )
        assert fused == [
            ("cat-a", 0.03252247488101534),
            ("dog-b", 0.03252247488101534),
            ("bird-c", 0.032266458495966696),
        ]

    def test_rank_fuse_weighted_example(self) -> None:
        # docs/api.md's weighted-RRF example, pinned byte-exact (the same
        # discipline as the unweighted vector above).
        fused = tors.rank_fuse(
            [
                ["cat-a", "dog-b", "bird-c"],
                ["dog-b", "cat-a"],
                ["bird-c"],
            ],
            weights=[2.0, 1.0, 1.0],
        )
        assert fused == [
            ("cat-a", 0.04891591750396616),
            ("dog-b", 0.048651507139079855),
            ("bird-c", 0.04813947436898257),
        ]

    def test_score_fuse_examples(self) -> None:
        # docs/api.md's score_fuse section, all four output literals
        # pinned byte-exact (the rank_fuse discipline above, extended
        # to the score-space sibling).
        lists = [
            [("cat-a", 1.0), ("dog-b", 0.5)],
            [("dog-b", 0.8), ("cat-a", 0.2)],
            [("bird-c", 3.0)],
        ]
        assert tors.score_fuse(lists) == [
            ("cat-a", 2.0),
            ("dog-b", 2.0),
            ("bird-c", 0.5),
        ]
        assert tors.score_fuse(lists, method="linear") == [
            ("cat-a", 1.0),
            ("dog-b", 1.0),
            ("bird-c", 0.5),
        ]
        assert tors.score_fuse(lists, method="borda") == [
            ("cat-a", 0.5),
            ("dog-b", 0.5),
            ("bird-c", 0.0),
        ]
        assert tors.score_fuse(lists, weights=[2.0, 1.0, 1.0]) == [
            ("cat-a", 4.0),
            ("dog-b", 2.0),
            ("bird-c", 0.5),
        ]

    def test_metric_literals_example(self) -> None:
        ranked = ["cat-a", "dog-b", "bird-c", "fish-d"]
        relevant = {"cat-a", "bird-c", "whale-e"}
        assert tors.ndcg_at_k(ranked, relevant) == 0.7039180890341347
        assert tors.mrr(ranked, relevant) == 1.0
        assert tors.recall_at_k(ranked, relevant, 2) == 0.3333333333333333
        assert tors.recall_at_k(ranked, relevant, 4) == 0.6666666666666666
        assert tors.precision_at_k(ranked, relevant, 2) == 0.5
        assert tors.ndcg_at_k(ranked, relevant, k=2) == 0.6131471927654584
        assert tors.mrr(["x", "x", "a"], {"a"}, duplicates="preserve_positions") == (
            0.3333333333333333
        )
        assert (
            tors.precision_at_k(["a", "a", "b"], {"a", "b"}, 2, duplicates="preserve_positions")
            == 0.5
        )


class TestRecipeIngestExamples:
    """docs/recipe-ingest.md's examples: the decode-auto gate, the
    normalize cleanup, the code-block tooling, and the custom-hierarchy
    chunking, exactly as the recipe shows them."""

    def test_decode_auto_establishes_the_encoding(self) -> None:
        raw = "Café société — déjà vu".encode("windows-1252")
        assert tors.decode_auto(raw) == "Café société — déjà vu"
        text, codec = tors.decode_auto(raw, return_encoding=True)
        assert (text, codec) == ("Café société — déjà vu", "windows-1252")

    def test_normalize_messy_markdown_spacing(self) -> None:
        messy = "Line one   \n\n\n\nLine two\r\nLine three  "
        assert tors.normalize(messy) == "Line one\n\nLine two\nLine three"

    def test_extract_code_blocks_and_strip_fences(self) -> None:
        md = "Some notes.\n\n```python\nprint('hi')\n```\n\nMore prose after."
        assert tors.extract_code_blocks(md) == [("python", "print('hi')\n", 13, 39)]
        only_fence = "```python\nprint('hi')\n```"
        assert tors.strip_code_fences(only_fence) == "print('hi')\n"
        assert tors.strip_code_fences(md) == md

    def test_chunk_hierarchical_custom_literal_hierarchy(self) -> None:
        doc = (
            "# Title\nIntro paragraph here with some words.\n\n"
            "## Section One\nContent for section one goes here and continues a bit further.\n\n"
            "## Section Two\nMore content for section two, also fairly short."
        )
        chunks = tors.chunk_hierarchical(doc, 80, ["\n## ", "\n\n", ". ", " "])
        assert chunks == [(0, 46), (50, 125), (129, 189)]
        assert [doc[s:e] for s, e in chunks] == [
            "# Title\nIntro paragraph here with some words.\n",
            "Section One\nContent for section one goes here and continues a bit further.\n",
            "Section Two\nMore content for section two, also fairly short.",
        ]


class TestRecipeRetrievalExamples:
    """docs/recipe-retrieval.md's examples: the chunk/simhash/merkle/
    tf-idf pipeline, exactly as the recipe shows it."""

    def test_chunk_by_words_windowing(self) -> None:
        doc = " ".join(f"word{i}" for i in range(40))
        chunks = tors.chunk_by_words(doc, 10)
        # 10 words per window (the doc's contract: the budget is in
        # words through the word-boundary segmenter, so the byte widths
        # vary — word0..word9 is ~59, word10..word19 ~70).
        assert len(chunks) == 4
        assert [doc[s:e].count(" ") + 1 for s, e in chunks] == [10, 10, 10, 10]

    def test_simhash_near_dup_gate(self) -> None:
        corpus = [
            "The quick brown fox jumps over the lazy dog.",
            "The quick brown fox jumps over the lazy dog!",  # one-character edit
            "A lazy cat sleeps all day in the warm sun.",
            "Rust is a systems programming language focused on safety and speed.",
        ]
        fingerprints = [tors.simhash64(c) for c in corpus]

        def hamming(a: int, b: int) -> int:
            return (a ^ b).bit_count()

        near, unrelated = (
            hamming(fingerprints[0], fingerprints[1]),
            hamming(fingerprints[0], fingerprints[3]),
        )
        assert near <= 3, f"the one-character edit must be near-duplicate: {near}"
        assert unrelated > 15, f"an unrelated pair must sit far away: {unrelated}"

    def test_simhash_distance_examples(self) -> None:
        # docs/api.md's simhash_distance section: the one-word-edit pair
        # sits single-digit bits apart, and the self-distance is 0.
        a = tors.simhash64("the quick brown fox jumps over the lazy dog")
        b = tors.simhash64("the quick brown fox jumps over the lazy cat")
        assert tors.simhash_distance(a, b) == 9
        assert tors.simhash_distance(a, a) == 0

    def test_shingle_similarity_examples(self) -> None:
        # docs/api.md's shingle_jaccard/shingle_dice section: the case
        # reflow scores 1.0, the partial-overlap and empty-set rows are
        # pinned literals.
        assert (
            tors.shingle_jaccard(
                "The quarterly oil sample interval for field outages was adjusted",
                "the QUARTERLY oil sample interval for field outages was adjusted",
            )
            == 1.0
        )
        x = "alpha beta gamma delta epsilon zeta"
        y = "alpha beta gamma eta theta iota"
        assert tors.shingle_jaccard(x, y) == 0.14285714285714285
        assert tors.shingle_dice(x, y) == 0.25
        assert tors.shingle_jaccard("", "alpha beta gamma") == 0.0
        assert tors.shingle_jaccard("", "") == 1.0

    def test_dedup_near_dup_examples(self) -> None:
        # docs/api.md's dedup_near_dup section, both method rows and the
        # empty-corpus row pinned byte-exact.
        corpus = [
            "The quarterly oil sample interval was adjusted after the audit.",
            "the quarterly oil sample interval was adjusted after the audit",
            "The quarterly oil sample interval was extended after the audit.",
            "A completely different memo about the parking garage resurfacing.",
        ]
        assert tors.dedup_near_dup(corpus, threshold=0.8, method="simhash") == {
            "kept": [0, 3],
            "dropped": [1, 2],
            "groups": [[0, 1, 2], [3]],
        }
        assert tors.dedup_near_dup(corpus, threshold=0.8, method="shingle") == {
            "kept": [0, 2, 3],
            "dropped": [1],
            "groups": [[0, 1], [2], [3]],
        }
        assert tors.dedup_near_dup([]) == {"kept": [], "dropped": [], "groups": []}

    def test_merkle_diff_positional(self) -> None:
        a = "The quick brown fox jumps over the lazy dog.".split()
        b = "The quick brown fox jumps over the lazy dog!".split()
        assert tors.merkle_diff([w.encode() for w in a], [w.encode() for w in b]) == [8]

    def test_tf_idf_top_terms(self) -> None:
        corpus = [
            "The quick brown fox jumps over the lazy dog.",
            "The quick brown fox jumps over the lazy dog!",
            "A lazy cat sleeps all day in the warm sun.",
            "Rust is a systems programming language focused on safety and speed.",
        ]
        tfidf = tors.tf_idf(corpus)
        top = sorted(tfidf[0], key=lambda term_score: -term_score[1])[:3]
        assert top == [
            ("the", 2.4462871026284194),
            ("brown", 1.5108256237659907),
            ("dog", 1.5108256237659907),
        ]

    def test_highlight_snippet_example(self) -> None:
        # docs/api.md's highlight section, output literal pinned byte-exact
        # (including the SB10/SB11 trailing space the sentence carries —
        # the comment in the docs explains it).
        result = tors.highlight(
            "torque spec", "The pump failed. The bushing torque spec was 42 Nm. Replaced."
        )
        assert result == {
            "snippets": [
                {
                    "text": "The bushing torque spec was 42 Nm. ",
                    "start": 17,
                    "end": 52,
                    # exactly 4/9 (2 query terms, 7-token sentence, one
                    # contiguous run: Eq. 15's F1 is 2k/(n+m) under the
                    # power-law shaping), through the DP's f64 arithmetic
                    "score": 0.44444444444444436,
                }
            ],
            "score": 0.44444444444444436,
        }


class TestFuzzyAlignExamples:
    """docs/api.md's fuzzy_align_tokens section, pinned byte-exact against the
    built extension and its asyncio twin."""

    def test_fuzzy_align_tokens_examples(self) -> None:
        query = ["colour", "fox"]
        haystack = ["the", "quick", "color", "fox"]
        assert tors.fuzzy_align_tokens(query, haystack) == {
            "start": 2,
            "end": 4,
            "score": 0.9166665,
            "cost": 0.166667,
            "operations": None,
        }
        assert tors.fuzzy_align_tokens(query, haystack, include_ops=True) == {
            "start": 2,
            "end": 4,
            "score": 0.9166665,
            "cost": 0.166667,
            "operations": [
                {
                    "kind": "substitute",
                    "query_index": 0,
                    "haystack_index": 2,
                    "cost": 0.166667,
                },
                {"kind": "match", "query_index": 1, "haystack_index": 3, "cost": 0.0},
            ],
        }
        assert tors.fuzzy_align_tokens(["2024"], ["2025"]) is None
        assert tors.fuzzy_align_tokens(["2024"], ["2025"], token_threshold=0.75) == {
            "start": 0,
            "end": 1,
            "score": 0.75,
            "cost": 0.25,
            "operations": None,
        }

    def test_fuzzy_align_tokens_async_example(self) -> None:
        import asyncio

        import tors.aio

        query = ["colour", "fox"]
        haystack = ["the", "quick", "color", "fox"]
        assert asyncio.run(tors.aio.fuzzy_align_tokens(query, haystack)) == {
            "start": 2,
            "end": 4,
            "score": 0.9166665,
            "cost": 0.166667,
            "operations": None,
        }


class TestGroundingBatchExamples:
    """docs/api.md's ground_sentences / grounding_coverage sections, pinned
    byte-exact the way every other docs example here is: the literals the
    doc shows are re-derived against the built extension."""

    def test_ground_sentences_example(self) -> None:
        result = tors.ground_sentences(
            "The pump failed. The bushing torque spec was 42 Nm. Replaced.", "torque spec"
        )
        assert result == {
            "sentences": [
                {"text": "The pump failed. ", "start": 0, "end": 17, "score": 0.0},
                {
                    "text": "The bushing torque spec was 42 Nm. ",
                    "start": 17,
                    "end": 52,
                    # exactly 4/9, the same Equation 15 F1 highlight's
                    # example computes
                    "score": 0.44444444444444436,
                },
                {"text": "Replaced.", "start": 52, "end": 61, "score": 0.0},
            ],
            # the aggregate is the max per-sentence score
            "score": 0.44444444444444436,
        }

    def test_grounding_coverage_examples(self) -> None:
        assert (
            tors.grounding_coverage(
                "the quick brown fox jumps over the lazy dog", "the lazy dog jumps"
            )
            == 0.33333333333333337
        )
        assert tors.grounding_coverage("same words both sides", "same words both sides") == 1.0
        assert tors.grounding_coverage("alpha bravo charlie", "xray yankee zulu") == 0.0
        assert tors.grounding_coverage("", "text") == 0.0

    def test_grounding_report_example(self) -> None:
        # docs/api.md's grounding_report section, pinned byte-exact: the
        # lexical Grounded-in-Context shape over the pump-service text,
        # one source carrying the middle sentence, the query lens set.
        text = "The pump failed. The bushing torque spec was 42 Nm. Replaced."
        assert tors.grounding_report(
            text, ["Service log: the bushing torque spec was 42 Nm."], query="torque"
        ) == {
            "sentences": [
                {
                    "text": "The pump failed. ",
                    "start": 0,
                    "end": 17,
                    "best_source": 0,
                    "score": 0.16666666666666669,
                    "grounded": False,
                },
                {
                    "text": "The bushing torque spec was 42 Nm. ",
                    "start": 17,
                    "end": 52,
                    "best_source": 0,
                    "score": 0.8750000000000003,
                    "grounded": True,
                },
                {
                    "text": "Replaced.",
                    "start": 52,
                    "end": 61,
                    "best_source": None,
                    "score": 0.0,
                    "grounded": False,
                },
            ],
            "aggregate": {
                "grounded_ratio": 0.3333333333333333,
                "grounded": 1,
                "sentences": 3,
                "mean_score": 0.3472222222222223,
                "best_score": 0.8750000000000003,
                "coverage": 0.6363636363636365,
                "query_score": 0.25,
            },
        }
        # The no-sources degenerate shape the section pins too.
        assert tors.grounding_report(text, []) == {
            "sentences": [
                {
                    "text": "The pump failed. ",
                    "start": 0,
                    "end": 17,
                    "best_source": None,
                    "score": 0.0,
                    "grounded": False,
                },
                {
                    "text": "The bushing torque spec was 42 Nm. ",
                    "start": 17,
                    "end": 52,
                    "best_source": None,
                    "score": 0.0,
                    "grounded": False,
                },
                {
                    "text": "Replaced.",
                    "start": 52,
                    "end": 61,
                    "best_source": None,
                    "score": 0.0,
                    "grounded": False,
                },
            ],
            "aggregate": {
                "grounded_ratio": 0.0,
                "grounded": 0,
                "sentences": 3,
                "mean_score": 0.0,
                "best_score": 0.0,
                "coverage": 0.0,
                "query_score": 0.0,
            },
        }


class TestChunkQualityExamples:
    """docs/api.md's chunk_overlap_cost / chunk_quality sections, pinned
    byte-exact like every other docs example here."""

    def test_chunk_overlap_cost_examples(self) -> None:
        assert tors.chunk_overlap_cost(0.0) == 1.0
        assert tors.chunk_overlap_cost(0.2) == 1.25
        assert tors.chunk_overlap_cost(0.5) == 2.0
        assert tors.chunk_overlap_cost(0.75) == 4.0
        with pytest.raises(ValueError, match="asymptote"):
            tors.chunk_overlap_cost(1.0)

    def test_chunk_quality_examples(self) -> None:
        text = "The pump failed. The bushing torque spec was 42 Nm. Replaced."
        # Sentence-sized chunks: nothing crossed, every chunk IS its
        # sentence.
        assert tors.chunk_quality(tors.chunk_by_sentences(text, 1), text) == {
            "integrity": 1.0,
            "cohesion": 1.0,
        }
        # One chunk covering everything: no boundary crosses a sentence,
        # and each sentence's shingle set rides inside the chunk's
        # (Dice 2*2/(2+10) = 1/3 per sentence).
        assert tors.chunk_quality([(0, 61)], text) == {
            "integrity": 1.0,
            "cohesion": 0.31746031746031744,
        }
        # A boundary at 30 cuts the middle sentence (span (17, 52)):
        # integrity pays for it.
        assert tors.chunk_quality([(0, 30), (30, 61)], text) == {
            "integrity": 0.6666666666666667,
            "cohesion": 0.2857142857142857,
        }
        # The degenerate pin: no chunks, nothing crossed, nothing to
        # average.
        assert tors.chunk_quality([], text) == {"integrity": 1.0, "cohesion": 0.0}


class TestChunkMarkdownExamples:
    """docs/api.md's chunk_markdown section, pinned literal by literal."""

    def test_chunk_markdown_examples(self) -> None:
        md = "# Guide\n\nIntro paragraph.\n\n## Setup\n\nInstall the package."
        chunks = tors.chunk_markdown(md, 40)
        assert chunks == [
            {"start": 0, "end": 25, "section_path": ("Guide",)},
            {"start": 27, "end": 57, "section_path": ("Guide", "Setup")},
        ]
        assert [md[chunk["start"] : chunk["end"]] for chunk in chunks] == [
            "# Guide\n\nIntro paragraph.",
            "## Setup\n\nInstall the package.",
        ]
        overlap_text = "alpha beta gamma delta epsilon zeta"
        assert tors.chunk_markdown(overlap_text, 18, overlap=6) == [
            {"start": 0, "end": 17, "section_path": ()},
            {"start": 11, "end": 23, "section_path": ()},
            {"start": 17, "end": 35, "section_path": ()},
        ]

    def test_async_chunk_markdown_example(self) -> None:
        md = "# Guide\n\nIntro paragraph.\n\n## Setup\n\nInstall the package."
        async_chunks = asyncio.run(tors.aio.chunk_markdown(md, 40))
        assert async_chunks == [
            {"start": 0, "end": 25, "section_path": ("Guide",)},
            {"start": 27, "end": 57, "section_path": ("Guide", "Setup")},
        ]
        assert async_chunks == tors.chunk_markdown(md, 40)


class TestDocumentsGeometryExamples:
    """docs/api.md's page_geometry / page_layout / page_tables examples, the
    class sections' repr literals, and the PDF-only family's page_labels /
    page_markdown / page_text / security / link walk examples, pinned the same
    way every other docs example here is: re-derived against the built
    extension, byte-exact (the native classes' reprs and Python-shape pins
    included)."""

    def test_page_geometry_examples(self) -> None:
        import tors.documents

        entries = tors.documents.page_geometry(ENGINES_DIR / "engines_two_page.pdf")
        assert [(e.width_pt, e.height_pt, e.rotation, e.crop) for e in entries] == [
            (612.0, 792.0, 0, None),
            (612.0, 792.0, 0, None),
        ]
        assert repr(entries[0]) == (
            "PageGeometry(width_pt=612.0, height_pt=792.0, rotation=0, crop=None)"
        )
        assert tors.documents.page_geometry(
            data=b"unit,status\nT-101,healthy\nT-102,failing\n"
        ) == [None]

    def test_page_layout_examples(self) -> None:
        import tors.documents

        pages = tors.documents.page_layout(ENGINES_DIR / "engines_two_page.pdf")
        assert (pages[0].page_index, pages[0].spans[0].text, pages[0].spans[0].bbox) == (
            0,
            "first page line",
            (50.0, 700.0, 71.36399841308594, 12.0),
        )
        line = pages[1].lines[0]
        assert line.text == "second page line"
        assert [(w.text, w.bbox) for w in line.words] == [
            ("second", (50.0, 700.0, 38.68798828125, 12.0)),
            ("page", (92.02398681640625, 700.0, 26.68798828125, 12.0)),
            ("line", (122.0479736328125, 700.0, 18.6719970703125, 12.0)),
        ]
        assert " ".join(w.text for w in line.words) == line.text
        assert repr(line) == (
            'TextLine(text="second page line", bbox=(50.0, 700.0, 90.71997, 12.0), '
            'words=[("second", (50.0, 700.0, 38.68799, 12.0)), '
            '("page", (92.02399, 700.0, 26.687988, 12.0)), '
            '("line", (122.04797, 700.0, 18.671997, 12.0))])'
        )
        # the pages= PDF-only refusal, byte-exact (the doc's example)
        with pytest.raises(ValueError) as raised:
            tors.documents.page_layout(ENGINES_DIR / "engines_report.docx", pages=[0])
        assert str(raised.value) == 'pages= applies to PDF documents only, not "docx"'

    def test_page_tables_examples(self) -> None:
        """docs/api.md's page_tables section examples and the class
        sections' repr literals, re-derived against the built extension."""
        import tors.documents

        # the no-tables page (the doc's example)
        entry = tors.documents.page_tables(ENGINES_DIR / "engines_two_page.pdf")[0]
        assert entry.tables == [] and entry.tables_refused is False

        # the office row: the capability statement with the format marker
        (docx_entry,) = tors.documents.page_tables(ENGINES_DIR / "engines_report.docx")
        assert docx_entry.tables == [] and docx_entry.tables_refused is False
        assert docx_entry.format == "docx"
        assert repr(docx_entry) == (
            'PageTables(page_index=0, format="docx", geometry=None, tables=[], '
            "tables_refused=False)"
        )

        # the cells: the ruled 2x2 fixture's goldens (the doc's example)
        from documents import generate_pdf_table_ruled

        (entry,) = tors.documents.page_tables(data=generate_pdf_table_ruled())
        assert (entry.tables[0].col_count, entry.tables[0].has_header) == (2, False)
        assert [(cell.text, cell.bbox) for cell in entry.tables[0].rows[0].cells] == [
            ("A", (100.0, 700.0, 200.0, 100.0)),
            ("B", (300.0, 700.0, 200.0, 100.0)),
        ]
        assert entry.tables_refused is False
        assert type(entry.tables[0]).__name__ == "Table"
        assert repr(entry.tables[0].rows[0].cells[0]) == (
            'Cell(text="A", bbox=(100.0, 700.0, 200.0, 100.0), colspan=1, rowspan=1)'
        )

    def test_pdf_page_labels_examples(self) -> None:
        """docs/api.md's pdf_page_labels section examples, re-derived
        against the built extension."""
        import tors.documents

        # the three-style golden (the doc's example)
        from documents import generate_pdf_page_labels

        labels = tors.documents.pdf_page_labels(data=generate_pdf_page_labels())
        assert labels == ["iii", "iv", "v", "A-1", "A-2", "cover"]

        # a tree-less PDF: declared nowhere — the caller fabricates the
        # ordinal (the doc's None example)
        treeless = tors.documents.pdf_page_labels(ENGINES_DIR / "engines_two_page.pdf")
        assert treeless == [None, None]

    def test_pdf_page_markdown_examples(self) -> None:
        """docs/api.md's pdf_page_markdown section examples, re-derived
        against the built extension: the per-page list, the join oracle,
        the normalized selection, and the same-bytes citation loop."""
        import tors.documents

        raw = (ENGINES_DIR / "engines_two_page.pdf").read_bytes()

        # one entry per physical page, document order (the doc's first example)
        assert tors.documents.pdf_page_markdown(data=raw) == [
            "first page line\n",
            "second page line\n",
        ]

        # the join oracle: the list IS the whole-document conversion,
        # page-marked (the doc's True literal)
        assert (
            "\n---\n\n".join(tors.documents.pdf_page_markdown(data=raw))
            == tors.documents.to_markdown(data=raw)[1]
        )

        # a selection normalizes into document order: parallel to
        # sorted(set(pages)), never the caller's input order
        assert tors.documents.pdf_page_markdown(data=raw, pages=[1, 0, 1]) == [
            "first page line\n",
            "second page line\n",
        ]

        # the citation loop: labels and per-page markdown from the SAME
        # bytes object, so the surfaces can never skew their alignment
        labels = tors.documents.pdf_page_labels(data=raw)
        marks = tors.documents.pdf_page_markdown(data=raw)
        citations = [
            (
                labels[page] if labels[page] is not None else f"page {page}",
                markdown,
            )
            for page, markdown in enumerate(marks)
            if markdown
        ]
        assert citations == [
            ("page 0", "first page line\n"),
            ("page 1", "second page line\n"),
        ]

    def test_pdf_page_markdown_citations_preserve_declared_empty_labels(self) -> None:
        """Only None invites an ordinal fallback; "" is a declared label."""
        import io

        from pypdf import PdfWriter

        import tors.documents

        writer = PdfWriter(clone_from=ENGINES_DIR / "engines_two_page.pdf")
        writer.set_page_label(0, 1, prefix="")
        output = io.BytesIO()
        writer.write(output)
        raw = output.getvalue()

        labels = tors.documents.pdf_page_labels(data=raw)
        marks = tors.documents.pdf_page_markdown(data=raw)
        assert labels == ["", ""]
        citations = [
            (
                labels[page] if labels[page] is not None else f"page {page}",
                markdown,
            )
            for page, markdown in enumerate(marks)
            if markdown
        ]
        assert citations == [
            ("", "first page line\n"),
            ("", "second page line\n"),
        ]

    def test_pdf_page_text_examples(self) -> None:
        """docs/api.md's pdf_page_text section examples, re-derived against
        the built extension: the per-page list, the cross-surface oracle, the
        normalized selection, and the same-bytes citation loop."""
        import tors.documents

        raw = (ENGINES_DIR / "engines_two_page.pdf").read_bytes()

        # one entry per physical page, document order (the doc's first example)
        assert tors.documents.pdf_page_text(data=raw) == [
            "first page line",
            "second page line",
        ]

        # the cross-surface oracle: the list IS `pdf_extract`'s per-page text
        # (the doc's True literal)
        assert (
            tors.documents.pdf_page_text(data=raw)
            == tors.documents.pdf_extract(data=raw)[0]
        )

        # a selection normalizes into document order: parallel to
        # sorted(set(pages)), never the caller's input order
        assert tors.documents.pdf_page_text(data=raw, pages=[1, 0, 1]) == [
            "first page line",
            "second page line",
        ]

        # the citation loop: labels and per-page text from the SAME bytes
        # object, so the surfaces can never skew their alignment
        labels = tors.documents.pdf_page_labels(data=raw)
        texts = tors.documents.pdf_page_text(data=raw)
        citations = [
            (
                labels[page] if labels[page] is not None else f"page {page}",
                text,
            )
            for page, text in enumerate(texts)
            if text
        ]
        assert citations == [
            ("page 0", "first page line"),
            ("page 1", "second page line"),
        ]

    def test_pdf_security_examples(self) -> None:
        """docs/api.md's pdf_security section examples, re-derived
        against the built extension."""
        import tors.documents

        # the unencrypted report (the doc's first example)
        from documents import ENGINES_CORPUS, encrypted_pdf

        report = tors.documents.pdf_security(data=ENGINES_CORPUS["pdf_two_page"])
        assert (report.encrypted, report.permissions) == (False, None)

        # the locked report, then the unlock (the doc's examples)
        locked = encrypted_pdf()
        report = tors.documents.pdf_security(data=locked)
        assert (report.encrypted, report.unlocked_with_supplied_password) == (True, False)
        report = tors.documents.pdf_security(data=locked, password="torque")
        assert (
            report.unlocked_with_supplied_password,
            report.owner_password_only,
        ) == (True, False)

        # the class sections' repr literals (Python-shape pins)
        assert repr(report).startswith(
            "PdfSecurity(encrypted=True, unlocked_with_supplied_password=True"
        )
        permissions = report.permissions
        assert permissions is not None and permissions.raw_p == -4
        assert repr(permissions).startswith("PdfPermissions(print_low_res=True")

    def test_pdf_link_uris_examples(self) -> None:
        """docs/api.md's pdf_link_uris examples: the annotated fixture's one
        URI, the empty walk over a document with no link annotations, and the
        pre-inspection ceiling's fitting and over-limit answers."""
        import tors.documents

        assert tors.documents.pdf_link_uris(ENGINES_DIR / "engines_link.pdf") == [
            ["https://handbook.example.com/guide"]
        ]
        assert tors.documents.pdf_link_uris(ENGINES_DIR / "engines_two_page.pdf") == [
            [],
            [],
        ]
        assert tors.documents.pdf_link_uris(
            ENGINES_DIR / "engines_link.pdf", max_pages=1
        ) == [["https://handbook.example.com/guide"]]
        with pytest.raises(ValueError) as raised:
            tors.documents.pdf_link_uris(
                ENGINES_DIR / "engines_two_page.pdf", max_pages=1
            )
        assert (
            str(raised.value)
            == "PDF extraction count 2 exceeds the max_pages ceiling of 1"
        )

    def test_pdf_outlines_examples(self) -> None:
        """docs/api.md's pdf_outlines examples: the nested guide fixture's
        flat preorder reprs and its (level, parent, page_index) rows."""
        import tors.documents
        from documents import generate_pdf_outline_guide

        items = tors.documents.pdf_outlines(data=generate_pdf_outline_guide())
        assert [repr(item) for item in items] == [
            'PdfOutlineItem(title="Overview", level=0, parent=None, page_index=0, uri=None)',
            'PdfOutlineItem(title="Install", level=1, parent=0, page_index=1, uri=None)',
            'PdfOutlineItem(title="Web manual", level=2, parent=1, page_index=None, '
            'uri="https://handbook.example.com/guide")',
            'PdfOutlineItem(title="Appendix", level=0, parent=None, page_index=1, uri=None)',
        ]
        assert [(item.level, item.parent, item.page_index) for item in items] == [
            (0, None, 0),
            (1, 0, 1),
            (2, 1, None),
            (0, None, 1),
        ]

    def test_pdf_form_fields_examples(self) -> None:
        """docs/api.md's pdf_form_fields examples: the survey fixture's field
        reprs, typed values, options, widgets, and rotated-page render box."""
        import tors.documents
        from documents import generate_pdf_form_survey

        fields = tors.documents.pdf_form_fields(data=generate_pdf_form_survey())
        assert [field.name for field in fields] == [
            "applicant.name",
            "applicant.agree",
            "applicant.plan",
            "applicant.contact",
            "applicant.signature",
        ]
        assert repr(fields[0]) == (
            'PdfFormField(name="applicant.name", field_type="text", value_set=True, '
            "options=0, widgets=1)"
        )
        assert (fields[0].value, fields[0].tooltip, fields[0].read_only) == (
            "Ada Lovelace",
            "Legal name",
            True,
        )
        assert (fields[0].page_index, fields[0].bbox) == (
            0,
            (72.0, 700.0, 228.0, 20.0),
        )
        assert fields[2].options == [("standard", "standard"), ("pro", "Pro plan")]
        assert fields[3].value == "email"
        assert [widget.page_index for widget in fields[3].widgets] == [0, 1]
        assert fields[3].widgets[1].bbox == (100.0, 520.0, 20.0, 20.0)
        assert (fields[4].field_type, fields[4].value) == ("signature", True)
        assert repr(fields[1].widgets[0]) == (
            'PdfFormWidget(page_index=0, bbox=(72.0, 660.0, 20.0, 20.0), '
            'appearance_state="Yes", on_state="Yes")'
        )

    def test_pdf_document_examples(self) -> None:
        """docs/api.md's PdfDocument section example, re-derived against the
        built extension."""
        import tors.documents
        from documents import ENGINES_CORPUS

        raw = ENGINES_CORPUS["pdf_two_page"]
        with tors.documents.PdfDocument.open(data=raw) as doc:
            assert doc.page_count == 2
            assert doc.outlines() == []
            assert doc.form_fields() == []
            assert doc.page_markdown() == tors.documents.pdf_page_markdown(data=raw)
            assert doc.to_text() == tors.documents.to_text(data=raw)[1]
        assert doc.closed is True
        with pytest.raises(ValueError, match="^PdfDocument is closed$"):
            _ = doc.page_count

    def test_pdf_structure_examples_run_from_repository_root(self) -> None:
        code = (
            "from tests.documents import ENGINES_CORPUS\n"
            "from tests.documents import generate_pdf_form_survey, generate_pdf_outline_guide\n"
            "import tors.documents\n"
            "assert len(tors.documents.pdf_outlines(data=generate_pdf_outline_guide())) == 4\n"
            "assert len(tors.documents.pdf_form_fields(data=generate_pdf_form_survey())) == 5\n"
            "with tors.documents.PdfDocument.open(data=ENGINES_CORPUS['pdf_two_page']) as doc:\n"
            "    assert doc.outlines() == []\n"
            "    assert doc.form_fields() == []\n"
        )

        completed = subprocess.run(
            [sys.executable, "-c", code],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

        assert completed.returncode == 0, completed.stderr

    def test_documents_bookmark_guide_examples(self) -> None:
        """docs/documents.md's PDF outlines guide example, re-derived against
        the built extension."""
        import tors.documents
        from documents import generate_pdf_outline_guide

        items = tors.documents.pdf_outlines(data=generate_pdf_outline_guide())
        assert [
            (item.level, item.parent, item.title, item.page_index) for item in items
        ] == [
            (0, None, "Overview", 0),
            (1, 0, "Install", 1),
            (2, 1, "Web manual", None),
            (0, None, "Appendix", 1),
        ]

    def test_documents_form_guide_examples(self) -> None:
        """docs/documents.md's AcroForm fields guide and widget-box examples,
        re-derived against the built extension."""
        import tors.documents
        from documents import generate_pdf_form_survey

        fields = tors.documents.pdf_form_fields(data=generate_pdf_form_survey())
        assert [(field.name, field.field_type, field.value) for field in fields] == [
            ("applicant.name", "text", "Ada Lovelace"),
            ("applicant.agree", "checkbox", True),
            ("applicant.plan", "combo_box", "pro"),
            ("applicant.contact", "radio", "email"),
            ("applicant.signature", "signature", True),
        ]
        assert repr(fields[0]) == (
            'PdfFormField(name="applicant.name", field_type="text", value_set=True, '
            "options=0, widgets=1)"
        )
        assert (fields[0].page_index, fields[0].bbox) == (
            0,
            (72.0, 700.0, 228.0, 20.0),
        )
        assert fields[3].widgets[1].bbox == (100.0, 520.0, 20.0, 20.0)


class TestDocumentsHtmlExtractExamples:
    """docs/api.md's html_title / html_extract section examples, re-derived
    against the built extension (the same pin every docs literal here
    carries; the markdown literal the doc previews with `...` is pinned to
    its full text, the preview being its prefix)."""

    def test_html_title_examples(self) -> None:
        import tors.documents

        assert (
            tors.documents.html_title(ENGINES_DIR / "engines_page.html")
            == "Page Title"
        )
        assert (
            tors.documents.html_title(data=b"<html><body>no head at all</body></html>") is None
        )

    def test_html_extract_example(self) -> None:
        import tors.documents

        result = tors.documents.html_extract(
            ENGINES_DIR / "engines_page.html",
            exclude_tags=tors.documents.HTML_BOILERPLATE_TAGS,
        )
        assert result.title == "Page Title"
        assert result.markdown == (
            "# Annual Engineering Report\n\n## Transformer Program\n\n"
            "See the [field handbook](https://handbook.example.com/torque) for torque tables.\n\n"
            "- first checkpoint\n- second checkpoint\n  * nested detail\n\n"
            "| Unit  | Status  |\n| ----- | ------- |\n| T-101 | healthy |\n\n"
            "> Mention the Q3 outage.\n\n```\nx = 1\n```\n"
        )

    def test_html_extract_main_content_example(self) -> None:
        import tors.documents

        page = (
            b"<html><head><title>Ferry timetable</title></head><body>"
            b"<nav><a href='/'>Home</a></nav>"
            b"<article><h1>Harbor ferries</h1>"
            b"<p>The first crossing leaves at six in the morning.</p>"
            b"<p>The last boat returns at nine in the evening.</p>"
            b"</article><footer>Copyright 2026</footer></body></html>"
        )
        selected = tors.documents.html_extract(data=page, main_content=True)

        assert selected.title == "Ferry timetable"
        assert selected.markdown == (
            "## Harbor ferries\n\n"
            "The first crossing leaves at six in the morning.\n\n"
            "The last boat returns at nine in the evening.\n"
        )


class TestDocumentsHtmlLinksExamples:
    """docs/api.md's html_links section example, re-derived against the
    built extension."""

    def test_html_links_example(self) -> None:
        import tors.documents

        page = (
            b"<html><head><base href='https://handbook.example.com/docs/'></head><body>"
            b"<a href='torque' rel='nofollow'>Torque tables</a>"
            b"<a href='javascript:void(0)'>Menu</a>"
            b"</body></html>"
        )
        result = tors.documents.html_links(data=page)

        assert result.base_url == "https://handbook.example.com/docs/"
        assert result.links[0].text == "Torque tables"
        assert result.links[0].href == "torque"
        assert result.links[0].resolved_href == "https://handbook.example.com/docs/torque"
        assert result.links[0].rel == "nofollow"
        assert result.links[1].resolved_href is None


class TestIndexExamples:
    """docs/index.md's quick-start literals."""

    def test_quick_start_text_ops(self) -> None:
        assert tors.normalize("line one  \n\n\n\nline two\r\n") == "line one\n\nline two"
        assert tors.chunk_text("cats are cute and cats are fun", 12) == [
            (0, 8),
            (8, 17),
            (17, 26),
            (26, 30),
        ]
        assert tors.find_patterns(["cat", "catalogue"], "the cat sat in the catalogue") == [
            (4, 7, 0),
            (19, 28, 1),
        ]

    def test_quick_start_documents_routing(self) -> None:
        """The classify-routing shape on a generated single-page PDF: the
        classifier's verdict (image_only/pages_needing_ocr) drives the
        recipe's route-to-OCR branches; the extract leg is pinned by the
        documents battery."""
        import pathlib
        import tempfile

        content = b"BT /F1 18 Tf 50 700 Td (Quarterly Review Q3 2026) Tj ET"
        path = pathlib.Path(tempfile.mkdtemp()) / "incoming.pdf"
        path.write_bytes(pdf_from_objects(pdf_page_objects(content)))

        import tors.documents

        cls = tors.documents.pdf_classify(str(path))
        assert not cls.image_only, "a born-digital page is not a scan"
        assert cls.pages_needing_ocr == []


class TestDocumentStructureExamples:
    """docs/api.md's document_structure section example (the structure
    surface's worked example), re-derived against the built extension."""

    def test_document_structure_example(self) -> None:
        import sys

        import tors.documents

        sys.path.insert(0, "tests")
        from documents import generate_xlsx_structure

        report = tors.documents.document_structure(data=generate_xlsx_structure())
        assert report.format == "xlsx"
        payload = report.payload
        assert isinstance(payload, tors.documents.XlsxStructure)
        assert [(sheet.name, sheet.state, sheet.used_range) for sheet in payload.sheets] == [
            ("Visible", "visible", "A1:D5"),
            ("Hidden", "hidden", None),
            ("VeryHidden", "veryHidden", None),
        ]
        assert payload.chartsheets == ["ChartTab"]
        assert [(tab.name, tab.kind) for tab in payload.tabs] == [
            ("Visible", "worksheet"),
            ("Hidden", "worksheet"),
            ("VeryHidden", "worksheet"),
            ("ChartTab", "chart"),
        ]
        cell = payload.sheets[0].cells[0]
        assert (cell.ref, cell.type, cell.value) == ("A1", "string", "unit label")

    def test_document_structure_temporal_and_cell_cap_examples(self) -> None:
        """The temporal-decoding and max_cell_chars worked example, re-derived
        against the built extension: decoded types/values, the file's own
        serial and format provenance, and the per-cell cap's markers."""
        import sys

        import tors.documents

        sys.path.insert(0, "tests")
        from documents import generate_xlsx_shared_text, generate_xlsx_temporal

        report = tors.documents.document_structure(data=generate_xlsx_temporal())
        cells = report.payload.sheets[0].cells
        assert [(c.ref, c.type, c.value, c.raw_serial) for c in cells[:4]] == [
            ("A1", "date", "2026-01-02", 46024.0),
            ("A2", "datetime", "2026-01-02T03:04:05.12", 46024.12783703703),
            ("A3", "time", "12:30:15", 0.5210069444444444),
            ("A4", "duration", "PT36H30M", 1.520833333333333),
        ]
        assert (cells[0].number_format_id, cells[0].number_format) == (164, "yyyy-mm-dd")

        big = tors.documents.document_structure(
            data=generate_xlsx_shared_text("x" * 40_000, cells=2),
            max_cell_chars=100,
        )
        cell = big.payload.sheets[0].cells[0]
        assert (
            len(cell.value),
            cell.value_truncated,
            big.payload.text_truncated,
        ) == (100, True, True)


class TestDocumentsMsgExamples:
    """docs/documents.md's Outlook messages section and docs/api.md's msg
    literals (the Format.MSG enum member, the conversion pair's header block,
    the sniff answer, and the document_structure worked example), re-derived
    against the built extension."""

    def test_conversion_examples(self) -> None:
        import sys

        import tors.documents

        sys.path.insert(0, "tests")
        from documents import generate_msg_structure

        assert tors.documents.Format.MSG == "msg"
        assert tors.documents.sniff(generate_msg_structure()) is tors.documents.Format.MSG

        fmt, markdown = tors.documents.to_markdown(data=generate_msg_structure())
        assert fmt is tors.documents.Format.MSG
        assert markdown == (
            "# Quarterly & <numbers> \u00e9\n\n"
            "**From:** Alice & Bob <alice@example.com>\n\n"
            "**Date:** 2026-12-07T16:26:35Z\n\n"
            "---\n\n"
            "HTML body\n"
        )
        fmt, text = tors.documents.to_text(data=generate_msg_structure())
        assert fmt is tors.documents.Format.MSG
        assert text == (
            "Quarterly & <numbers> \u00e9\n\n"
            "From: Alice & Bob <alice@example.com>\n\n"
            "Date: 2026-12-07T16:26:35Z\n\n"
            "HTML body\n"
        )
        assert tors.documents.page_geometry(data=generate_msg_structure()) == [None]

    def test_document_structure_example(self) -> None:
        import sys

        import tors.documents

        sys.path.insert(0, "tests")
        from documents import generate_msg_structure

        report = tors.documents.document_structure(data=generate_msg_structure())
        assert report.format == "msg"
        message = report.payload
        assert isinstance(message, tors.documents.MsgStructure)
        assert (
            message.sender.name,
            message.sender.address,
            message.sender.address_type,
        ) == ("Alice & Bob", "alice@example.com", "SMTP")
        assert [(person.name, person.address, person.address_type) for person in message.cc] == [
            ("Carol", "/o=Contoso/cn=Carol", "EX")
        ]
        assert (message.sent_at, message.received_at) == (
            "2026-12-07T16:26:35Z",
            "2026-12-07T16:26:40Z",
        )
        assert (
            message.body_format,
            message.body_html,
            message.body_text,
            message.has_rtf,
        ) == ("html", "<p>HTML body</p>", "Plain body text.", False)
        attachment = message.attachments[0]
        assert (
            attachment.index,
            attachment.filename,
            attachment.size_bytes,
            attachment.method,
        ) == (0, "quarterly.txt", 16, "by_value")
        assert message.attachments[1].method == "embedded_msg"


class TestPageContentExamples:
    """docs/api.md's page_images / page_text_chars section examples,
    re-derived against the built extension."""

    def test_page_images_container_and_pixel_examples(self) -> None:
        import sys

        import tors.documents

        sys.path.insert(0, "tests")
        from documents import (
            generate_pdf_layout_dct,
            generate_pdf_layout_gradient,
        )

        # the container passthrough: the JPEG the file itself carries
        entry = tors.documents.page_images(
            data=generate_pdf_layout_dct(), decode="container"
        )[0]
        img = entry.images[0]
        assert (img.color_space, img.data.kind, img.data.container, len(img.data.bytes)) == (
            "DeviceRGB",
            "container",
            "jpeg",
            301,
        )

        # the pixel decode: the gradient's own bytes
        entry = tors.documents.page_images(
            data=generate_pdf_layout_gradient(), decode="pixels"
        )[0]
        img = entry.images[0]
        assert (img.data.kind, img.data.pixel_format, len(img.data.pixels), img.data.bpc) == (
            "raw",
            "grayscale",
            4096,
            8,
        )

    def test_page_text_chars_join_example(self) -> None:
        import sys

        import tors.documents

        sys.path.insert(0, "tests")
        from documents import generate_pdf_layout_baseline

        page = tors.documents.page_text_chars(data=generate_pdf_layout_baseline())[0]
        assert "".join(c.char for c in page.chars[:5]) == "Hello"
        # y is the baseline; descenders hang below the box's bottom edge
        assert page.chars[0].bbox[:2] == (72.0, 700.0)


class TestDocumentImagesExamples:
    """docs/documents.md's embedded-image-placements section examples,
    re-derived against the built extension: the extraction quickstart (path
    lane, ``include_bytes=True``), the metadata-only cache-preflight recipe
    (``include_bytes=False`` + ``img.sha256``), the completeness-check
    literals, the PDF refusal naming ``page_images``, and the async usage the
    API reference states."""

    @staticmethod
    def _report_docx(tmp_path: Path) -> Path:
        """The quickstart's ``report.docx``: the deterministic three-placement
        document (a logo placed twice plus a detail image) written to the
        path the docs' snippet opens."""
        path = tmp_path / "report.docx"
        path.write_bytes(generate_docx_images())
        return path

    def test_document_images_quickstart(self, tmp_path: Path) -> None:
        """docs/documents.md's quickstart loop, every documented field pinned
        byte-exact against the built extension."""
        import hashlib

        import tors.documents

        result = tors.documents.document_images(self._report_docx(tmp_path), include_bytes=True)
        assert (result.format, len(result.images)) == ("docx", 3)
        logo = result.images[0]
        assert (
            logo.index,
            logo.media_type,
            logo.format,
            logo.width_px,
            logo.height_px,
            logo.dpi,
        ) == (0, "image/png", "png", 10, 20, None)
        assert (
            logo.source_path,
            logo.location,
            logo.section,
            logo.section_label,
        ) == ("word/media/logo.png", "word/document.xml#rId1", 1, None)
        assert (logo.heading, logo.alt_text, logo.caption) == (
            "Overview",
            "Logo alt",
            "Logo caption",
        )
        assert logo.size_bytes == 58
        assert logo.sha256 == "680446acfc6004b77c43ef40f9b0d861b958f0efc7b93b6f8055bbfd6813167a"
        # the data is the verified raw payload; the hash matches it
        assert len(logo.data) == logo.size_bytes
        assert hashlib.sha256(logo.data).hexdigest() == logo.sha256
        # the second placement is the same source re-placed: distinct
        # provenance, one shared payload hash
        repeat = result.images[1]
        assert repeat.sha256 == logo.sha256
        assert repeat.location == "word/document.xml#rId2"
        assert result.images[2].sha256 == (
            "c84f3e484e75fc45b96c59e6649cd7e49fa2200bdc9b6f9233fcb4d617b22f6d"
        )

    def test_document_images_cache_preflight_example(self, tmp_path: Path) -> None:
        """docs/documents.md's metadata-only cache-preflight recipe:
        ``include_bytes=False`` returns identical metadata with ``data=None``
        and zero Python image bytes."""
        import tors.documents

        path = self._report_docx(tmp_path)
        eager = tors.documents.document_images(path, include_bytes=True)
        meta = tors.documents.document_images(path, include_bytes=False)
        keys = [(image.sha256, image.size_bytes) for image in meta.images]
        assert keys == [
            (
                "680446acfc6004b77c43ef40f9b0d861b958f0efc7b93b6f8055bbfd6813167a",
                58,
            ),
            (
                "680446acfc6004b77c43ef40f9b0d861b958f0efc7b93b6f8055bbfd6813167a",
                58,
            ),
            (
                "c84f3e484e75fc45b96c59e6649cd7e49fa2200bdc9b6f9233fcb4d617b22f6d",
                58,
            ),
        ]
        assert all(image.data is None for image in meta.images)
        # identical metadata, counters, flags, and diagnostics
        for eager_image, meta_image in zip(eager.images, meta.images, strict=True):
            assert (
                eager_image.media_type,
                eager_image.format,
                eager_image.width_px,
                eager_image.height_px,
                eager_image.dpi,
                eager_image.size_bytes,
                eager_image.sha256,
                eager_image.source_path,
                eager_image.location,
            ) == (
                meta_image.media_type,
                meta_image.format,
                meta_image.width_px,
                meta_image.height_px,
                meta_image.dpi,
                meta_image.size_bytes,
                meta_image.sha256,
                meta_image.source_path,
                meta_image.location,
            )
        assert (eager.entries_truncated, eager.bytes_truncated, eager.text_truncated) == (
            meta.entries_truncated,
            meta.bytes_truncated,
            meta.text_truncated,
        )
        assert (eager.skipped_oversized, eager.unreadable_parts) == (
            meta.skipped_oversized,
            meta.unreadable_parts,
        )

    def test_document_images_completeness_check_example(self, tmp_path: Path) -> None:
        """docs/documents.md's completeness-check snippet: the clean report's
        literals, and the flags speaking under tightened budgets."""
        import tors.documents

        result = tors.documents.document_images(self._report_docx(tmp_path))
        assert (
            result.entries_truncated,
            result.bytes_truncated,
            result.text_truncated,
        ) == (False, False, False)
        assert (result.skipped_oversized, result.unreadable_parts) == (0, [])

        # the documented degradation: a per-placement ceiling skips placements
        # whose unique source exceeds it; the unique-source total budget stops
        # extraction
        skipped = tors.documents.document_images(self._report_docx(tmp_path), max_image_bytes=32)
        assert (len(skipped.images), skipped.skipped_oversized) == (0, 3)
        assert (
            skipped.entries_truncated,
            skipped.bytes_truncated,
            skipped.text_truncated,
        ) == (False, False, False)
        budget_stopped = tors.documents.document_images(
            self._report_docx(tmp_path), max_total_bytes=50
        )
        assert budget_stopped.images == []
        assert (budget_stopped.bytes_truncated, budget_stopped.entries_truncated) == (
            True,
            True,
        )

    def test_document_images_pdf_refusal_names_page_images(self) -> None:
        """The documented fail-closed PDF refusal: the message names
        ``page_images``, raised before any whole-file read."""
        import tors.documents

        with pytest.raises(ValueError) as exc:
            tors.documents.document_images(data=generate_pdf_link())
        assert str(exc.value) == (
            "document_images cannot serve pdf: PDF images are served by "
            "page_images (page-indexed, positioned image handles with bytes "
            "under its decode option); use page_images for PDF documents"
        )

    def test_document_images_async_usage_example(self, tmp_path: Path) -> None:
        """The async usage docs/api.md states: ``await
        tors.documents.aio.document_images(...)`` returns the same report as
        the sync spelling."""
        import tors.documents
        import tors.documents.aio

        path = self._report_docx(tmp_path)
        sync_result = tors.documents.document_images(path)

        async def run() -> None:
            assert await tors.documents.aio.document_images(path) == sync_result

        asyncio.run(run())


class TestPageFurnitureExamples:
    """docs/documents.md's running-headers-and-footers section and
    docs/api.md's detect_page_furniture / PageFurniture literals, re-derived
    against the built extension: the quick-start report and strip literals,
    the real-PDF pdf_page_text pairing, the async detection plus
    thread-hopped strip pattern, and the quoted refusal messages."""

    _PAGES = [
        "Quarterly Review\nBody alpha text.\nPage 1\n",
        "Quarterly Review\nBody bravo text.\nPage 2\n",
        "Quarterly Review\nBody charlie text.\nPage 3\n",
    ]

    @staticmethod
    def _quarterly_review_pdf(bodies: list[str]) -> bytes:
        """A real 3-page PDF whose extracted text is the docs' pairing
        example: the same running header and paginated footer on every
        page, one distinct body line per page."""
        from documents import pdf_from_objects

        count = len(bodies)
        # object 1 the catalog, 2 the page tree, 3 the one shared font, then
        # each page's dict and content stream in pairs from object 4
        kids = " ".join(f"{4 + 2 * page} 0 R" for page in range(count))
        objects: list[bytes] = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            f"<< /Type /Pages /Kids [{kids}] /Count {count} >>".encode("ascii"),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ]
        for page, body in enumerate(bodies):
            content = (
                f"BT /F1 12 Tf 72 720 Td (Quarterly Review) Tj ET\n"
                f"BT /F1 12 Tf 72 700 Td ({body}) Tj ET\n"
                f"BT /F1 12 Tf 72 60 Td (Page {page + 1}) Tj ET"
            ).encode("ascii")
            objects += [
                f"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >>"
                f" /MediaBox [0 0 612 792] /Contents {5 + 2 * page} 0 R >>".encode(
                    "ascii"
                ),
                f"<< /Length {len(content)} >>\nstream\n".encode("ascii")
                + content
                + b"\nendstream",
            ]
        return pdf_from_objects(objects)

    def test_quick_start_examples(self) -> None:
        """docs/documents.md's quick start (the same literals the api.md
        section carries): the numeric-template footer pattern, both strips,
        the per-page line lookup, and the input descriptors."""
        import tors.documents

        report = tors.documents.detect_page_furniture(self._PAGES)
        assert (report.page_count, report.non_empty_page_count) == (3, 3)
        assert repr(report.patterns[1]) == (
            'FurniturePattern(band="footer", slot=0, fingerprint="numeric_template", '
            'template="page #", sample="Page 1", pages=[0, 1, 2], coverage=1.0, '
            'parity="all", evidence="quorum")'
        )
        assert report.strip(self._PAGES) == [
            "Body alpha text.\n",
            "Body bravo text.\n",
            "Body charlie text.\n",
        ]
        assert report.strip(self._PAGES, band="footer") == [
            "Quarterly Review\nBody alpha text.\n",
            "Quarterly Review\nBody bravo text.\n",
            "Quarterly Review\nBody charlie text.\n",
        ]
        # page_lines(0) narrows to the page's two matched physical lines: the
        # header at line 0 and the footer at line 2, with body line 1 unmatched
        assert [repr(line) for line in report.page_lines(0)] == [
            'FurnitureLine(page_index=0, line_index=0, band="header", start=0, '
            "end=16, pattern_index=0)",
            'FurnitureLine(page_index=0, line_index=2, band="footer", start=34, '
            "end=40, pattern_index=1)",
        ]
        assert self._PAGES[0][34:40] == "Page 1"

    def test_pdf_page_text_pairing_example(self) -> None:
        """docs/documents.md's pairing example against a real generated
        PDF: one open of the file, per-page text, the furniture pass, and
        the strip, every literal byte-exact."""
        import tors.documents

        raw = self._quarterly_review_pdf(
            ["Body alpha text.", "Body bravo text.", "Body charlie text."]
        )
        pages = tors.documents.pdf_page_text(data=raw)
        assert pages == [
            "Quarterly Review\nBody alpha text.\n\n\nPage 1",
            "Quarterly Review\nBody bravo text.\n\n\nPage 2",
            "Quarterly Review\nBody charlie text.\n\n\nPage 3",
        ]
        report = tors.documents.detect_page_furniture(pages)
        assert report.strip(pages) == [
            "Body alpha text.\n\n\n",
            "Body bravo text.\n\n\n",
            "Body charlie text.\n\n\n",
        ]

    def test_async_detection_and_thread_hopped_strip_example(self) -> None:
        """The async pattern both docs state: await the aio detection twin,
        then hop the sync strip with asyncio.to_thread (strip itself has no
        awaitable spelling)."""
        import asyncio

        import tors.documents.aio

        async def run() -> None:
            report = await tors.documents.aio.detect_page_furniture(self._PAGES)
            stripped = await asyncio.to_thread(report.strip, self._PAGES)
            assert stripped == [
                "Body alpha text.\n",
                "Body bravo text.\n",
                "Body charlie text.\n",
            ]

        asyncio.run(run())

    def test_refusal_messages_and_band_validation(self) -> None:
        """The refusal messages docs/api.md quotes are pinned byte-exact,
        alongside the strip band's closed vocabulary."""
        import tors.documents

        report = tors.documents.detect_page_furniture(self._PAGES)
        with pytest.raises(IndexError) as range_exc:
            report.page_lines(9)
        assert str(range_exc.value) == "page_index must be in 0..3, got 9"
        with pytest.raises(ValueError) as count_exc:
            report.strip(self._PAGES[:2])
        assert str(count_exc.value) == "page count mismatch: report has 3 pages, received 2"
        with pytest.raises(ValueError) as band_exc:
            report.strip(self._PAGES, band="middle")
        assert str(band_exc.value) == (
            "band must be one of ('both', 'header', 'footer'), not \"middle\""
        )
        with pytest.raises(TypeError) as type_exc:
            tors.documents.detect_page_furniture("Quarterly Review\nPage 1\n")
        assert str(type_exc.value) == "pages must be a sequence of str, not a bare str"


class TestDocumentsMacrosExamples:
    """docs/api.md's has_macros worked example, re-derived against the built
    extension."""

    def test_has_macros_worked_example(self) -> None:
        import io
        import sys
        import zipfile

        import tors.documents

        sys.path.insert(0, "tests")
        from documents import _cfb_container

        def _zip_bytes(entries: list[tuple[str, bytes]]) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                for name, body in entries:
                    archive.writestr(name, body)
            return buf.getvalue()

        assert tors.documents.has_macros(ENGINES_DIR / "engines_report.docx") is False

        empty_docm = _zip_bytes(
            [
                (
                    "[Content_Types].xml",
                    b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                    b'<Override PartName="/word/document.xml" ContentType='
                    b'"application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>',
                ),
                ("word/document.xml", b"<w:document/>"),
            ]
        )
        assert tors.documents.has_macros(data=empty_docm) is False

        macro_docm = _zip_bytes(
            [
                ("word/document.xml", b"<w:document/>"),
                ("word/vbaProject.bin", b"project"),
            ]
        )
        assert tors.documents.has_macros(data=macro_docm) is True

        with pytest.raises(ValueError) as truncated_exc:
            tors.documents.has_macros(data=empty_docm[: len(empty_docm) // 2])
        assert str(truncated_exc.value) == (
            "has_macros: the container opens with a zip local header but carries no "
            "end-of-directory record"
        )

        # Encrypted BIFF workbook message shown in docs/api.md:
        bof = (0x0809).to_bytes(2, "little") + (16).to_bytes(2, "little") + (
            (0x0600).to_bytes(2, "little") + (0x0005).to_bytes(2, "little") + bytes(12)
        )
        filepass = (0x002F).to_bytes(2, "little") + (4).to_bytes(2, "little") + b"\x12\x34\x56\x78"
        eof = (0x000A).to_bytes(2, "little") + (0).to_bytes(2, "little")
        encrypted_xls = _cfb_container({"Workbook": bof + filepass + eof})
        with pytest.raises(ValueError) as encrypted_exc:
            tors.documents.has_macros(data=encrypted_xls)
        assert str(encrypted_exc.value) == (
            "has_macros: the Workbook stream: the workbook is encrypted (it carries "
            "a FilePass record) and holds no readable macro project record"
        )
