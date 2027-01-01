"""The assembled system: the ``log:oauth_tokens`` and
``log:uri_query_creds_extended`` built-ins plus a 100+ key
quote-preserving custom ``kv`` rule in one redactor.

Pinned by observable output: disjoint secret shapes masked across quote
modes, empty and allowlisted values preserved verbatim, an overlap where
the kv rule wins keeping the key and quotes, and a higher-priority builtin
overlap masking the whole union.
"""

from __future__ import annotations

import tors

# --- the assembled system: built-ins plus a large custom kv rule -----------


def assembled_kv_keys() -> list[str]:
    """A 100+ key custom list whose names no built-in log rule claims, so
    each lane's mask in the disjoint payload is attributable to exactly one
    rule (`client_secret` joins only in the overlap cells, where the overlap
    is the point)."""
    return [f"custom_secret_{i:03}" for i in range(100)]


def assembled_redactor() -> tors.CompiledRedactor:
    """The assembled system: the `log:oauth_tokens` and
    `log:uri_query_creds_extended` built-ins and one multi-quote-mode 100+
    key quote-preserving `kv` rule, all in a single stage."""
    return tors.CompiledRedactor(
        [
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
            tors.Rule.builtin("extended", "log:uri_query_creds_extended"),
            tors.Rule.kv(
                "custom-kv",
                assembled_kv_keys(),
                anchors=[],
                allow_spaces=True,
                quote_modes=[
                    "single",
                    "double",
                    "json_escaped",
                    "libpq_single",
                    "unquoted",
                ],
                allow_exact=["REDACTED"],
                allow_prefixes=["vault:"],
                replace=tors.Replace.mask_capture("<kv>"),
            ),
        ]
    )


def test_assembled_rules_mask_disjoint_secret_shapes_across_quote_modes() -> None:
    """The full composition over one mixed payload: an escaped OAuth JSON
    value, an escaped-JSON `client_secret`, an extended query parameter, and
    custom kv keys in the JSON, repr, libpq, and escaped-JSON framings all
    mask their values while every key, framing quote, escape, and non-secret
    neighbor survives. The zero-config `scrub_log_text` chain masks the same
    payload's built-in lanes identically and leaves its custom lanes alone,
    so a caller that never builds a `CompiledRedactor` gets the same
    protection on the same shapes."""
    redactor = assembled_redactor()
    mixed = (
        r'{"access_token": "a\/b\u002fc", "custom_secret_042": "v1", "note": "ok"} '
        + r"\"client_secret\": \"x\\y\" "
        + r"\"custom_secret_011\": \"v3\" "
        + "?aws_secret_access_key=k1&ok=1 "
        + "custom_secret_003 = 'my''pass' "
        + "{'custom_secret_007': 'v2'}"
    )
    assert redactor.scrub(mixed) == (
        r'{"access_token": "***", "custom_secret_042": "<kv>", "note": "ok"} '
        + r"\"client_secret\": \"***\" "
        + r"\"custom_secret_011\": \"<kv>\" "
        + "?aws_secret_access_key=***&ok=1 "
        + "custom_secret_003 = '<kv>' "
        + "{'custom_secret_007': '<kv>'}"
    )
    # The zero-config chain masks exactly the built-in lanes of the SAME
    # payload and leaves all four custom kv lanes verbatim: the two public
    # entry points agree, and no built-in over-reaches onto a custom key.
    assert tors.scrub_log_text(mixed) == (
        r'{"access_token": "***", "custom_secret_042": "v1", "note": "ok"} '
        + r"\"client_secret\": \"***\" "
        + r"\"custom_secret_011\": \"v3\" "
        + "?aws_secret_access_key=***&ok=1 "
        + "custom_secret_003 = 'my''pass' "
        + "{'custom_secret_007': 'v2'}"
    )


def test_assembled_rules_preserve_empty_and_allowlisted_values_verbatim() -> None:
    """An empty quoted custom value and unquoted allowlisted values stay
    verbatim; when nothing else fires the caller's original string object
    comes back."""
    redactor = assembled_redactor()
    preserved = (
        r'{"custom_secret_099": ""} '
        + "custom_secret_099=REDACTED "
        + "?custom_secret_001=vault:abc123&x=1"
    )
    assert redactor.scrub(preserved) == preserved
    assert redactor.scrub(preserved) is preserved
    clean = "user action completed normally"
    assert redactor.scrub(clean) is clean


def test_assembled_overlap_kv_win_keeps_the_key_and_quotes() -> None:
    """`log:oauth_tokens` and the custom kv rule matching the same secret in
    one stage: the kv candidate's key-through-closing-quote span is the
    longer one, so it wins the cluster at equal priority, and a higher kv
    priority wins outright — in both cases the capture replacement preserves
    the key and both quotes."""
    secret_text = r'{"client_secret": "a\/b\u002fc"}'
    for kv_priority in (0, 5):
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin("oauth", "log:oauth_tokens"),
                tors.Rule.builtin("extended", "log:uri_query_creds_extended"),
                tors.Rule.kv(
                    "overlap-kv",
                    assembled_kv_keys() + ["client_secret"],
                    anchors=[],
                    allow_spaces=True,
                    quote_modes=["double"],
                    priority=kv_priority,
                    replace=tors.Replace.mask_capture("<kv>"),
                ),
            ]
        )
        out = redactor.scrub(secret_text)
        assert out == '{"client_secret": "<kv>"}', f"kv priority {kv_priority}"
        # The resolved cluster is the kv rule's own span, and the kv rule
        # owns it.
        spans = redactor.find_spans(secret_text)
        assert len(spans) == 1
        assert spans[0]["rule"] == "overlap-kv"


def test_assembled_overlap_higher_priority_builtin_masks_the_whole_union() -> None:
    """When the built-in wins the same cluster via higher priority, the
    merged span grows past the built-in's inner value span, so the fail-closed
    union resolution masks the full key-through-closing-quote span: no secret
    byte and no framing quote survives."""
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("oauth", "log:oauth_tokens", priority=10),
            tors.Rule.kv(
                "overlap-kv",
                assembled_kv_keys() + ["client_secret"],
                anchors=[],
                allow_spaces=True,
                quote_modes=["double"],
            ),
        ]
    )
    secret_text = r'{"client_secret": "a\/b\u002fc"}'
    out = redactor.scrub(secret_text)
    assert out == '{"***}'
    spans = redactor.find_spans(secret_text)
    assert len(spans) == 1
    assert spans[0]["rule"] == "oauth"


