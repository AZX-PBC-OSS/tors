"""The url rule: whole-URL redaction across every scan path.

Pinned by observable output: each whole token redacted on every scan method,
configured-scheme matching, secret-bearing component redaction that keeps the
surrounding framing, the file scheme's nonempty-component requirement without
host exemptions, fail-closed refusal of rejected authorities that carry
components, compile-time scheme and host list limits, allow_hosts exemption
scope (canonical hosts only, never a prefix of a non-ASCII or noncanonical
authority, never on the folded lane), totality over lone surrogates,
convergence across rounds, compile refusals of malformed fields, the
unknown-rule-kind message naming every accepted kind, and
builder/direct-mapping interchangeability.
"""

from __future__ import annotations

import pytest

import tors

# --- url rules -------------------------------------------------------------


def test_url_rule_redacts_each_whole_token_across_every_scan_path() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.url("link")])
    text = "GET https://example.com/a?b=1#c then http://other.test/x"
    spans = [
        {"start": 4, "end": 31, "rule": "link", "label": "link"},
        {"start": 37, "end": 56, "rule": "link", "label": "link"},
    ]
    assert redactor.scrub(text) == "GET *** then ***"
    assert redactor.find_spans(text) == spans
    assert redactor.find_spans(text, resolve_overlaps=False) == spans
    report = redactor.scrub_report(text)
    assert report["text"] == redactor.scrub(text)
    assert report["counts"] == {"link": 2}
    assert report["spans"] == spans
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == ["link"]
    assert redactor.contains("nothing to see") is False
    # The folded lanes run the same scanner and splice the original text.
    assert redactor.scrub_folded(text, mode="ascii_printable") == "GET *** then ***"
    assert redactor.find_spans_folded(text, mode="ascii_printable") == spans
    assert redactor.matched_labels_folded(text, mode="ascii_printable") == ["link"]


def test_url_rule_matches_only_its_configured_schemes() -> None:
    default = tors.CompiledRedactor([tors.Rule.url("link")])
    text = "http://a.test/x ftp://b.test/y https://c.test/z"
    assert default.scrub(text) == "*** ftp://b.test/y ***"
    ftp_only = tors.CompiledRedactor([{"kind": "url", "name": "link", "schemes": ["FTP"]}])
    assert ftp_only.scrub(text) == "http://a.test/x *** https://c.test/z"
    # An unsupported scheme in front of a supported one does not hide it.
    assert default.scrub("custom://open?u=https://secret.test/x") == "custom://open?u=***"
    assert default.scrub("see https://secret.test/x now") == "see *** now"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://example.com#access_token=xyz", "***"),
        ('{"url":"https://evil.com/exfil?token=secret%ZZ"}', '{"url":"***"}'),
        (r'"https://evil.com/a\nnext"', r'"***\nnext"'),
        ("see https://en.wikipedia.org/wiki/Rust_(programming_language).", "see ***."),
        ("https://example.com/café rest", "***é rest"),
    ],
    ids=["fragment", "raw-percent", "json-escape", "balanced-path", "non-ascii-end"],
)
def test_url_rule_redacts_secret_bearing_components_without_eating_framing(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.url("link")])

    assert redactor.scrub(text) == expected


def test_url_file_scheme_requires_a_nonempty_component_and_never_uses_host_exemptions() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.url("file", schemes=("file",), allow_hosts=("localhost",))]
    )

    for matched in (
        "file:///etc/passwd",
        "file://?x=1",
        "file:///?x=1",
        "file:///#fragment",
    ):
        assert redactor.scrub(matched) == "***", matched
        assert redactor.contains(matched) is True, matched
    for text in ("file://", "file:///", "file:////", "file://?", "file:///?", "file://#"):
        assert redactor.scrub(text) is text, text


def test_url_rule_fails_closed_on_rejected_authorities_with_components() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.url("link", allow_hosts=["example.com", "::1"])]
    )

    for token in (
        "https://a..b/?token=SECRET123",
        "https://.example.com/?token=SECRET123",
        "https://[:::]/?token=SECRET123",
        "https:///?token=SECRET123",
        "https://?token=SECRET123",
    ):
        assert redactor.scrub(token) == "***", token
        assert redactor.contains(token) is True, token

    for prose in (
        "https://",
        "https://, next",
        "https://.",
        "https://)",
        "https://.invalid",
        "https://[:::]",
        "https:///",
        "https://?",
    ):
        assert redactor.scrub(prose) is prose, prose
        assert redactor.contains(prose) is False, prose

    for iri in (
        "https://ü.example/x?token=SECRET123",
        "https://shop.ü.example/x?token=SECRET123",
        "https://例え.jp/reset?token=SECRET123",
    ):
        assert redactor.scrub_folded(iri, mode="ascii_printable") == "***", iri
        assert redactor.contains_folded(iri, mode="ascii_printable") is True, iri

    bare_idn = "https://例え.jp"
    assert redactor.scrub_folded(bare_idn, mode="ascii_printable") == bare_idn
    assert redactor.contains_folded(bare_idn, mode="ascii_printable") is False


def test_url_rule_enforces_scheme_and_host_list_limits_at_compile_time() -> None:
    schemes = [f"s{index}" for index in range(32)]
    hosts = [f"h{index}.test" for index in range(128)]
    redactor = tors.CompiledRedactor(
        [{"kind": "url", "name": "link", "schemes": schemes, "allow_hosts": hosts}]
    )
    assert redactor.scrub("s0://secret.test s31://secret.test") == "*** ***"

    for field, values in (("schemes", [*schemes, "s32"]), ("allow_hosts", [*hosts, "h128.test"])):
        with pytest.raises(ValueError, match="maximum") as refused:
            tors.CompiledRedactor([{"kind": "url", "name": "link", field: values}])
        assert getattr(refused.value, "kind", None) == "refused"


def test_url_allow_hosts_exempts_only_the_named_hosts() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "url",
                "name": "link",
                "schemes": ["https"],
                "allow_hosts": ["docs.example.com", "*.internal.test", "[2001:db8::1]"],
            }
        ]
    )
    for kept in [
        "see https://docs.example.com/a?b=1 now",
        "see https://docs.example.com/a%ZZ?q=%#% now",
        "see https://DOCS.Example.com./ now",
        "see https://a.internal.test/x now",
        "see https://a.b.internal.test/x now",
        "see https://[2001:db8::1]:8443/x now",
    ]:
        assert redactor.scrub(kept) == kept, kept
        assert redactor.contains(kept) is False, kept
    for redacted in [
        # The wildcard never matches the bare domain, and it can only match a
        # whole label, so neither a suffix nor a prefix spoof is exempt.
        "see https://internal.test/x now",
        "see https://docs.example.com.evil.com/x now",
        "see https://evil-docs.example.com/x now",
        "see https://docs.example.com@evil.test/x now",
        # An allowlisted host never exempts the credentials beside it.
        "see https://admin:hunter2@docs.example.com/ now",
    ]:
        assert redactor.scrub(redacted) == "see *** now", redacted
    # A percent-encoded host cannot borrow the allowlisted prefix and redacts whole.
    assert redactor.scrub("see https://docs.example.com%2eevil.test/x now") == "see *** now"


def test_url_allow_hosts_refuses_noncanonical_trailing_dots_at_token_end() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.url("link", allow_hosts=["docs.example.com"])]
    )

    # Prose trimming may shorten the candidate, but exemption reparses the
    # original host. Repeated trailing dots are not a canonical FQDN dot.
    for text, expected in [
        ("https://docs.example.com..", "***.."),
        ("https://docs.example.com..?", "***..?"),
    ]:
        assert redactor.scrub(text) == expected, text
        assert redactor.contains(text) is True, text


def test_url_allow_hosts_does_not_exempt_a_prefix_of_a_non_ascii_authority() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.url("link", allow_hosts=["docs.example.com"])]
    )
    text = "https://docs.example.com\u200b.evil.test/secret"

    # The ASCII-only scanner stops at the invisible scalar, but that scalar is
    # inside the original authority rather than prose after an exempt URL.
    assert redactor.scrub(text) == "***\u200b.evil.test/secret"
    assert redactor.contains(text) is True


def test_url_allow_hosts_does_not_exempt_a_prefix_of_a_noncanonical_authority() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.url("link", allow_hosts=["docs.example.com"])]
    )
    for noncanonical in (
        "https://docs.example.com!evil.test/secret",
        "https://docs.example.com!/secret",
        "https://docs.example.com!:8080/secret",
        "https://docs.example.com:/path?token=SECRET123",
        "https://docs.example.com:80%2fevil.test/x",
        "https://docs.example.com:8080%2f/path?token=SECRET123",
        "https://docs.example.com:8080O?token=SECRET123",
        "https://docs.example.com|x?token=SECRET123",
        "https://a%61.com|x?token=SECRET123",
    ):
        assert redactor.scrub(noncanonical) == "***", noncanonical
        assert redactor.contains(noncanonical) is True, noncanonical

    for honest in (
        "https://docs.example.com, then",
        "(https://docs.example.com)",
        "https://docs.example.com!",
        "https://docs.example.com!!",
        "(https://docs.example.com!)",
        "https://docs.example.com:8080,",
        "https://docs.example.com:8080.",
        "https://docs.example.com:8080!",
        "(https://docs.example.com:8080!)",
    ):
        assert redactor.scrub(honest) == honest, honest
        assert redactor.contains(honest) is False, honest


def test_url_allow_hosts_is_judged_on_the_original_lane_in_a_folded_scan() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "url", "name": "link", "allow_hosts": ["docs.example.com"]}]
    )
    # The fold joins the invisible scalar into the allowlisted host, but the
    # exemption is decided on the original text, where the host is a different
    # name, so the URL is redacted rather than exempted.
    spoof = "https://docs.exa\u200bmple.com/secret"
    assert redactor.scrub_folded(spoof, mode="ascii_printable") == "***"
    assert redactor.contains_folded(spoof, mode="ascii_printable") is True
    assert redactor.matched_labels_folded(spoof, mode="ascii_printable") == ["link"]
    honest = "https://docs.example.com/secret"
    assert redactor.scrub_folded(honest, mode="ascii_printable") == honest


def test_url_rule_is_total_over_a_lone_surrogate() -> None:
    # A lone surrogate is neutralized 1:1 at the argument boundary, so every
    # scan stays total and the span is reported in argument character
    # indices. The neutralized scalar is non-ASCII, so the URL stops there.
    redactor = tors.CompiledRedactor([tors.Rule.url("link")])
    text = "see https://a.test/x\ud800 y"
    assert redactor.scrub(text) == "see ***\ufffd y"
    assert redactor.find_spans(text) == [
        {"start": 4, "end": 20, "rule": "link", "label": "link"}
    ]
    assert redactor.contains(text) is True
    # The folded lanes read the same text: the non-printable scalar carries
    # into the folded span rather than failing the scan.
    assert redactor.contains_folded(text, mode="ascii_printable") is True
    assert redactor.matched_labels_folded(text, mode="ascii_printable") == ["link"]


def test_url_rule_converges_across_rounds() -> None:
    # Stage 1 spells a URL and stage 0 redacts URLs, so the pair reaches an
    # empty text only on a second round.
    def specs() -> list[dict[str, object]]:
        origin = tors.Rule.literals(
            "origin", ["PLACEHOLDER"], stage=1, replace="http://b.test"
        )
        return [tors.Rule.url("link", replace=tors.Replace.drop()), origin]

    assert tors.CompiledRedactor(specs()).scrub("PLACEHOLDER") == "http://b.test"
    assert tors.CompiledRedactor(specs(), max_rounds=2).scrub("PLACEHOLDER") == ""


@pytest.mark.parametrize(
    "spec",
    [
        # Neither list field reads `None` as "omitted": one field has a
        # documented default and the other decides what stays in the clear.
        {"kind": "url", "name": "u", "schemes": None},
        {"kind": "url", "name": "u", "allow_hosts": None},
        {"kind": "url", "name": "u", "schemes": []},
        {"kind": "url", "name": "u", "schemes": ["not a scheme"]},
        {"kind": "url", "name": "u", "schemes": ["a" * 65]},
        {"kind": "url", "name": "u", "allow_hosts": ["https://docs.example.com"]},
        {"kind": "url", "name": "u", "allow_hosts": ["*example.com"]},
        {"kind": "url", "name": "u", "allow_hosts": ["docs.example.com:8080"]},
        # A whole URL has no capture and no meaningful generic validator.
        {"kind": "url", "name": "u", "validator": "ipv4"},
        {"kind": "url", "name": "u", "replace": tors.Replace.mask_capture()},
        {"kind": "url", "name": "u", "capture": True},
        {"kind": "url", "name": "u", "allow_host": ["docs.example.com"]},
    ],
    ids=[
        "schemes-none",
        "allow-hosts-none",
        "schemes-empty",
        "scheme-spelling",
        "scheme-too-long",
        "host-is-a-url",
        "host-mid-wildcard",
        "host-with-port",
        "validator",
        "mask-capture",
        "capture-field",
        "unknown-field",
    ],
)
def test_url_rule_refuses_malformed_fields(spec: dict[str, object]) -> None:
    with pytest.raises(ValueError) as refused:
        tors.CompiledRedactor([spec])
    assert getattr(refused.value, "kind", None) == "refused"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schemes", "https"),
        ("schemes", b"https"),
        ("schemes", [1]),
        ("allow_hosts", "docs.example.com"),
        ("allow_hosts", b"docs.example.com"),
        ("allow_hosts", [1]),
    ],
    ids=[
        "schemes-bare-str",
        "schemes-bare-bytes",
        "schemes-not-a-str-item",
        "hosts-bare-str",
        "hosts-bare-bytes",
        "hosts-not-a-str-item",
    ],
)
def test_url_rule_refuses_a_list_that_is_not_strs(field: str, value: object) -> None:
    # `str` and `bytes` are sequences, so a bare one would otherwise be read
    # item by item; the shared bounded walk refuses both, exactly as it does
    # for every other rule's list field.
    with pytest.raises(TypeError):
        tors.CompiledRedactor([{"kind": "url", "name": "u", field: value}])


def test_an_unknown_rule_kind_names_every_accepted_kind() -> None:
    with pytest.raises(ValueError, match="kind must be one of") as refused:
        tors.CompiledRedactor([{"kind": "host", "name": "u"}])
    message = str(refused.value)
    for kind in ("builtin", "prefix", "segment", "context", "kv", "literals", "url"):
        assert repr(kind) in message, message


def test_rule_url_builder_and_direct_mapping_are_interchangeable() -> None:
    built = tors.Rule.url(
        "link", schemes=("https",), allow_hosts=("docs.example.com",), stage=1
    )
    direct = {
        "kind": "url",
        "name": "link",
        "schemes": ["https"],
        "allow_hosts": ["docs.example.com"],
        "stage": 1,
    }
    text = "see https://docs.example.com/a and https://secret.test/b now"
    assert tors.CompiledRedactor([built]).scrub(text) == (
        tors.CompiledRedactor([direct]).scrub(text)
    )
    assert tors.CompiledRedactor([built]).find_spans(text) == (
        tors.CompiledRedactor([direct]).find_spans(text)
    )
    # The builder hands an explicit `None` to the engine from either spelling,
    # so the refusal and its message are the same ValueError.
    for rules in (
        [tors.Rule.url("link", schemes=None)],
        [{"kind": "url", "name": "link", "schemes": None}],
    ):
        with pytest.raises(ValueError, match="schemes") as refused:
            tors.CompiledRedactor(rules)
        assert getattr(refused.value, "kind", None) == "refused"
