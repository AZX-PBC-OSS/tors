"""``tors.CompiledKeyMatcher``: exact and substring sensitive-key matching
with camel-case and separator segmentation options.

Pinned by observable output: the WFA segment contract, exact and substring
modes, exact keys preceding and tie-breaking deterministically, case
sensitivity and custom separators, invalid-argument refusals, the
keys-or-exact-keys requirement, spec budgets, segmentation options off by
default, camel-case boundaries split while other transitions stay whole,
camel-only segmentation, camel splitting honouring case sensitivity, exact
keys and registered camel patterns staying literal, separator equivalence
matching every spelling without collapsing empty segments, composition of
camel and separator equivalence, no synthetic separator matching as a
letter, and invalid segmentation options refused.
"""

from __future__ import annotations

import pytest

import tors
from redactor_support import WFA_KEYS

# --- the key matcher -------------------------------------------------------


def test_key_matcher_matches_the_wfa_segment_contract() -> None:
    matcher = tors.CompiledKeyMatcher(WFA_KEYS, match_mode="segment", separators="._-")
    assert matcher.is_sensitive("http.request.header.authorization") is True
    assert matcher.is_sensitive("gen_ai.session.id") is True
    assert matcher.is_sensitive("user.email") is True
    assert matcher.is_sensitive("tokenizer.version") is False
    # Multi-segment entries match across separators; the whole entry, not a
    # segment of it.
    assert matcher.is_sensitive("x.api-key.v1") is True
    assert matcher.is_sensitive("x.api_key") is True
    assert matcher.is_sensitive("x.api.key.v1") is True
    assert matcher.is_sensitive("x.api") is False
    # `.matching_key` returns the configured spelling, not a slice of input.
    assert matcher.matching_key("http.request.header.authorization") == "authorization"
    assert matcher.matching_key("x.api-key.v1") == "api-key"
    assert matcher.matching_key("x.api.key.v1") == "api.key"
    assert matcher.matching_key("x.api_key") == "api_key"
    assert matcher.matching_key("nope") is None


def test_key_matcher_exact_and_substring_modes() -> None:
    exact = tors.CompiledKeyMatcher(["token"], match_mode="exact")
    assert exact.is_sensitive("token") is True
    assert exact.is_sensitive("x.token") is False
    substring = tors.CompiledKeyMatcher(["token"], match_mode="substring")
    assert substring.is_sensitive("tokenizer") is True
    assert substring.matching_key("my-token-here") == "token"


def test_key_matcher_exact_keys_precede_and_tie_break_deterministically() -> None:
    matcher = tors.CompiledKeyMatcher(
        ["token"], match_mode="substring", exact_keys=["authorization"]
    )
    assert matcher.matching_key("authorization") == "authorization"
    # earliest start, then longest pattern, then earliest registration index.
    assert tors.CompiledKeyMatcher(["key", "api_key"], match_mode="substring").matching_key(
        "api_key"
    ) == "api_key"
    assert tors.CompiledKeyMatcher(["abc", "abcd"], match_mode="substring").matching_key(
        "zabcd"
    ) == "abcd"
    assert tors.CompiledKeyMatcher(["aa", "bb"], match_mode="substring").matching_key(
        "aabb"
    ) == "aa"
    assert tors.CompiledKeyMatcher(["ab", "abc"], match_mode="substring").matching_key(
        "abc"
    ) == "abc"


def test_key_matcher_honours_case_sensitivity_and_custom_separators() -> None:
    insensitive = tors.CompiledKeyMatcher(["token"], match_mode="exact")
    assert insensitive.is_sensitive("TOKEN") is True
    sensitive = tors.CompiledKeyMatcher(["token"], match_mode="exact", case_insensitive=False)
    assert sensitive.is_sensitive("TOKEN") is False
    custom = tors.CompiledKeyMatcher(["secret"], match_mode="segment", separators="/")
    assert custom.is_sensitive("config/secret") is True
    assert custom.is_sensitive("config.secret") is False


def test_key_matcher_refuses_invalid_arguments() -> None:
    with pytest.raises(ValueError, match="match_mode"):
        tors.CompiledKeyMatcher(["a"], match_mode="nope")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="separators"):
        tors.CompiledKeyMatcher(["a"], match_mode="segment", separators="")
    with pytest.raises(ValueError, match="ASCII"):
        tors.CompiledKeyMatcher(["a"], match_mode="segment", separators="é")
    with pytest.raises(ValueError, match="non-empty"):
        tors.CompiledKeyMatcher([""])
    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher("token")  # type: ignore[arg-type]


def test_key_matcher_requires_one_of_keys_or_exact_keys() -> None:
    with pytest.raises(ValueError, match="empty"):
        tors.CompiledKeyMatcher([], exact_keys=[])
    with pytest.raises(ValueError, match="non-empty"):
        tors.CompiledKeyMatcher([], exact_keys=[""])


def test_key_matcher_enforces_spec_budgets() -> None:
    with pytest.raises(ValueError, match="too many keys") as exc_count:
        tors.CompiledKeyMatcher([f"k{i}" for i in range(4097)])
    assert getattr(exc_count.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="budget") as exc_bytes:
        tors.CompiledKeyMatcher(["k" * 4096 + str(i) for i in range(20)])
    assert getattr(exc_bytes.value, "kind", None) == "refused"


def test_key_matcher_segmentation_options_are_off_by_default() -> None:
    # Both segmentations are opt-in: the default matcher keeps distinguishing
    # a separator spelling and does not see camelCase boundaries.
    matcher = tors.CompiledKeyMatcher(["api_key"])
    assert matcher.matching_key("x_api_key") == "api_key"
    assert matcher.matching_key("x-api-key") is None
    assert matcher.matching_key("xApiKey") is None


@pytest.mark.parametrize(
    ("key", "entry"),
    [
        ("userApiKey", "api"),  # L -> U
        ("v2Token", "token"),  # D -> U
        ("parseHTTPResponse", "http"),  # U -> UL
        ("userOAuthToken", "oauth"),  # U -> UL inside an acronym run
        ("HTTPAuthorization", "authorization"),
        ("oauth2Token", "token"),
    ],
    ids=[
        "lower-upper",
        "digit-upper",
        "upper-upper-lower",
        "acronym-tail",
        "acronym-prefix",
        "digit-run",
    ],
)
def test_key_matcher_splits_camel_case_boundaries(key: str, entry: str) -> None:
    matcher = tors.CompiledKeyMatcher([entry], split_camel_case=True)
    assert matcher.matching_key(key) == entry
    assert matcher.is_sensitive(key) is True


@pytest.mark.parametrize(
    ("key", "entry"),
    [
        ("ab1cd", "ab"),  # L -> D
        ("AB1cd", "ab"),  # U -> D
        ("123abc", "abc"),  # D -> L
        ("user\u00dcser", "user"),  # non-ASCII
    ],
    ids=["lower-digit", "upper-digit", "digit-lower", "non-ascii"],
)
def test_key_matcher_leaves_other_transitions_whole(key: str, entry: str) -> None:
    assert tors.CompiledKeyMatcher([entry], split_camel_case=True).matching_key(key) is None


def test_key_matcher_camel_splitting_can_be_the_only_segmentation() -> None:
    matcher = tors.CompiledKeyMatcher(["api"], split_camel_case=True, separators="")
    assert matcher.matching_key("userApiKey") == "api"
    assert matcher.is_sensitive("user_api_key") is False
    # The empty-separator refusal survives while camel splitting stays off.
    with pytest.raises(ValueError, match="separators"):
        tors.CompiledKeyMatcher(["api"], separators="")


def test_key_matcher_camel_splitting_honours_case_sensitivity() -> None:
    matcher = tors.CompiledKeyMatcher(["Api"], split_camel_case=True, case_insensitive=False)
    assert matcher.matching_key("userApiKey") == "Api"
    assert matcher.matching_key("userapiKey") is None


def test_key_matcher_segmentation_options_leave_exact_keys_literal() -> None:
    matcher = tors.CompiledKeyMatcher(
        ["other"],
        exact_keys=["api", "api_key"],
        split_camel_case=True,
        separator_equivalence=True,
    )
    assert matcher.matching_key("api") == "api"
    assert matcher.matching_key("api_key") == "api_key"
    assert matcher.matching_key("userApiKey") is None
    assert matcher.matching_key("x-api-key") is None


def test_key_matcher_registered_camel_case_patterns_stay_literal() -> None:
    matcher = tors.CompiledKeyMatcher(
        ["apiKey"], split_camel_case=True, separator_equivalence=True
    )
    assert matcher.matching_key("my-apiKey-v1") == "apiKey"
    assert matcher.matching_key("my-api-key") is None


@pytest.mark.parametrize(
    ("entry", "key"),
    [
        ("api_key", "x-api-key"),
        ("api_key", "x.api.key"),
        ("api_key", "x_api_key"),
        ("api_key", "x-api.key"),
        ("api_key", "x.api-key"),
        ("b_c", "xa.b-c"),
    ],
    ids=["dash", "dot", "underscore", "dot-dash", "dot-dash-mixed", "mixed-segments"],
)
def test_key_matcher_separator_equivalence_matches_every_spelling(entry: str, key: str) -> None:
    matcher = tors.CompiledKeyMatcher([entry], separator_equivalence=True)
    assert matcher.matching_key(key) == entry
    assert matcher.is_sensitive(key) is True


def test_key_matcher_separator_equivalence_never_collapses_empty_segments() -> None:
    matcher = tors.CompiledKeyMatcher(["api_key"], separator_equivalence=True)
    assert matcher.matching_key("apikey") is None
    assert matcher.matching_key("api__key") is None
    assert (
        tors.CompiledKeyMatcher(["_api_"], separator_equivalence=True).matching_key("api") is None
    )
    assert tors.CompiledKeyMatcher(["."], separator_equivalence=True).matching_key("a.b") is None
    pair = tors.CompiledKeyMatcher(["a_b"], separator_equivalence=True)
    assert pair.matching_key("a-b") == "a_b"
    assert pair.matching_key("a..b") is None


def test_key_matcher_separator_equivalence_reports_the_spelling_present() -> None:
    matcher = tors.CompiledKeyMatcher(["api_key", "api-key"], separator_equivalence=True)
    assert matcher.matching_key("x.api-key.v1") == "api-key"
    assert matcher.matching_key("x_api_key.v1") == "api_key"
    # A literal spelling outranks registration order, in either order.
    reversed_registration = tors.CompiledKeyMatcher(
        ["api-key", "api_key"], separator_equivalence=True
    )
    assert reversed_registration.matching_key("x_api_key.v1") == "api_key"
    # With no equivalent spelling present, the earliest registration wins.
    canonical = tors.CompiledKeyMatcher(["api.key", "api_key"], separator_equivalence=True)
    assert canonical.matching_key("x-api-key.v1") == "api.key"
    earliest = tors.CompiledKeyMatcher(["api_key", "api.key"], separator_equivalence=True)
    assert earliest.matching_key("x-api-key.v1") == "api_key"
    sensitive = tors.CompiledKeyMatcher(
        ["api_key", "api-key"], separator_equivalence=True, case_insensitive=False
    )
    assert sensitive.matching_key("x-api-key.v1") == "api-key"
    assert sensitive.matching_key("x_api_key.v1") == "api_key"
    assert sensitive.matching_key("x-API-KEY.v1") is None


def test_key_matcher_separator_equivalence_covers_exact_matches() -> None:
    """``exact`` matching accepts any configured separator spelling of the
    whole key, and still means the whole key."""
    matcher = tors.CompiledKeyMatcher(
        ["set-cookie", "x-csrf-token", "cookie"],
        match_mode="exact",
        separator_equivalence=True,
    )
    for key in ["set-cookie", "set_cookie", "set.cookie", "x_csrf_token", "cookie"]:
        assert matcher.matching_key(key) is not None, key
        assert matcher.is_sensitive(key) is True, key
    for key in ["cookie_banner", "cookie_consent", "mycookie", "x-set-cookie"]:
        assert matcher.matching_key(key) is None, key

    # A positional 1-to-1 fold never drops or doubles a segment, and only the
    # configured separator bytes fold.
    assert (
        tors.CompiledKeyMatcher(
            ["api_key"], match_mode="exact", separator_equivalence=True
        ).matching_key("apikey")
        is None
    )
    narrow = tors.CompiledKeyMatcher(
        ["a_b"], match_mode="exact", separators="z_", separator_equivalence=True
    )
    assert narrow.matching_key("a_b") == "a_b"
    assert narrow.matching_key("a-b") is None

    # `exact_keys` stay literal whatever the mode.
    literal = tors.CompiledKeyMatcher(
        ["other"], exact_keys=["api_key"], match_mode="exact", separator_equivalence=True
    )
    assert literal.matching_key("api_key") == "api_key"
    assert literal.matching_key("api-key") is None


def test_key_matcher_composes_camel_and_separator_equivalence() -> None:
    matcher = tors.CompiledKeyMatcher(
        ["api_key"], split_camel_case=True, separator_equivalence=True
    )
    for key in ["x_api_key", "x-api-key", "x.api.key", "xApiKey", "apiKey", "x-apiKey"]:
        assert matcher.matching_key(key) == "api_key", key
    assert matcher.matching_key("xapikey") is None
    assert matcher.matching_key("x.api") is None

    # Pass 1 keeps matching the input as written: single-word patterns that
    # the camel pass would otherwise hide still fire.
    single = tors.CompiledKeyMatcher(
        ["apikey", "oauth"], split_camel_case=True, separator_equivalence=True
    )
    assert single.matching_key("xApiKey") == "apikey"
    assert single.matching_key("userOAuth") == "oauth"


def test_key_matcher_camel_pass_does_not_match_a_synthetic_separator_as_a_letter() -> None:
    case_sensitive = tors.CompiledKeyMatcher(
        ["ApizKey", "Other_Key"],
        separators="Z_",
        case_insensitive=False,
        split_camel_case=True,
        separator_equivalence=True,
    )
    assert case_sensitive.matching_key("xOtherKey") == "Other_Key"
    assert case_sensitive.matching_key("xApiKey") is None

    case_insensitive = tors.CompiledKeyMatcher(
        ["apizkey"],
        separators="Z_",
        case_insensitive=True,
        split_camel_case=True,
        separator_equivalence=True,
    )
    assert case_insensitive.matching_key("xApiKey") == "apizkey"

    non_separator = tors.CompiledKeyMatcher(
        ["apiqkey"],
        separators="Z_",
        case_insensitive=True,
        split_camel_case=True,
        separator_equivalence=True,
    )
    assert non_separator.matching_key("xApiKey") is None


def test_key_matcher_refuses_invalid_segmentation_options() -> None:
    with pytest.raises(ValueError, match="split_camel_case") as split_exc:
        tors.CompiledKeyMatcher(["api"], match_mode="exact", split_camel_case=True)
    assert getattr(split_exc.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="separator_equivalence") as mode_exc:
        tors.CompiledKeyMatcher(["api_key"], match_mode="substring", separator_equivalence=True)
    assert getattr(mode_exc.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="separator_equivalence") as sep_exc:
        tors.CompiledKeyMatcher(["api_key"], separator_equivalence=True, separators="")
    assert getattr(sep_exc.value, "kind", None) == "refused"

    with pytest.raises(TypeError):
        # None is refused, never coerced to a boolean.
        tors.CompiledKeyMatcher(["api"], split_camel_case=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher(["api"], separator_equivalence=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        # Neither an int nor a str coerce to a boolean.
        tors.CompiledKeyMatcher(["api"], split_camel_case=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher(["api"], separator_equivalence="yes")  # type: ignore[arg-type]


