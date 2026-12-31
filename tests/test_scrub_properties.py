"""Independent model-free redaction properties over the public Python surface.

The generators build inputs from independent domain frame templates (HTTP/log
headers, JSON and ``repr`` wrappers, URI query frames, libpq conninfo records,
cookie headers, OAuth frames, serialized header arrays/quoted lists, and
fold-obfuscated frames) rather than mirroring scanner branches. The properties
assert observable contracts only: generated canaries never survive a claiming
selection, malformed suffixes stay fail-closed, one-call and converged scans
are fixed points, converged output stays stable under a single-round public
lane or preset pass, adding a rule or fold lane never re-exposes a canary,
line-local frames scrub line by line, benign records survive, arbitrary
Unicode and lone surrogates terminate with valid UTF-8 output, output growth
stays bounded, span reports keep ordered in-bounds UTF-16-valid geometry, and
resolved spans splice to the scrubbed text with an agreeing scrub_report.

Line independence is scoped to single-line frames and the rule lanes whose
documented frames stop at real newlines. Excluded contract classes are
newline-deleting fold modes (``renderless``, ``nfkc_renderless``,
``ascii_printable``), the byte-0 ``uri_query_creds_bare`` anchor,
``pg_detail_lines`` line deletion, multi-line PEM blocks
(``secret_tokens``/``pem_key_truncated``), and pretty-printed serialized
arrays.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from string import ascii_lowercase, digits
from typing import get_args

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

import scrub_support
import tors
from scrub_support import (
    assert_one_round_stable,
    assert_span_splice,
    one_round_redactor,
)
from tors import FoldMode, RedactorSpan, Rule

ALL_FOLD_MODES: tuple[FoldMode, ...] = get_args(FoldMode)
SURROGATE_NEUTRALIZING_FOLD_MODES: tuple[FoldMode, ...] = (
    "renderless",
    "nfkc_renderless",
    "ascii_printable",
)

RuleSelection = tuple[str, ...]
ALL_RULE_NAMES = tuple(tors.LOG_RULES_ALL)
DEFAULT_SELECTION: RuleSelection = tuple(tors.LOG_RULES_DEFAULT)
ALL_SELECTION: RuleSelection = ALL_RULE_NAMES
EMPTY_SELECTION: RuleSelection = ()


def selection(*names: str) -> RuleSelection:
    """Return a canonical rule selection (published order, deduplicated)."""
    wanted = set(names)
    return tuple(name for name in ALL_RULE_NAMES if name in wanted)


def union_selection(*selections: RuleSelection) -> RuleSelection:
    wanted: set[str] = set()
    for item in selections:
        wanted.update(item)
    return tuple(name for name in ALL_RULE_NAMES if name in wanted)


ALL_SELECTIONS: tuple[RuleSelection, ...] = (
    EMPTY_SELECTION,
    DEFAULT_SELECTION,
    ALL_SELECTION,
    *((name,) for name in ALL_RULE_NAMES),
)


@cache
def compiled_redactor(
    selected: RuleSelection,
    *,
    max_rounds: int = 1,
    on_limit_exceeded: str = "throw",
    overflow_replacement: str | None = None,
) -> tors.CompiledRedactor:
    if selected == DEFAULT_SELECTION:
        rules = [Rule.builtin("log_default", "log:default")]
    elif selected == ALL_SELECTION:
        rules = [Rule.builtin("log_all", "log:all")]
    else:
        rules = [Rule.builtin(f"log_{name}", f"log:{name}") for name in selected]
    return tors.CompiledRedactor(
        rules,
        max_rounds=max_rounds,
        on_limit_exceeded=on_limit_exceeded,
        overflow_replacement=overflow_replacement,
    )


AUTH_HEADER_NAMES = (
    "Authorization",
    "authorization",
    "Proxy-Authorization",
    "proxy-authorization",
    "proxy_authorization",
)
KNOWN_SCHEMES = ("Bearer", "bearer", "Token", "token", "Basic", "basic")
UNKNOWN_SCHEMES = (
    "CustomScheme",
    "OpaqueScheme",
    "MysteryScheme",
    "UnknownScheme",
)
API_KEY_HEADER_NAMES = (
    "x-api-key",
    "x_api_key",
    "api-key",
    "api_key",
    "x-goog-api-key",
    "x_goog_api_key",
)
HEADER_SEPARATORS = (": ", ":", " = ", "=")
LOG_PREFIXES = ("", "log: ", "upstream 401: ", "[warn] ")
SHARED_QUERY_KEYS = (
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "sslpassword",
    "aws_secret_access_key",
)
EXTENDED_QUERY_KEYS = (
    "token",
    "api_key",
    "secret",
    "access_token",
    "refresh_token",
    "client_secret",
    "sig",
    "key",
    "auth",
)
CONNINFO_KEYS = (
    "password",
    "Password",
    "passwd",
    "pwd",
    "passphrase",
    "sslpassword",
    "aws_secret_access_key",
    "AWS_SECRET_ACCESS_KEY",
)
COOKIE_HEADERS = ("Cookie", "cookie", "Set-Cookie", "set-cookie")
COOKIE_NAMES = ("sid", "session", "theme", "auth", "prefs")
OAUTH_KEYS = (
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "client_assertion",
    "accessToken",
    "refreshToken",
    "idToken",
    "clientSecret",
    "clientAssertion",
)

AUTH_CLAIMING: tuple[RuleSelection, ...] = (
    selection("auth_headers"),
    selection("auth_headers_extended"),
    selection("auth_headers_strict"),
    DEFAULT_SELECTION,
    ALL_SELECTION,
)
STRICT_CLAIMING: tuple[RuleSelection, ...] = (
    selection("auth_headers_strict"),
    ALL_SELECTION,
)
API_KEY_CLAIMING: tuple[RuleSelection, ...] = (
    selection("api_key_headers"),
    ALL_SELECTION,
)
COOKIE_CLAIMING: tuple[RuleSelection, ...] = (
    selection("cookie_headers"),
    DEFAULT_SELECTION,
    ALL_SELECTION,
)
OAUTH_CLAIMING: tuple[RuleSelection, ...] = (
    selection("oauth_tokens"),
    DEFAULT_SELECTION,
    ALL_SELECTION,
)
SHARED_QUERY_CLAIMING: tuple[RuleSelection, ...] = (
    selection("uri_query_creds"),
    selection("uri_query_creds_extended"),
    DEFAULT_SELECTION,
    ALL_SELECTION,
)
EXTENDED_QUERY_CLAIMING: tuple[RuleSelection, ...] = (
    selection("uri_query_creds_extended"),
    DEFAULT_SELECTION,
    ALL_SELECTION,
)
CONNINFO_CLAIMING: tuple[RuleSelection, ...] = (
    selection("libpq_conninfo_creds"),
    DEFAULT_SELECTION,
    ALL_SELECTION,
)


@dataclass(frozen=True)
class Frame:
    text: str
    canary: str
    rules: RuleSelection
    claiming: tuple[RuleSelection, ...]
    fold_mode: FoldMode | None = None


def frame(
    text: str,
    canary: str,
    rules: RuleSelection,
    *,
    extra_claiming: tuple[RuleSelection, ...] = (),
    fold_mode: FoldMode | None = None,
) -> Frame:
    claiming: list[RuleSelection] = []
    for item in (rules, *extra_claiming):
        if item not in claiming:
            claiming.append(item)
    return Frame(
        text=text,
        canary=canary,
        rules=rules,
        claiming=tuple(claiming),
        fold_mode=fold_mode,
    )


def pick(values: tuple[str, ...]) -> st.SearchStrategy[str]:
    return st.sampled_from(values)


def canary_strategy() -> st.SearchStrategy[str]:
    return st.builds(
        lambda head, tail: head + tail,
        pick(tuple(ascii_lowercase)),
        st.text(alphabet=ascii_lowercase + digits, min_size=15, max_size=23),
    )


HEADER_BRANCHES = ("known", "unknown", "scheme_less", "api_key")


def header_frame_for_branch(
    branch: str,
    canary: str,
    *,
    prefix: str = "",
    header: str = "Authorization",
    separator: str = ": ",
    scheme: str = "Bearer",
    horizontal_space: str = " ",
) -> Frame:
    if branch == "api_key":
        text = f"{prefix}{header}{separator}{canary}"
        return frame(
            text,
            canary,
            selection("api_key_headers"),
            extra_claiming=API_KEY_CLAIMING,
        )
    if branch in ("known", "unknown"):
        text = f"{prefix}{header}{separator}{scheme}{horizontal_space}{canary}"
        selection_name = "auth_headers" if branch == "known" else "auth_headers_strict"
        claiming = AUTH_CLAIMING if branch == "known" else STRICT_CLAIMING
        return frame(
            text,
            canary,
            selection(selection_name),
            extra_claiming=claiming,
        )
    if branch == "scheme_less":
        text = f"{prefix}{header}{separator}{canary}"
        return frame(
            text,
            canary,
            selection("auth_headers_strict"),
            extra_claiming=STRICT_CLAIMING,
        )
    raise AssertionError(f"unknown header branch {branch!r}")


@st.composite
def header_frame_strategy(draw: st.DrawFn) -> Frame:
    branch = draw(st.sampled_from(HEADER_BRANCHES))
    canary = draw(canary_strategy())
    prefix = draw(pick(LOG_PREFIXES))
    if branch == "api_key":
        header = draw(pick(API_KEY_HEADER_NAMES))
        separator = draw(pick(HEADER_SEPARATORS))
        return header_frame_for_branch(
            branch, canary, prefix=prefix, header=header, separator=separator
        )
    header = draw(pick(AUTH_HEADER_NAMES))
    separator = draw(pick(HEADER_SEPARATORS))
    if branch == "known":
        return header_frame_for_branch(
            branch,
            canary,
            prefix=prefix,
            header=header,
            separator=separator,
            scheme=draw(pick(KNOWN_SCHEMES)),
            horizontal_space=draw(pick((" ", "  "))),
        )
    if branch == "unknown":
        return header_frame_for_branch(
            branch,
            canary,
            prefix=prefix,
            header=header,
            separator=separator,
            scheme=draw(pick(UNKNOWN_SCHEMES)),
            horizontal_space=draw(pick((" ", "  "))),
        )
    return header_frame_for_branch(
        branch, canary, prefix=prefix, header=header, separator=separator
    )


WRAPPED_BRANCHES = (
    "known_json",
    "unknown_json",
    "api_key_json",
    "cookie_json",
    "repr_auth",
    "repr_cookie",
    "embedded_header",
    "embedded_cookie",
    "escaped_repr",
)


def wrapped_frame_for_branch(
    branch: str,
    canary: str,
    *,
    header: str = "Authorization",
    scheme: str = "Bearer ",
) -> Frame:
    if branch == "known_json":
        text = f'{{"authorization": "Bearer {canary}"}}'
        return frame(
            text,
            canary,
            selection("auth_headers"),
            extra_claiming=AUTH_CLAIMING,
        )
    if branch == "unknown_json":
        text = f'{{"Authorization": "CustomScheme {canary}"}}'
        return frame(
            text,
            canary,
            selection("auth_headers_strict"),
            extra_claiming=STRICT_CLAIMING,
        )
    if branch == "api_key_json":
        text = f'{{"x-api-key": "{canary}"}}'
        return frame(
            text,
            canary,
            selection("api_key_headers"),
            extra_claiming=API_KEY_CLAIMING,
        )
    if branch == "cookie_json":
        text = f'{{"Cookie": "sid={canary}; Path=/"}}'
        return frame(
            text,
            canary,
            selection("cookie_headers"),
            extra_claiming=COOKIE_CLAIMING,
        )
    if branch == "repr_auth":
        text = f"{{'{header}': 'Bearer {canary}'}}"
        return frame(
            text,
            canary,
            selection("auth_headers"),
            extra_claiming=AUTH_CLAIMING,
        )
    if branch == "repr_cookie":
        text = f"{{'Cookie': 'session={canary}'}}"
        return frame(
            text,
            canary,
            selection("cookie_headers"),
            extra_claiming=COOKIE_CLAIMING,
        )
    if branch == "embedded_header":
        text = f'{{"msg": "Authorization: {scheme}{canary}", "level": "INFO"}}'
        return frame(
            text,
            canary,
            selection("auth_headers"),
            extra_claiming=AUTH_CLAIMING,
        )
    if branch == "embedded_cookie":
        text = f'{{"msg": "request had Cookie: sid={canary}", "level": "INFO"}}'
        return frame(
            text,
            canary,
            selection("cookie_headers"),
            extra_claiming=COOKIE_CLAIMING,
        )
    if branch == "escaped_repr":
        text = '\'{"authorization": "Bearer ' + canary + "\"}'"
        return frame(
            text,
            canary,
            selection("auth_headers"),
            extra_claiming=AUTH_CLAIMING,
        )
    raise AssertionError(f"unknown wrapped branch {branch!r}")


@st.composite
def wrapped_frame_strategy(draw: st.DrawFn) -> Frame:
    branch = draw(st.sampled_from(WRAPPED_BRANCHES))
    canary = draw(canary_strategy())
    if branch == "repr_auth":
        header = draw(pick(("Authorization", "authorization")))
    else:
        header = "Authorization"
    if branch == "embedded_header":
        scheme = draw(pick(("Bearer ", "Token ", "Basic ")))
    else:
        scheme = "Bearer "
    return wrapped_frame_for_branch(branch, canary, header=header, scheme=scheme)


QUERY_TEMPLATES = (
    "GET /v1/x?{name}={canary}&next=1",
    "GET https://api.example/v1?page=2&{name}={canary}&next=1",
    "https://api.example/v1?{name}={canary}",
)
AUTH_QUERY_TEMPLATES = (
    "X-Api-Key=k1&{header}=CustomScheme {canary}",
    "GET /v1/x?api_key=k1&{header}=CustomScheme {canary} HTTP/1.1",
    "upstream 401: X-Api-Key=k1&{header}=;Custom {canary}",
    "GET /v1/x?{header}=OpaqueScheme {canary}&next=1",
)


QUERY_BRANCHES = ("shared", "extended", "auth_query")


def query_frame_for_branch(
    branch: str,
    canary: str,
    *,
    name: str = "password",
    template: str = QUERY_TEMPLATES[0],
    header: str = "Authorization",
    auth_template: str = AUTH_QUERY_TEMPLATES[0],
) -> Frame:
    if branch == "shared":
        text = template.replace("{name}", name).replace("{canary}", canary)
        return frame(
            text,
            canary,
            selection("uri_query_creds"),
            extra_claiming=SHARED_QUERY_CLAIMING,
        )
    if branch == "extended":
        text = template.replace("{name}", name).replace("{canary}", canary)
        return frame(
            text,
            canary,
            selection("uri_query_creds_extended"),
            extra_claiming=EXTENDED_QUERY_CLAIMING,
        )
    if branch == "auth_query":
        text = auth_template.replace("{header}", header).replace("{canary}", canary)
        return frame(
            text,
            canary,
            selection("auth_headers_strict"),
            extra_claiming=STRICT_CLAIMING,
        )
    raise AssertionError(f"unknown query branch {branch!r}")


@st.composite
def query_frame_strategy(draw: st.DrawFn) -> Frame:
    branch = draw(st.sampled_from(QUERY_BRANCHES))
    canary = draw(canary_strategy())
    if branch == "shared":
        return query_frame_for_branch(
            branch,
            canary,
            name=draw(pick(SHARED_QUERY_KEYS)),
            template=draw(pick(QUERY_TEMPLATES)),
        )
    if branch == "extended":
        return query_frame_for_branch(
            branch,
            canary,
            name=draw(pick(EXTENDED_QUERY_KEYS)),
            template=draw(pick(QUERY_TEMPLATES)),
        )
    return query_frame_for_branch(
        branch,
        canary,
        header=draw(pick(("Authorization", "Proxy-Authorization", "proxy_authorization"))),
        auth_template=draw(pick(AUTH_QUERY_TEMPLATES)),
    )


@st.composite
def conninfo_frame_strategy(draw: st.DrawFn) -> Frame:
    canary = draw(canary_strategy())
    key = draw(pick(CONNINFO_KEYS))
    template = draw(
        pick(
            (
                "{key}={canary}",
                "{key}='{canary}'",
                '{key}="{canary}"',
                "host=db user=app {key} = '{canary}' dbname=prod",
                "host=db {key}={canary} user=app",
            )
        )
    )
    text = template.replace("{key}", key).replace("{canary}", canary)
    return frame(
        text,
        canary,
        selection("libpq_conninfo_creds"),
        extra_claiming=CONNINFO_CLAIMING,
    )


@st.composite
def cookie_frame_strategy(draw: st.DrawFn) -> Frame:
    canary = draw(canary_strategy())
    header = draw(pick(COOKIE_HEADERS))
    name = draw(pick(COOKIE_NAMES))
    prefix = draw(pick(LOG_PREFIXES))
    template = draw(
        pick(
            (
                "{header}: {name}={canary}",
                "{header}: theme=dark; {name}={canary}",
                '{header}: {name}="{canary}"; Path=/; HttpOnly',
                '{header}: prefs="v1", {name}={canary}',
            )
        )
    )
    text = prefix + template.replace("{header}", header).replace("{name}", name).replace(
        "{canary}", canary
    )
    return frame(
        text,
        canary,
        selection("cookie_headers"),
        extra_claiming=COOKIE_CLAIMING,
    )


@st.composite
def oauth_frame_strategy(draw: st.DrawFn) -> Frame:
    canary = draw(canary_strategy())
    key = draw(pick(OAUTH_KEYS))
    template = draw(
        pick(
            (
                "{key}={canary}",
                "?{key}={canary}&next=1",
                "{key}: {canary}",
                '{key}="{canary}"',
                "{key}='{canary}'",
                '{{"{key}": "{canary}"}}',
            )
        )
    )
    text = template.replace("{key}", key).replace("{canary}", canary)
    return frame(
        text,
        canary,
        selection("oauth_tokens"),
        extra_claiming=OAUTH_CLAIMING,
    )


SERIALIZED_BRANCHES = (
    "api_key_array",
    "repr_api_key_array",
    "auth_array_known",
    "auth_array_mixed",
    "cookie_array",
    "pretty_array",
    "quoted_api_key_list",
    "quoted_cookie_list",
    "quoted_auth_list",
)
COOKIE_ARRAY_TEMPLATES = (
    '{{"set-cookie": ["session={canary}; Path=/"], "user": "ada"}}',
    '{{"cookie": ["session={canary}"], "user": "ada"}}',
)


def serialized_frame_for_branch(
    branch: str,
    canary: str,
    *,
    cookie_template: str = COOKIE_ARRAY_TEMPLATES[0],
) -> Frame:
    if branch == "api_key_array":
        text = f'{{"x-api-key": ["{canary}", "{canary}"], "user": "ada"}}'
        return frame(
            text,
            canary,
            selection("api_key_headers"),
            extra_claiming=API_KEY_CLAIMING,
        )
    if branch == "repr_api_key_array":
        text = f"{{'x-api-key': ['{canary}'], 'user': 'ada'}}"
        return frame(
            text,
            canary,
            selection("api_key_headers"),
            extra_claiming=API_KEY_CLAIMING,
        )
    if branch == "auth_array_known":
        text = f'{{"authorization": ["Bearer {canary}"], "user": "ada"}}'
        return frame(
            text,
            canary,
            selection("auth_headers"),
            extra_claiming=AUTH_CLAIMING,
        )
    if branch == "auth_array_mixed":
        text = f'{{"authorization": ["Bearer {canary}", "CustomScheme {canary}"]}}'
        return frame(
            text,
            canary,
            selection("auth_headers_strict"),
            extra_claiming=STRICT_CLAIMING,
        )
    if branch == "cookie_array":
        text = cookie_template.replace("{canary}", canary)
        return frame(
            text,
            canary,
            selection("cookie_headers"),
            extra_claiming=COOKIE_CLAIMING,
        )
    if branch == "pretty_array":
        text = f'{{\n  "x-api-key": [\n    "{canary}"\n  ]\n}}'
        return frame(
            text,
            canary,
            selection("api_key_headers"),
            extra_claiming=API_KEY_CLAIMING,
        )
    if branch == "quoted_api_key_list":
        text = f'x-api-key: "k1", "{canary}"'
        return frame(
            text,
            canary,
            selection("api_key_headers"),
            extra_claiming=API_KEY_CLAIMING,
        )
    if branch == "quoted_cookie_list":
        text = f'Cookie: theme="dark", session={canary}'
        return frame(
            text,
            canary,
            selection("cookie_headers"),
            extra_claiming=COOKIE_CLAIMING,
        )
    if branch == "quoted_auth_list":
        text = f'Authorization: CustomScheme k1, "{canary}"'
        return frame(
            text,
            canary,
            selection("auth_headers_strict"),
            extra_claiming=STRICT_CLAIMING,
        )
    raise AssertionError(f"unknown serialized branch {branch!r}")


@st.composite
def serialized_frame_strategy(draw: st.DrawFn) -> Frame:
    branch = draw(st.sampled_from(SERIALIZED_BRANCHES))
    canary = draw(canary_strategy())
    if branch == "cookie_array":
        return serialized_frame_for_branch(
            branch, canary, cookie_template=draw(pick(COOKIE_ARRAY_TEMPLATES))
        )
    return serialized_frame_for_branch(branch, canary)


@dataclass(frozen=True)
class Obfuscation:
    kind: str
    mark: str = ""


MINIMAL_MARKS = (
    "\u00ad",
    "\u200b",
    "\u200c",
    "\u200d",
    "\u200e",
    "\u200f",
    "\u2060",
    "\ufeff",
)
DEFAULT_IGNORABLE_MARKS = (
    "\u034f",
    "\u061c",
    "\u180b",
    "\u2063",
    "\u3164",
    "\ufe0f",
    "\U000e0100",
)
RENDERLESS_MARKS = (
    "\n",
    "\r",
    "\t",
    "\x00",
    "\x07",
    "\u00a0",
    "\u200b",
    "\u2800",
)
NFKC_RENDERLESS_MARKS = (
    "\n",
    "\r",
    "\t",
    "\x00",
    "\x07",
    "\u00a0",
    "\u200b",
    "\ufffd",
    "\u2800",
    "\u034f",
)
NON_ASCII_MARKS = ("é", "中", "😀", "\u00a0", "\u200b")


def obfuscate(target: str, obfuscation: Obfuscation) -> str:
    if obfuscation.kind == "between":
        return obfuscation.mark.join(target)
    return "".join(chr(ord(char) + 0xFEE0) if "!" <= char <= "~" else char for char in target)


def between_marks(marks: tuple[str, ...]) -> st.SearchStrategy[Obfuscation]:
    return st.sampled_from(marks).map(lambda mark: Obfuscation("between", mark))


FULLWIDTH_OBFUSCATION = st.just(Obfuscation("fullwidth"))

MODE_OBFUSCATION_STRATEGIES: dict[FoldMode, st.SearchStrategy[Obfuscation]] = {
    "nfkc_invisible": st.one_of(between_marks(MINIMAL_MARKS), FULLWIDTH_OBFUSCATION),
    "nfkc_default_ignorable": st.one_of(
        between_marks(DEFAULT_IGNORABLE_MARKS), FULLWIDTH_OBFUSCATION
    ),
    "nfkc_renderless": st.one_of(between_marks(NFKC_RENDERLESS_MARKS), FULLWIDTH_OBFUSCATION),
    "minimal": between_marks(MINIMAL_MARKS),
    "default_ignorable": between_marks(DEFAULT_IGNORABLE_MARKS),
    "renderless": between_marks(RENDERLESS_MARKS),
    "ascii_printable": between_marks(NON_ASCII_MARKS),
}


def mode_obfuscation_strategy() -> st.SearchStrategy[tuple[FoldMode, Obfuscation]]:
    return st.one_of(
        *(st.tuples(st.just(mode), MODE_OBFUSCATION_STRATEGIES[mode]) for mode in ALL_FOLD_MODES)
    )


FOLD_FRAME_BRANCHES = ("auth", "api_key")


def fold_obfuscated_frame_for_branch(
    branch: str,
    canary: str,
    mode: FoldMode,
    obfuscation: Obfuscation,
) -> Frame:
    if branch == "auth":
        header = obfuscate("Authorization", obfuscation)
        scheme = obfuscate("Bearer", obfuscation)
        text = f"{header}: {scheme} {canary}"
        return frame(
            text,
            canary,
            selection("auth_headers"),
            extra_claiming=AUTH_CLAIMING,
            fold_mode=mode,
        )
    if branch == "api_key":
        header = obfuscate("X-Api-Key", obfuscation)
        text = f"{header}: {canary}"
        return frame(
            text,
            canary,
            selection("api_key_headers"),
            extra_claiming=API_KEY_CLAIMING,
            fold_mode=mode,
        )
    raise AssertionError(f"unknown fold branch {branch!r}")


@st.composite
def fold_obfuscated_frame_strategy(draw: st.DrawFn) -> Frame:
    branch = draw(st.sampled_from(FOLD_FRAME_BRANCHES))
    canary = draw(canary_strategy())
    mode, obfuscation = draw(mode_obfuscation_strategy())
    return fold_obfuscated_frame_for_branch(branch, canary, mode, obfuscation)


def plain_frame_strategy() -> st.SearchStrategy[Frame]:
    return st.one_of(
        header_frame_strategy(),
        wrapped_frame_strategy(),
        query_frame_strategy(),
        conninfo_frame_strategy(),
        cookie_frame_strategy(),
        oauth_frame_strategy(),
        serialized_frame_strategy(),
    )


def any_frame_strategy() -> st.SearchStrategy[Frame]:
    return st.one_of(plain_frame_strategy(), fold_obfuscated_frame_strategy())


INTERESTING_CHARS = (
    "a",
    "Z",
    "0",
    " ",
    "\n",
    "\t",
    "\x00",
    "\x07",
    "\u200b",
    "\ufeff",
    "\ufffd",
    "\u00a0",
    "\uff21",
    "é",
    "中",
    "\u0301",
    "😀",
    "🔐",
    "\u202e",
)


def _surrogate_strategy() -> st.SearchStrategy[str]:
    return st.integers(0xD800, 0xDFFF).map(chr)


def valid_unicode_text_strategy() -> st.SearchStrategy[str]:
    char_strategy = st.one_of(
        st.sampled_from(INTERESTING_CHARS),
        st.characters(blacklist_categories=("Cs",)),
    )
    return st.lists(char_strategy, min_size=0, max_size=32).map("".join)


def arbitrary_text_strategy() -> st.SearchStrategy[str]:
    char_strategy = st.one_of(
        st.sampled_from(INTERESTING_CHARS),
        st.characters(blacklist_categories=("Cs",)),
        _surrogate_strategy(),
    )
    return st.lists(char_strategy, min_size=0, max_size=32).map("".join)


def surrogate_bearing_text_strategy() -> st.SearchStrategy[str]:
    return st.builds(
        lambda before, surrogate, after: f"{before}{surrogate}{after}",
        valid_unicode_text_strategy(),
        _surrogate_strategy(),
        valid_unicode_text_strategy(),
    )


BENIGN_FRAGMENTS = (
    "status=200",
    "401",
    "HTTP/1.1 401 Unauthorized",
    "bearer of bad news",
    "basic service request",
    "tokenizer.version",
    "tokenizer.version=3",
    "Cookie: enabled",
    "user=ada",
    "request_id=abc123",
)
BENIGN_RULES: tuple[RuleSelection, ...] = (
    DEFAULT_SELECTION,
    ALL_SELECTION,
    selection("auth_headers"),
    selection("auth_headers_strict"),
    selection("cookie_headers"),
    selection("api_key_headers"),
    selection("oauth_tokens"),
    selection("uri_query_creds_extended"),
    selection("libpq_conninfo_creds"),
)
LINE_INDEPENDENT_RULES: RuleSelection = selection(
    "auth_headers",
    "auth_headers_strict",
    "cookie_headers",
    "api_key_headers",
    "oauth_tokens",
    "uri_query_creds_extended",
    "libpq_conninfo_creds",
)
LINE_PRESERVING_FOLD_MODES: tuple[FoldMode, ...] = (
    "minimal",
    "default_ignorable",
    "nfkc_invisible",
    "nfkc_default_ignorable",
)


def benign_fragment_strategy() -> st.SearchStrategy[str]:
    uuid_strategy = st.from_regex(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        fullmatch=True,
    )
    return st.one_of(st.sampled_from(BENIGN_FRAGMENTS), uuid_strategy)


SINGLE_LINE_BRANCHES = (
    "known_auth",
    "unknown_auth",
    "api_key",
    "query",
    "conninfo",
    "cookie",
    "oauth",
    "array",
    "obfuscated",
)


def single_line_for_branch(
    branch: str,
    canary: str,
    *,
    header: str = "Authorization",
    scheme: str = "Bearer ",
    key: str = "password",
    cookie_header: str = "Cookie",
    cookie_name: str = "sid",
) -> str:
    if branch == "known_auth":
        return f"{header}: {scheme}{canary}"
    if branch == "unknown_auth":
        return f"{header}: CustomScheme {canary}"
    if branch == "api_key":
        return f"{header}: {canary}"
    if branch == "query":
        return f"GET /v1/x?{key}={canary}&next=1"
    if branch == "conninfo":
        return f"host=db {key}='{canary}' user=app"
    if branch == "cookie":
        return f"{cookie_header}: {cookie_name}={canary}; Path=/"
    if branch == "oauth":
        return f'{key}="{canary}" next=1'
    if branch == "array":
        return f'{{"x-api-key": ["{canary}"], "user": "ada"}}'
    if branch == "obfuscated":
        header = obfuscate("Authorization", Obfuscation("between", "\u200b"))
        return f"{header}: Bearer {canary}"
    raise AssertionError(f"unknown single-line branch {branch!r}")


@st.composite
def single_line_strategy(draw: st.DrawFn) -> str:
    branch = draw(st.sampled_from(SINGLE_LINE_BRANCHES))
    canary = draw(canary_strategy())
    if branch == "known_auth":
        return single_line_for_branch(
            branch,
            canary,
            header=draw(pick(AUTH_HEADER_NAMES)),
            scheme=draw(pick(("Bearer ", "CustomScheme "))),
        )
    if branch == "unknown_auth":
        return single_line_for_branch(branch, canary, header=draw(pick(AUTH_HEADER_NAMES)))
    if branch == "api_key":
        return single_line_for_branch(branch, canary, header=draw(pick(API_KEY_HEADER_NAMES)))
    if branch == "query":
        return single_line_for_branch(branch, canary, key=draw(pick(EXTENDED_QUERY_KEYS)))
    if branch == "conninfo":
        return single_line_for_branch(branch, canary, key=draw(pick(CONNINFO_KEYS)))
    if branch == "cookie":
        return single_line_for_branch(
            branch,
            canary,
            cookie_header=draw(pick(COOKIE_HEADERS)),
            cookie_name=draw(pick(COOKIE_NAMES)),
        )
    if branch == "oauth":
        return single_line_for_branch(branch, canary, key=draw(pick(OAUTH_KEYS)))
    return single_line_for_branch(branch, canary)


DETERMINISTIC_CANARY = "abcd1234567890abcdef"


def deterministic_frame_branch_cases() -> list[tuple[str, Frame]]:
    cases: list[tuple[str, Frame]] = []
    for branch in HEADER_BRANCHES:
        scheme = "CustomScheme" if branch == "unknown" else "Bearer"
        header = "x-api-key" if branch == "api_key" else "Authorization"
        cases.append(
            (
                f"header:{branch}",
                header_frame_for_branch(
                    branch, DETERMINISTIC_CANARY, header=header, scheme=scheme
                ),
            )
        )
    for branch in WRAPPED_BRANCHES:
        cases.append(
            (f"wrapped:{branch}", wrapped_frame_for_branch(branch, DETERMINISTIC_CANARY))
        )
    for branch in QUERY_BRANCHES:
        name = "token" if branch == "extended" else "password"
        cases.append(
            (
                f"query:{branch}",
                query_frame_for_branch(branch, DETERMINISTIC_CANARY, name=name),
            )
        )
    for branch in SERIALIZED_BRANCHES:
        cases.append(
            (f"serialized:{branch}", serialized_frame_for_branch(branch, DETERMINISTIC_CANARY))
        )
    for branch in FOLD_FRAME_BRANCHES:
        cases.append(
            (
                f"fold:{branch}",
                fold_obfuscated_frame_for_branch(
                    branch,
                    DETERMINISTIC_CANARY,
                    "minimal",
                    Obfuscation("between", "\u200b"),
                ),
            )
        )
    return cases


DETERMINISTIC_FRAME_BRANCH_CASES = deterministic_frame_branch_cases()


@pytest.mark.parametrize(
    ("label", "frame"),
    DETERMINISTIC_FRAME_BRANCH_CASES,
    ids=[label for label, _frame in DETERMINISTIC_FRAME_BRANCH_CASES],
)
def test_generator_frame_branches_are_non_vacuously_covered(
    label: str, frame: Frame
) -> None:
    assert label
    assert frame.canary in frame.text, frame
    for rules in frame.claiming:
        if frame.fold_mode is not None:
            assert frame.canary in compiled_redactor(rules).scrub(frame.text), frame
            output = compiled_redactor(rules).scrub_folded(frame.text, mode=frame.fold_mode)
            assert frame.canary not in output, (
                f"{label}: canary survived scrub_folded({frame.fold_mode!r}) under {rules!r}: "
                f"{output!r}"
            )
        else:
            assert frame.canary not in tors.scrub_log_text(frame.text, rules), (
                f"{label}: canary survived scrub_log_text under {rules!r}"
            )
            assert frame.canary not in compiled_redactor(rules).scrub(frame.text), (
                f"{label}: canary survived CompiledRedactor.scrub under {rules!r}"
            )


@pytest.mark.parametrize("branch", SINGLE_LINE_BRANCHES)
def test_single_line_generator_branches_are_non_vacuously_covered(branch: str) -> None:
    overrides: dict[str, str] = {}
    if branch == "known_auth":
        overrides = {"header": "Authorization", "scheme": "Bearer "}
    elif branch == "unknown_auth":
        overrides = {"header": "Authorization"}
    elif branch == "api_key":
        overrides = {"header": "x-api-key"}
    elif branch == "query":
        overrides = {"key": "access_token"}
    elif branch == "conninfo":
        overrides = {"key": "password"}
    elif branch == "cookie":
        overrides = {"cookie_header": "Set-Cookie", "cookie_name": "session"}
    elif branch == "oauth":
        overrides = {"key": "access_token"}
    line = single_line_for_branch(branch, DETERMINISTIC_CANARY, **overrides)
    assert DETERMINISTIC_CANARY in line and "\n" not in line, line
    redactor = compiled_redactor(LINE_INDEPENDENT_RULES)
    if branch == "obfuscated":
        for mode in LINE_PRESERVING_FOLD_MODES:
            assert DETERMINISTIC_CANARY not in redactor.scrub_folded(line, mode=mode), (
                f"obfuscated single-line branch survived scrub_folded({mode!r})"
            )
    else:
        assert DETERMINISTIC_CANARY not in tors.scrub_log_text(line, LINE_INDEPENDENT_RULES)
        assert DETERMINISTIC_CANARY not in redactor.scrub(line)

    lines = [line, "status=200"]
    joined = "\n".join(lines)
    assert tors.scrub_log_text(joined, LINE_INDEPENDENT_RULES) == "\n".join(
        tors.scrub_log_text(item, LINE_INDEPENDENT_RULES) for item in lines
    )
    assert redactor.scrub(joined) == "\n".join(redactor.scrub(item) for item in lines)
    for mode in LINE_PRESERVING_FOLD_MODES:
        assert redactor.scrub_folded(joined, mode=mode) == "\n".join(
            redactor.scrub_folded(item, mode=mode) for item in lines
        )


MALFORMED_SUFFIX_CHARS = ('"', "'", "\\", "&", ";", ",", ")", "]", "}", ">")


def assert_valid_utf8(text: str, context: str) -> None:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as error:
        raise AssertionError(f"{context} output is not valid UTF-8: {text!r}") from error


def validate_spans(
    text: str,
    spans: list[RedactorSpan],
    *,
    require_non_overlap: bool,
) -> None:
    previous_start: int | None = None
    previous_end: int | None = None
    for span in spans:
        assert set(span) == {"start", "end", "rule", "label"}, span
        start = span["start"]
        end = span["end"]
        rule = span["rule"]
        label = span["label"]
        assert isinstance(start, int) and not isinstance(start, bool), span
        assert isinstance(end, int) and not isinstance(end, bool), span
        assert isinstance(rule, str) and rule, span
        assert isinstance(label, str) and label, span
        assert 0 <= start <= end <= len(text), (span, len(text), text)
        if previous_start is not None and previous_end is not None:
            assert previous_start <= start, (spans, text)
            if require_non_overlap:
                assert previous_end <= start, (spans, text)
        previous_start = start
        previous_end = end


PRESET_SELECTIONS: tuple[tuple[str, RuleSelection], ...] = (
    ("log:default", DEFAULT_SELECTION),
    ("log:all", ALL_SELECTION),
)

DETERMINISTIC_ONE_ROUND_FRAMES: dict[str, str] = {
    "uri_userinfo": f"postgres://user:{DETERMINISTIC_CANARY}@db.internal/app",
    "pg_detail_lines": (
        f"ok\nDETAIL:  Key (id)=({DETERMINISTIC_CANARY}) exists.\nnext"
    ),
    "auth_headers": f"Authorization: Bearer {DETERMINISTIC_CANARY}",
    "cookie_headers": f"Cookie: sid={DETERMINISTIC_CANARY}; Path=/",
    "oauth_tokens": f"?access_token={DETERMINISTIC_CANARY}&next=1",
    "jwt_tokens": (
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        f"{DETERMINISTIC_CANARY}"
    ),
    "presigned_url_sigs": (
        "https://bucket.s3.amazonaws.com/obj?"
        f"X-Amz-Signature={DETERMINISTIC_CANARY}"
    ),
    "uri_query_creds": f"GET /v1?password={DETERMINISTIC_CANARY}&next=1",
    "uri_query_creds_extended": f"GET /v1?api_key={DETERMINISTIC_CANARY}&next=1",
    "libpq_conninfo_creds": (
        f"host=db password='{DETERMINISTIC_CANARY}' user=app"
    ),
    "secret_tokens": (
        "-----BEGIN PRIVATE KEY-----\n"
        f"{DETERMINISTIC_CANARY}\n"
        "-----END PRIVATE KEY-----"
    ),
    "pem_key_truncated": (
        f"-----BEGIN PRIVATE KEY-----\n{DETERMINISTIC_CANARY}"
    ),
    "uri_userinfo_full": f"https://{DETERMINISTIC_CANARY}@host.example/app",
    "bare_bearer": f"Bearer {DETERMINISTIC_CANARY}",
    "uri_query_creds_bare": f"token={DETERMINISTIC_CANARY}&next=1",
    "auth_headers_extended": f"Authorization: Bearer {DETERMINISTIC_CANARY}",
    "uri_userinfo_passwordless": (
        f"https://{DETERMINISTIC_CANARY}@host.example/app"
    ),
    "auth_headers_strict": f"Authorization: CustomScheme {DETERMINISTIC_CANARY}",
    "bare_bearer_strict": f"Bearer {DETERMINISTIC_CANARY}",
    "api_key_headers": f"x-api-key: {DETERMINISTIC_CANARY}",
}

DETERMINISTIC_PRESET_ONE_ROUND_FRAMES: tuple[tuple[str, str], ...] = (
    ("log:default", f"Authorization: Bearer {DETERMINISTIC_CANARY}"),
    ("log:all", f"x-api-key: {DETERMINISTIC_CANARY}"),
)


def assert_claimed_one_round_stable(text: str, canary: str, selection_name: str) -> str:
    """Assert the selection claims the canary and is stable in one round."""
    converged = assert_one_round_stable(text, selection_name)
    assert canary not in converged, (
        f"{selection_name}: planted canary survived converged output for "
        f"{text!r}: {converged!r}"
    )
    return converged


@given(frame=plain_frame_strategy())
@settings(max_examples=40, derandomize=True)
def test_generated_canaries_never_survive_claiming_selections(frame: Frame) -> None:
    for rules in frame.claiming:
        log_output = tors.scrub_log_text(frame.text, rules)
        assert frame.canary not in log_output, (
            f"canary survived scrub_log_text({frame.text!r}, {rules!r}): {log_output!r}"
        )
        compiled_output = compiled_redactor(rules).scrub(frame.text)
        assert frame.canary not in compiled_output, (
            "canary survived CompiledRedactor.scrub("
            f"{frame.text!r}, {rules!r}): {compiled_output!r}"
        )


@given(frame=fold_obfuscated_frame_strategy())
@settings(max_examples=30, derandomize=True)
def test_fold_obfuscated_frames_are_masked_in_their_fold_mode(frame: Frame) -> None:
    assert frame.fold_mode is not None
    mode = frame.fold_mode
    raw = compiled_redactor(frame.rules).scrub(frame.text)
    assert frame.canary in raw, (
        f"obfuscated frame was already masked in the raw pass: {frame.text!r} -> {raw!r}"
    )
    for rules in frame.claiming:
        output = compiled_redactor(rules).scrub_folded(frame.text, mode=mode)
        assert frame.canary not in output, (
            f"canary survived scrub_folded({frame.text!r}, {rules!r}, {mode!r}): {output!r}"
        )
        rendered = tors.fold_with_offsets(output, mode=mode).text
        assert frame.canary not in rendered, (
            f"canary reappeared after folding {output!r} under {mode!r} for {frame.text!r}"
        )


@given(canary=canary_strategy(), mode_obfuscation=mode_obfuscation_strategy())
@settings(max_examples=20, derandomize=True)
def test_fold_obfuscated_secret_values_are_masked_in_their_fold_mode(
    canary: str,
    mode_obfuscation: tuple[FoldMode, Obfuscation],
) -> None:
    mode, obfuscation = mode_obfuscation
    secret = obfuscate(canary, obfuscation)
    text = f"Authorization: Bearer {secret}"
    for rules in AUTH_CLAIMING:
        output = compiled_redactor(rules).scrub_folded(text, mode=mode)
        assert secret not in output, (
            f"obfuscated secret survived scrub_folded({mode!r}, {rules!r}): "
            f"input {text!r}, output {output!r}"
        )
        rendered = tors.fold_with_offsets(output, mode=mode).text
        assert canary not in rendered, (
            f"folding output {output!r} under {mode!r} reconstructed {canary!r} "
            f"for {rules!r}: {rendered!r}"
        )


@pytest.mark.parametrize("mode", ALL_FOLD_MODES)
def test_every_fold_mode_recovers_zero_width_obfuscated_header(
    mode: FoldMode,
) -> None:
    canary = "zzzzz11111abcdef"
    header = obfuscate("Authorization", Obfuscation("between", "\u200b"))
    scheme = obfuscate("Bearer", Obfuscation("between", "\u200b"))
    text = f"{header}: {scheme} {canary}"
    redactor = compiled_redactor(selection("auth_headers"))
    raw = redactor.scrub(text)
    assert canary in raw, f"raw pass unexpectedly masked {raw!r}"
    output = redactor.scrub_folded(text, mode=mode)
    assert canary not in output, f"{mode!r} left the canary in {output!r}"


@given(
    frame=any_frame_strategy(),
    suffix=st.one_of(
        st.just(""),
        st.lists(st.sampled_from(MALFORMED_SUFFIX_CHARS), min_size=1, max_size=4).map("".join),
    ),
    space=pick(("", " ", "\t")),
)
@settings(max_examples=35, derandomize=True)
def test_malformed_suffixes_never_expose_a_recognized_canary(
    frame: Frame, suffix: str, space: str
) -> None:
    text = f"{frame.text}{space}{suffix}"
    for rules in frame.claiming:
        redactor = compiled_redactor(rules)
        if frame.fold_mode is not None:
            output = redactor.scrub_folded(text, mode=frame.fold_mode)
            assert frame.canary not in output, (
                f"suffix mutation exposed canary in scrub_folded({frame.fold_mode!r}) "
                f"under {rules!r}: input {text!r} output {output!r}"
            )
            continue
        log_output = tors.scrub_log_text(text, rules)
        assert frame.canary not in log_output, (
            f"suffix mutation exposed canary under {rules!r}: input {text!r} output {log_output!r}"
        )
        compiled_output = redactor.scrub(text)
        assert frame.canary not in compiled_output, (
            f"suffix mutation exposed canary in compiled scrub under {rules!r}: "
            f"input {text!r} output {compiled_output!r}"
        )


@given(
    text=st.one_of(
        any_frame_strategy().map(lambda frame: frame.text),
        arbitrary_text_strategy(),
    ),
    rules=st.sampled_from(ALL_SELECTIONS),
)
@settings(max_examples=35, derandomize=True)
def test_scrub_log_text_is_a_one_call_fixed_point(text: str, rules: RuleSelection) -> None:
    once = tors.scrub_log_text(text, rules)
    twice = tors.scrub_log_text(once, rules)
    assert once == twice, (
        f"scrub_log_text is not a one-call fixed point for {rules!r}:\n"
        f"input: {text!r}\nonce:  {once!r}\ntwice: {twice!r}"
    )


@given(frame=any_frame_strategy())
@settings(max_examples=30, derandomize=True)
def test_converged_raw_scrub_and_single_pass_literal_scrub_are_idempotent(
    frame: Frame,
) -> None:
    redactor = compiled_redactor(frame.rules, max_rounds=2)
    output = redactor.scrub(frame.text)
    again = redactor.scrub(output)
    assert output == again, (
        f"converged scrub is not idempotent for {frame.text!r}: {output!r} then {again!r}"
    )

    literal = tors.CompiledRedactor([Rule.literals("literal_canary", [frame.canary])])
    first = literal.scrub(frame.text)
    second = literal.scrub(first)
    assert first == second, (
        f"single-pass non-cascading scrub is not idempotent for {frame.text!r}: "
        f"{first!r} then {second!r}"
    )
    for mode in ALL_FOLD_MODES:
        folded = literal.scrub_folded(frame.text, mode=mode)
        folded_again = literal.scrub_folded(folded, mode=mode)
        assert folded == folded_again, (
            f"single-pass non-cascading scrub_folded({mode!r}) is not idempotent "
            f"for {frame.text!r}: {folded!r} then {folded_again!r}"
        )


@st.composite
def folded_case_strategy(draw: st.DrawFn) -> tuple[Frame, FoldMode]:
    if draw(st.booleans()):
        frame = draw(fold_obfuscated_frame_strategy())
        assert frame.fold_mode is not None
        return frame, frame.fold_mode
    return draw(plain_frame_strategy()), draw(st.sampled_from(ALL_FOLD_MODES))


@given(case=folded_case_strategy())
@settings(max_examples=25, derandomize=True)
def test_converged_folded_scrub_is_idempotent(case: tuple[Frame, FoldMode]) -> None:
    frame, mode = case
    redactor = compiled_redactor(frame.rules, max_rounds=2)
    output = redactor.scrub_folded(frame.text, mode=mode)
    again = redactor.scrub_folded(output, mode=mode)
    assert output == again, (
        f"converged scrub_folded({mode!r}) is not idempotent for {frame.text!r}: "
        f"{output!r} then {again!r}"
    )


@given(frame=plain_frame_strategy())
@settings(max_examples=30, derandomize=True)
def test_single_lane_one_round_is_stable_on_converged_claiming_frames(
    frame: Frame,
) -> None:
    assert len(frame.rules) == 1, frame.rules
    assert_claimed_one_round_stable(frame.text, frame.canary, f"log:{frame.rules[0]}")


@given(frame=plain_frame_strategy())
@settings(max_examples=30, derandomize=True)
def test_preset_one_round_is_stable_on_converged_claiming_frames(frame: Frame) -> None:
    exercised: list[str] = []
    for selection_name, rules in PRESET_SELECTIONS:
        if rules not in frame.claiming:
            continue
        assert_claimed_one_round_stable(frame.text, frame.canary, selection_name)
        exercised.append(selection_name)
    assert exercised, f"no preset claimed frame {frame.text!r}"


@pytest.mark.parametrize("lane", ALL_RULE_NAMES)
def test_deterministic_single_lane_one_round_stability_is_claiming(lane: str) -> None:
    text = DETERMINISTIC_ONE_ROUND_FRAMES[lane]
    assert_claimed_one_round_stable(text, DETERMINISTIC_CANARY, f"log:{lane}")


@pytest.mark.parametrize(
    ("selection_name", "text"),
    DETERMINISTIC_PRESET_ONE_ROUND_FRAMES,
    ids=[name for name, _text in DETERMINISTIC_PRESET_ONE_ROUND_FRAMES],
)
def test_deterministic_preset_one_round_stability_is_claiming(
    selection_name: str, text: str
) -> None:
    assert_claimed_one_round_stable(text, DETERMINISTIC_CANARY, selection_name)


def test_one_round_stability_rejects_a_surviving_canary() -> None:
    with pytest.raises(AssertionError, match="planted canary survived"):
        assert_claimed_one_round_stable(
            f"Authorization: Bearer {DETERMINISTIC_CANARY}",
            DETERMINISTIC_CANARY,
            "log:cookie_headers",
        )


def test_one_round_stability_rejects_a_mutating_second_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mutating = tors.CompiledRedactor([Rule.literals("mutate", ["***"], replace="MUTATED")])
    monkeypatch.setattr(scrub_support, "one_round_redactor", lambda selection: mutating)
    with pytest.raises(AssertionError, match="changed converged output"):
        assert_one_round_stable(
            f"Authorization: Bearer {DETERMINISTIC_CANARY}",
            "log:auth_headers",
        )


def cascade_redactor(max_rounds: int) -> tors.CompiledRedactor:
    return tors.CompiledRedactor(
        [
            Rule.literals("expand", ["XY"], stage=0, replace="abcdefghijkl"),
            Rule.literals("grow", ["G"], stage=1, replace="XY"),
        ],
        max_rounds=max_rounds,
    )


def test_default_one_pass_does_not_claim_cascade_convergence() -> None:
    single = cascade_redactor(1)
    assert single.scrub("G") == "XY"
    multi = cascade_redactor(2)
    converged = multi.scrub("G")
    assert converged == "abcdefghijkl"
    assert multi.scrub(converged) == converged


def test_non_converging_rounds_refuse_or_redact_fail_closed() -> None:
    doubler_rules = [{"kind": "literals", "name": "double", "literals": ["a"], "replace": "aa"}]
    throwing = tors.CompiledRedactor(doubler_rules, max_rounds=2)
    for call in (
        lambda: throwing.scrub("a"),
        lambda: throwing.scrub_folded("a", mode="minimal"),
        lambda: throwing.find_spans("a"),
        lambda: throwing.find_spans_folded("a", mode="minimal"),
        lambda: throwing.scrub_report("a"),
    ):
        with pytest.raises(ValueError) as refused:
            call()
        assert getattr(refused.value, "kind", None) == "round_limit_exceeded", call

    redacting = tors.CompiledRedactor(
        doubler_rules,
        max_rounds=2,
        on_limit_exceeded="redact",
        overflow_replacement="[overflow]",
    )
    assert redacting.scrub("a") == "[overflow]"
    assert redacting.scrub_folded("a", mode="minimal") == "[overflow]"
    for call in (
        lambda: redacting.find_spans("a"),
        lambda: redacting.find_spans_folded("a", mode="minimal"),
        lambda: redacting.scrub_report("a"),
    ):
        with pytest.raises(ValueError) as refused:
            call()
        assert getattr(refused.value, "kind", None) == "round_limit_exceeded", call


@given(
    frame=plain_frame_strategy(),
    extra=st.sampled_from(ALL_SELECTIONS),
)
@settings(max_examples=30, derandomize=True)
def test_adding_a_rule_never_reintroduces_a_scrubbed_canary(
    frame: Frame, extra: RuleSelection
) -> None:
    wider = union_selection(frame.rules, extra)
    base_log = tors.scrub_log_text(frame.text, frame.rules)
    base_compiled = compiled_redactor(frame.rules).scrub(frame.text)
    for broader in (wider, ALL_SELECTION):
        if frame.canary not in base_log:
            wider_log = tors.scrub_log_text(frame.text, broader)
            assert frame.canary not in wider_log, (
                f"adding a rule re-exposed canary: base {frame.rules!r}, "
                f"wider {broader!r}, input {frame.text!r}, output {wider_log!r}"
            )
        if frame.canary not in base_compiled:
            wider_compiled = compiled_redactor(broader).scrub(frame.text)
            assert frame.canary not in wider_compiled, (
                f"adding a rule re-exposed canary in compiled scrub: base "
                f"{frame.rules!r}, wider {broader!r}, input {frame.text!r}, "
                f"output {wider_compiled!r}"
            )


@given(frame=plain_frame_strategy())
@settings(max_examples=30, derandomize=True)
def test_enabling_a_fold_lane_never_reintroduces_a_scrubbed_canary(
    frame: Frame,
) -> None:
    redactor = compiled_redactor(frame.rules)
    raw = redactor.scrub(frame.text)
    if frame.canary not in raw:
        for mode in ALL_FOLD_MODES:
            folded = redactor.scrub_folded(frame.text, mode=mode)
            assert frame.canary not in folded, (
                f"fold lane {mode!r} re-exposed canary for {frame.text!r}: "
                f"raw {raw!r}, folded {folded!r}"
            )
    if redactor.contains(frame.text):
        for mode in ALL_FOLD_MODES:
            assert redactor.contains_folded(frame.text, mode=mode), (
                f"contains_folded({mode!r}) missed a raw match in {frame.text!r}"
            )


@given(text=arbitrary_text_strategy())
@settings(max_examples=25, derandomize=True)
def test_arbitrary_unicode_and_surrogates_scrub_totally(text: str) -> None:
    for rules in (
        EMPTY_SELECTION,
        DEFAULT_SELECTION,
        ALL_SELECTION,
        selection("auth_headers_strict"),
    ):
        output = tors.scrub_log_text(text, rules)
        assert_valid_utf8(output, f"scrub_log_text({rules!r})")

    redactor = compiled_redactor(ALL_SELECTION)
    raw = redactor.scrub(text)
    assert_valid_utf8(raw, "CompiledRedactor.scrub")
    for resolve_overlaps in (True, False):
        spans = redactor.find_spans(text, resolve_overlaps=resolve_overlaps)
        validate_spans(text, spans, require_non_overlap=False)
    for mode in ALL_FOLD_MODES:
        folded = redactor.scrub_folded(text, mode=mode)
        assert_valid_utf8(folded, f"CompiledRedactor.scrub_folded({mode!r})")
        resolved = redactor.find_spans_folded(text, mode=mode, resolve_overlaps=True)
        validate_spans(text, resolved, require_non_overlap=False)
        unresolved = redactor.find_spans_folded(text, mode=mode, resolve_overlaps=False)
        validate_spans(text, unresolved, require_non_overlap=False)
        assert isinstance(redactor.contains_folded(text, mode=mode), bool)


@given(text=surrogate_bearing_text_strategy())
@settings(max_examples=20, derandomize=True)
def test_surrogate_bearing_inputs_never_return_the_original_object(text: str) -> None:
    for rules in (EMPTY_SELECTION, DEFAULT_SELECTION, ALL_SELECTION):
        output = tors.scrub_log_text(text, rules)
        assert output is not text
        assert_valid_utf8(output, f"scrub_log_text({rules!r})")
    for selected in (EMPTY_SELECTION, ALL_SELECTION):
        redactor = compiled_redactor(selected)
        raw = redactor.scrub(text)
        assert raw is not text
        assert_valid_utf8(raw, f"CompiledRedactor({selected!r}).scrub")
        for mode in ALL_FOLD_MODES:
            folded = redactor.scrub_folded(text, mode=mode)
            assert folded is not text
            assert_valid_utf8(folded, f"CompiledRedactor({selected!r}).scrub_folded({mode!r})")


@st.composite
def surrogate_broken_canary_strategy(draw: st.DrawFn) -> tuple[str, str]:
    canary = draw(canary_strategy())
    surrogate = draw(_surrogate_strategy())
    placement = draw(st.sampled_from(("before", "after", "split")))
    if placement == "before":
        fragment = f"{surrogate}{canary}"
    elif placement == "after":
        fragment = f"{canary}{surrogate}"
    else:
        split_index = draw(st.integers(1, len(canary) - 1))
        fragment = f"{canary[:split_index]}{surrogate}{canary[split_index:]}"
    return canary, fragment


@given(
    case=surrogate_broken_canary_strategy(),
    mode=st.sampled_from(SURROGATE_NEUTRALIZING_FOLD_MODES),
)
@settings(max_examples=25, derandomize=True)
@example(case=("abcdefghijklmnop", "abcd\ud800efghijklmnop"), mode="renderless")
@example(case=("abcdefghijklmnop", "abcd\ud800efghijklmnop"), mode="nfkc_renderless")
@example(case=("abcdefghijklmnop", "abcd\ud800efghijklmnop"), mode="ascii_printable")
def test_surrogate_broken_canary_is_masked_by_neutralizing_fold_modes(
    case: tuple[str, str], mode: FoldMode
) -> None:
    canary, fragment = case
    text = f"Authorization: Bearer {fragment}"
    for rules in AUTH_CLAIMING:
        output = compiled_redactor(rules).scrub_folded(text, mode=mode)
        neutralized_output = output.replace("\ufffd", "")
        assert canary not in neutralized_output, (
            f"surrogate-neutralizing fold {mode!r} left canary exposed under "
            f"{rules!r}: input {text!r}, output {output!r}, "
            f"neutralized output {neutralized_output!r}"
        )
        assert_valid_utf8(output, f"scrub_folded({mode!r})")


@given(frame=plain_frame_strategy())
@settings(max_examples=35, derandomize=True)
def test_scrubbed_output_stays_within_replacement_and_growth_bounds(
    frame: Frame,
) -> None:
    input_bytes = len(frame.text.encode("utf-8"))
    log_output = tors.scrub_log_text(frame.text, frame.rules)
    assert len(log_output.encode("utf-8")) <= 3 * input_bytes, (
        f"scrub_log_text grew {frame.text!r} from {input_bytes} to "
        f"{len(log_output.encode('utf-8'))} bytes"
    )
    single_pass = compiled_redactor(frame.rules, max_rounds=1)
    first_round = single_pass.scrub(frame.text)
    first_bytes = len(first_round.encode("utf-8"))
    assert first_bytes <= 3 * input_bytes, (
        f"CompiledRedactor single pass grew {frame.text!r} from {input_bytes} "
        f"to {first_bytes} bytes"
    )
    multi_round = compiled_redactor(frame.rules, max_rounds=2)
    ceiling = max(input_bytes * 8, 64 * 1024, first_bytes * 2)
    multi_output = multi_round.scrub(frame.text)
    assert len(multi_output.encode("utf-8")) <= ceiling, (
        f"multi-round output {multi_output!r} exceeds growth ceiling "
        f"{ceiling} for {frame.text!r}"
    )
    for mode in ("minimal", "nfkc_invisible"):
        first_folded = single_pass.scrub_folded(frame.text, mode=mode)
        folded_ceiling = max(input_bytes * 8, 64 * 1024, len(first_folded.encode("utf-8")) * 2)
        folded_output = multi_round.scrub_folded(frame.text, mode=mode)
        assert len(folded_output.encode("utf-8")) <= folded_ceiling, (
            f"multi-round folded output {folded_output!r} exceeds growth "
            f"ceiling {folded_ceiling} for {frame.text!r}"
        )


@pytest.mark.parametrize(
    ("text", "rules"),
    [
        ("?pwd=a", selection("uri_query_creds")),
        ("Authorization: a", selection("auth_headers_strict")),
        ("x-api-key: a", selection("api_key_headers")),
        ("pwd=a", selection("libpq_conninfo_creds")),
    ],
    ids=["shared-query", "strict-auth", "api-key-header", "conninfo"],
)
def test_short_replacements_stay_within_the_replacement_growth_bound(
    text: str, rules: RuleSelection
) -> None:
    input_bytes = len(text.encode("utf-8"))
    log_output = tors.scrub_log_text(text, rules)
    assert len(log_output.encode("utf-8")) <= 3 * input_bytes, (
        f"scrub_log_text grew {text!r} to {log_output!r}"
    )
    assert "***" in log_output, f"{text!r} did not receive a replacement: {log_output!r}"
    compiled_output = compiled_redactor(rules).scrub(text)
    assert len(compiled_output.encode("utf-8")) <= 3 * input_bytes, (
        f"CompiledRedactor grew {text!r} to {compiled_output!r}"
    )
    assert "***" in compiled_output, f"{text!r} did not receive a replacement: {compiled_output!r}"


@given(
    frame=plain_frame_strategy(),
    prefix=st.sampled_from(("😀", "中", "é", "🔐")),
    suffix=st.sampled_from(("😀", "中", "é", "🔐")),
    mode=st.sampled_from(ALL_FOLD_MODES),
)
@settings(max_examples=30, derandomize=True)
def test_single_stage_one_round_span_reports_are_ordered_bounded_and_non_overlapping(
    frame: Frame,
    prefix: str,
    suffix: str,
    mode: FoldMode,
) -> None:
    text = f"{prefix}{frame.text}{suffix}"
    redactor = compiled_redactor(frame.rules)
    resolved = redactor.find_spans(text, resolve_overlaps=True)
    validate_spans(text, resolved, require_non_overlap=True)
    unresolved = redactor.find_spans(text, resolve_overlaps=False)
    validate_spans(text, unresolved, require_non_overlap=False)
    folded = redactor.find_spans_folded(text, mode=mode, resolve_overlaps=True)
    validate_spans(text, folded, require_non_overlap=True)
    unresolved_folded = redactor.find_spans_folded(text, mode=mode, resolve_overlaps=False)
    validate_spans(text, unresolved_folded, require_non_overlap=False)


@given(
    frame=plain_frame_strategy(),
    prefix=st.sampled_from(("😀", "中", "é", "🔐")),
    suffix=st.sampled_from(("😀", "中", "é", "🔐")),
)
@settings(max_examples=30, derandomize=True)
def test_single_stage_resolved_span_splice_and_report_agree_with_scrub(
    frame: Frame, prefix: str, suffix: str
) -> None:
    text = f"{prefix}{frame.text}{suffix}"
    redactor = compiled_redactor(frame.rules, max_rounds=1)
    spans = assert_span_splice(text, redactor)
    assert spans, f"claiming frame produced no resolved spans: {text!r}"
    assert frame.canary not in redactor.scrub(text), (
        f"claiming frame left its canary in place: {text!r}"
    )


def test_dropped_pg_detail_line_span_splice_and_report_agree_with_drop() -> None:
    text = f"ok\nDETAIL:  Key (id)=({DETERMINISTIC_CANARY}) exists.\nnext"
    redactor = one_round_redactor("pg_detail_lines")
    spans = assert_span_splice(text, redactor, replacement="")
    assert spans, "DETAIL line produced no resolved span"
    assert redactor.scrub(text) == "ok\n\nnext"


class CorruptedRedactor:
    """Delegates to a real redactor while corrupting one observed surface."""

    def __init__(
        self,
        inner: tors.CompiledRedactor,
        *,
        scrub: str | None = None,
        spans: list[RedactorSpan] | None = None,
        report: dict[str, object] | None = None,
    ) -> None:
        self._inner = inner
        self._scrub = scrub
        self._spans = spans
        self._report = report

    def find_spans(
        self, text: str, *, resolve_overlaps: bool = True
    ) -> list[RedactorSpan]:
        if self._spans is not None:
            return self._spans
        return self._inner.find_spans(text, resolve_overlaps=resolve_overlaps)

    def scrub(self, text: str) -> str:
        if self._scrub is not None:
            return self._scrub
        return self._inner.scrub(text)

    def scrub_report(self, text: str) -> dict[str, object]:
        if self._report is not None:
            return self._report
        return self._inner.scrub_report(text)


def test_span_splice_and_report_consistency_rejects_corrupted_data() -> None:
    text = f"Authorization: Bearer {DETERMINISTIC_CANARY}"
    redactor = compiled_redactor(selection("auth_headers"), max_rounds=1)
    spans = redactor.find_spans(text)
    scrubbed = redactor.scrub(text)
    report = redactor.scrub_report(text)
    assert_span_splice(text, redactor)

    with pytest.raises(AssertionError, match="splicing resolved spans"):
        assert_span_splice(
            text, CorruptedRedactor(redactor, scrub=f"{scrubbed}!")
        )
    with pytest.raises(AssertionError, match="splicing resolved spans"):
        assert_span_splice(text, CorruptedRedactor(redactor, spans=[]))
    shifted = [{**spans[0], "start": spans[0]["start"] + 1}, *spans[1:]]
    with pytest.raises(AssertionError, match="splicing resolved spans"):
        assert_span_splice(text, CorruptedRedactor(redactor, spans=shifted))
    with pytest.raises(AssertionError, match="scrub_report text"):
        assert_span_splice(
            text,
            CorruptedRedactor(redactor, report={**report, "text": f"{scrubbed}!"}),
        )
    with pytest.raises(AssertionError, match="scrub_report spans"):
        assert_span_splice(
            text,
            CorruptedRedactor(
                redactor, report={**report, "spans": spans[:-1]}
            ),
        )
    wrong_counts = {
        rule: count + 1 for rule, count in report["counts"].items()
    }
    with pytest.raises(AssertionError, match="scrub_report counts"):
        assert_span_splice(
            text,
            CorruptedRedactor(redactor, report={**report, "counts": wrong_counts}),
        )


def test_span_offsets_are_codepoint_indices_for_non_overlapping_spans() -> None:
    text = "😀é TOKEN and TOKEN"
    redactor = tors.CompiledRedactor([Rule.literals("marker", ["TOKEN"])])
    spans = redactor.find_spans(text, resolve_overlaps=True)
    assert [(span["start"], span["end"]) for span in spans] == [(3, 8), (13, 18)], spans
    for span in spans:
        assert text[span["start"] : span["end"]] == "TOKEN", span
    validate_spans(text, spans, require_non_overlap=True)


def test_multi_round_span_reports_keep_equal_start_overlaps() -> None:
    redactor = tors.CompiledRedactor(
        [
            Rule.literals("expand", ["XY"], stage=0, replace="abcdefghijkl"),
            Rule.literals("grow", ["G"], stage=1, replace="XY"),
        ],
        max_rounds=2,
    )
    spans = redactor.find_spans("G", resolve_overlaps=True)
    validate_spans("G", spans, require_non_overlap=False)
    assert [(span["start"], span["end"], span["rule"]) for span in spans] == [
        (0, 1, "grow"),
        (0, 1, "expand"),
    ]
    assert spans[1]["start"] < spans[0]["end"], "equal-start spans overlap"
    folded = redactor.find_spans_folded("G", mode="minimal", resolve_overlaps=True)
    validate_spans("G", folded, require_non_overlap=False)
    assert len(folded) == 2


def test_cross_stage_spans_can_overlap_and_remain_globally_ordered() -> None:
    text = "ab TOKEN cd"
    redactor = tors.CompiledRedactor(
        [
            Rule.literals("inner", ["TOKEN"], stage=0, replace="X"),
            Rule.literals("outer", ["ab X cd"], stage=1),
        ]
    )
    assert redactor.scrub(text) == "***"
    spans = redactor.find_spans(text, resolve_overlaps=True)
    validate_spans(text, spans, require_non_overlap=False)
    names = {span["rule"] for span in spans}
    assert {"inner", "outer"} <= names, spans
    assert any(
        previous["end"] > following["start"]
        for previous, following in zip(spans, spans[1:], strict=False)
    ), f"expected a cross-stage overlap: {spans}"


@given(lines=st.lists(single_line_strategy(), min_size=1, max_size=4))
@settings(max_examples=30, derandomize=True)
def test_line_local_scrubbing_is_line_independent(lines: list[str]) -> None:
    joined = "\n".join(lines)
    redactor = compiled_redactor(LINE_INDEPENDENT_RULES)
    whole = tors.scrub_log_text(joined, LINE_INDEPENDENT_RULES)
    per_line = "\n".join(tors.scrub_log_text(line, LINE_INDEPENDENT_RULES) for line in lines)
    assert whole == per_line, (
        f"scrub_log_text is not line independent:\nlines: {lines!r}\n"
        f"whole: {whole!r}\nper-line: {per_line!r}"
    )
    whole_compiled = redactor.scrub(joined)
    per_line_compiled = "\n".join(redactor.scrub(line) for line in lines)
    assert whole_compiled == per_line_compiled, (
        f"CompiledRedactor.scrub is not line independent:\nlines: {lines!r}\n"
        f"whole: {whole_compiled!r}\nper-line: {per_line_compiled!r}"
    )
    for mode in LINE_PRESERVING_FOLD_MODES:
        whole_folded = redactor.scrub_folded(joined, mode=mode)
        per_line_folded = "\n".join(redactor.scrub_folded(line, mode=mode) for line in lines)
        assert whole_folded == per_line_folded, (
            f"CompiledRedactor.scrub_folded({mode!r}) is not line independent:\n"
            f"lines: {lines!r}\nwhole: {whole_folded!r}\n"
            f"per-line: {per_line_folded!r}"
        )


@given(fragments=st.lists(benign_fragment_strategy(), min_size=1, max_size=5))
@settings(max_examples=30, derandomize=True)
def test_benign_records_survive_intact(fragments: list[str]) -> None:
    text = " ".join(fragments)
    for rules in BENIGN_RULES:
        log_output = tors.scrub_log_text(text, rules)
        assert log_output == text, (
            f"benign record changed under scrub_log_text {rules!r}: {text!r} -> {log_output!r}"
        )
        compiled_output = compiled_redactor(rules).scrub(text)
        assert compiled_output == text, (
            f"benign record changed under CompiledRedactor {rules!r}: "
            f"{text!r} -> {compiled_output!r}"
        )
