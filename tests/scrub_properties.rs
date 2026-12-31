#![cfg(all(feature = "redaction", feature = "fold"))]
//! Model-free redaction properties over the public Rust surface.
//!
//! The generators build inputs from independent domain frame templates
//! (headers, JSON/repr wrappers, URI query frames, conninfo records, cookies,
//! OAuth frames, serialized header arrays/quoted lists, and fold-obfuscated
//! headers) rather than mirroring scanner branches. The properties assert
//! observable contracts only: generated canaries never survive a claiming
//! selection, malformed suffixes stay fail-closed, one-call / converged scans
//! are fixed points, converged output stays stable under a single-round public
//! lane or preset pass, adding a rule or fold lane never re-exposes a canary,
//! line-local frames scrub line by line, benign records survive, arbitrary
//! Unicode and printability masks terminate with valid UTF-8, output growth
//! stays bounded, span reports keep ordered in-bounds UTF-16-valid geometry,
//! and resolved spans splice to the scrubbed text with an agreeing
//! scrub_report.
//!
//! Fixed seed, bounded cases, and disabled failure persistence keep the target
//! deterministic and free of untracked regression files in the PR lane.

use std::borrow::Cow;
use std::collections::BTreeMap;

use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngSeed, TestCaseError};
use tors::fold_impl::{self, Mode, PrintabilityMask, StripMode};
use tors::redactor_impl::{
    Boundary, BuiltinRule, CompiledRedactor, CompiledRedactorOptions, LimitPolicy,
    RedactorErrorKind, Replace, Report, RuleSpec, RuleSpecKind, SpanInfo,
};
use tors::scrub_impl::{LOG_RULES_ALL_NAMES, LogRule, RuleSet, scrub_log_text};

const PROPERTY_CASES: u32 = 40;

fn property_config() -> ProptestConfig {
    ProptestConfig {
        cases: PROPERTY_CASES,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5eed_5c4b_0000_0001),
        ..ProptestConfig::default()
    }
}

static AUTH_HEADER_NAMES: &[&str] = &[
    "Authorization",
    "authorization",
    "Proxy-Authorization",
    "proxy-authorization",
    "proxy_authorization",
];
static KNOWN_SCHEMES: &[&str] = &["Bearer", "bearer", "Token", "token", "Basic", "basic"];
static UNKNOWN_SCHEMES: &[&str] = &[
    "CustomScheme",
    "OpaqueScheme",
    "MysteryScheme",
    "UnknownScheme",
];
static API_KEY_HEADER_NAMES: &[&str] = &[
    "x-api-key",
    "x_api_key",
    "api-key",
    "api_key",
    "x-goog-api-key",
    "x_goog_api_key",
];
static HEADER_SEPARATORS: &[&str] = &[": ", ":", " = ", "="];
static LOG_PREFIXES: &[&str] = &["", "log: ", "upstream 401: ", "[warn] "];
static SHARED_QUERY_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "sslpassword",
    "aws_secret_access_key",
];
static EXTENDED_QUERY_KEYS: &[&str] = &[
    "token",
    "api_key",
    "secret",
    "access_token",
    "refresh_token",
    "client_secret",
    "sig",
    "key",
    "auth",
];
static CONNINFO_KEYS: &[&str] = &[
    "password",
    "Password",
    "passwd",
    "pwd",
    "passphrase",
    "sslpassword",
    "aws_secret_access_key",
    "AWS_SECRET_ACCESS_KEY",
];
static COOKIE_HEADERS: &[&str] = &["Cookie", "cookie", "Set-Cookie", "set-cookie"];
static COOKIE_NAMES: &[&str] = &["sid", "session", "theme", "auth", "prefs"];
static OAUTH_KEYS: &[&str] = &[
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
];

#[derive(Clone, Debug)]
struct Frame {
    text: String,
    canary: String,
    rules: RuleSet,
    claiming: Vec<RuleSet>,
    fold_mode: Option<Mode>,
}

fn frame(
    text: String,
    canary: String,
    rules: RuleSet,
    extra_claiming: &[RuleSet],
    fold_mode: Option<Mode>,
) -> Frame {
    let mut claiming = vec![rules];
    for &extra in extra_claiming {
        if !claiming.contains(&extra) {
            claiming.push(extra);
        }
    }
    Frame {
        text,
        canary,
        rules,
        claiming,
        fold_mode,
    }
}

fn builtin_spec(rules: RuleSet) -> RuleSpec {
    RuleSpec {
        name: "log_rules".to_owned(),
        label: None,
        priority: 0,
        stage: 0,
        validator: None,
        allow_prefixes: Vec::new(),
        allow_exact: Vec::new(),
        allow_case_insensitive: false,
        replace: None,
        kind: RuleSpecKind::Builtin {
            builtin: BuiltinRule::LogPreset(rules),
        },
    }
}

fn compiled(rules: RuleSet) -> CompiledRedactor {
    CompiledRedactor::compile(vec![builtin_spec(rules)], None, None)
        .expect("a built-in log selection compiles")
}

fn redactor_options(max_rounds: usize, limit_policy: LimitPolicy) -> CompiledRedactorOptions {
    let mut options = CompiledRedactorOptions::default();
    options.max_rounds = max_rounds;
    options.limit_policy = limit_policy;
    options
}

fn literal_rule(name: &str, stage: u8, literal: &str, replace: Option<Replace>) -> RuleSpec {
    RuleSpec {
        name: name.to_owned(),
        label: None,
        priority: 0,
        stage,
        validator: None,
        allow_prefixes: Vec::new(),
        allow_exact: Vec::new(),
        allow_case_insensitive: false,
        replace,
        kind: RuleSpecKind::Literals {
            literals: vec![literal.to_owned()],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    }
}

fn canary_strategy() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9]{15,23}"
}

fn pick(values: &'static [&'static str]) -> impl Strategy<Value = &'static str> {
    prop::sample::select(values)
}

fn header_frame_strategy() -> impl Strategy<Value = Frame> {
    let known_scheme = (
        canary_strategy(),
        pick(LOG_PREFIXES),
        pick(AUTH_HEADER_NAMES),
        pick(HEADER_SEPARATORS),
        pick(KNOWN_SCHEMES),
        pick(&[" ", "  "]),
    )
        .prop_map(|(canary, prefix, header, sep, scheme, ws)| {
            let text = format!("{prefix}{header}{sep}{scheme}{ws}{canary}");
            frame(
                text,
                canary,
                RuleSet::AUTH_HEADERS,
                &[
                    RuleSet::AUTH_HEADERS_EXTENDED,
                    RuleSet::AUTH_HEADERS_STRICT,
                    RuleSet::DEFAULT,
                    RuleSet::ALL,
                ],
                None,
            )
        });
    let unknown_scheme = (
        canary_strategy(),
        pick(LOG_PREFIXES),
        pick(AUTH_HEADER_NAMES),
        pick(HEADER_SEPARATORS),
        pick(UNKNOWN_SCHEMES),
        pick(&[" ", "  "]),
    )
        .prop_map(|(canary, prefix, header, sep, scheme, ws)| {
            let text = format!("{prefix}{header}{sep}{scheme}{ws}{canary}");
            frame(
                text,
                canary,
                RuleSet::AUTH_HEADERS_STRICT,
                &[RuleSet::ALL],
                None,
            )
        });
    let scheme_less = (
        canary_strategy(),
        pick(LOG_PREFIXES),
        pick(AUTH_HEADER_NAMES),
        pick(HEADER_SEPARATORS),
    )
        .prop_map(|(canary, prefix, header, sep)| {
            let text = format!("{prefix}{header}{sep}{canary}");
            frame(
                text,
                canary,
                RuleSet::AUTH_HEADERS_STRICT,
                &[RuleSet::ALL],
                None,
            )
        });
    let api_key_header = (
        canary_strategy(),
        pick(LOG_PREFIXES),
        pick(API_KEY_HEADER_NAMES),
        pick(HEADER_SEPARATORS),
    )
        .prop_map(|(canary, prefix, header, sep)| {
            let text = format!("{prefix}{header}{sep}{canary}");
            frame(
                text,
                canary,
                RuleSet::API_KEY_HEADERS,
                &[RuleSet::ALL],
                None,
            )
        });
    prop_oneof![known_scheme, unknown_scheme, scheme_less, api_key_header]
}

fn wrapped_frame_strategy() -> impl Strategy<Value = Frame> {
    let known_json = canary_strategy().prop_map(|canary| {
        let text = format!("{{\"authorization\": \"Bearer {canary}\"}}");
        frame(
            text,
            canary,
            RuleSet::AUTH_HEADERS,
            &[
                RuleSet::AUTH_HEADERS_EXTENDED,
                RuleSet::AUTH_HEADERS_STRICT,
                RuleSet::DEFAULT,
                RuleSet::ALL,
            ],
            None,
        )
    });
    let unknown_json = canary_strategy().prop_map(|canary| {
        let text = format!("{{\"Authorization\": \"CustomScheme {canary}\"}}");
        frame(
            text,
            canary,
            RuleSet::AUTH_HEADERS_STRICT,
            &[RuleSet::ALL],
            None,
        )
    });
    let api_key_json = canary_strategy().prop_map(|canary| {
        let text = format!("{{\"x-api-key\": \"{canary}\"}}");
        frame(
            text,
            canary,
            RuleSet::API_KEY_HEADERS,
            &[RuleSet::ALL],
            None,
        )
    });
    let cookie_json = canary_strategy().prop_map(|canary| {
        let text = format!("{{\"Cookie\": \"sid={canary}; Path=/\"}}");
        frame(
            text,
            canary,
            RuleSet::COOKIE_HEADERS,
            &[RuleSet::DEFAULT, RuleSet::ALL],
            None,
        )
    });
    let repr_auth = (canary_strategy(), pick(&["Authorization", "authorization"])).prop_map(
        |(canary, header)| {
            let text = format!("{{'{header}': 'Bearer {canary}'}}");
            frame(
                text,
                canary,
                RuleSet::AUTH_HEADERS,
                &[
                    RuleSet::AUTH_HEADERS_EXTENDED,
                    RuleSet::AUTH_HEADERS_STRICT,
                    RuleSet::DEFAULT,
                    RuleSet::ALL,
                ],
                None,
            )
        },
    );
    let repr_cookie = canary_strategy().prop_map(|canary| {
        let text = format!("{{'Cookie': 'session={canary}'}}");
        frame(
            text,
            canary,
            RuleSet::COOKIE_HEADERS,
            &[RuleSet::DEFAULT, RuleSet::ALL],
            None,
        )
    });
    let embedded_header =
        (canary_strategy(), pick(&["Bearer ", "Token ", "Basic "])).prop_map(|(canary, scheme)| {
            let text =
                format!("{{\"msg\": \"Authorization: {scheme}{canary}\", \"level\": \"INFO\"}}");
            frame(
                text,
                canary,
                RuleSet::AUTH_HEADERS,
                &[
                    RuleSet::AUTH_HEADERS_EXTENDED,
                    RuleSet::AUTH_HEADERS_STRICT,
                    RuleSet::DEFAULT,
                    RuleSet::ALL,
                ],
                None,
            )
        });
    let embedded_cookie = canary_strategy().prop_map(|canary| {
        let text =
            format!("{{\"msg\": \"request had Cookie: sid={canary}\", \"level\": \"INFO\"}}");
        frame(
            text,
            canary,
            RuleSet::COOKIE_HEADERS,
            &[RuleSet::DEFAULT, RuleSet::ALL],
            None,
        )
    });
    let escaped_repr = canary_strategy().prop_map(|canary| {
        let text = format!("'{{\\\"authorization\\\": \\\"Bearer {canary}\\\"}}'");
        frame(
            text,
            canary,
            RuleSet::AUTH_HEADERS,
            &[
                RuleSet::AUTH_HEADERS_EXTENDED,
                RuleSet::AUTH_HEADERS_STRICT,
                RuleSet::DEFAULT,
                RuleSet::ALL,
            ],
            None,
        )
    });
    prop_oneof![
        known_json,
        unknown_json,
        api_key_json,
        cookie_json,
        repr_auth,
        repr_cookie,
        embedded_header,
        embedded_cookie,
        escaped_repr
    ]
}

fn query_frame_strategy() -> impl Strategy<Value = Frame> {
    let shared_param = (
        canary_strategy(),
        pick(SHARED_QUERY_KEYS),
        pick(&[
            "GET /v1/x?{name}={canary}&next=1",
            "GET https://api.example/v1?page=2&{name}={canary}&next=1",
            "https://api.example/v1?{name}={canary}",
        ]),
    )
        .prop_map(|(canary, name, template)| {
            let text = template
                .replace("{name}", name)
                .replace("{canary}", &canary);
            frame(
                text,
                canary,
                RuleSet::URI_QUERY_CREDS,
                &[
                    RuleSet::URI_QUERY_CREDS_EXTENDED,
                    RuleSet::DEFAULT,
                    RuleSet::ALL,
                ],
                None,
            )
        });
    let extended_param = (
        canary_strategy(),
        pick(EXTENDED_QUERY_KEYS),
        pick(&[
            "GET /v1/x?{name}={canary}&next=1",
            "GET https://api.example/v1?page=2&{name}={canary}&next=1",
            "https://api.example/v1?{name}={canary}",
        ]),
    )
        .prop_map(|(canary, name, template)| {
            let text = template
                .replace("{name}", name)
                .replace("{canary}", &canary);
            frame(
                text,
                canary,
                RuleSet::URI_QUERY_CREDS_EXTENDED,
                &[RuleSet::DEFAULT, RuleSet::ALL],
                None,
            )
        });
    let auth_query_shape = (
        canary_strategy(),
        pick(&[
            "Authorization",
            "Proxy-Authorization",
            "proxy_authorization",
        ]),
        pick(&[
            "X-Api-Key=k1&{header}=CustomScheme {canary}",
            "GET /v1/x?api_key=k1&{header}=CustomScheme {canary} HTTP/1.1",
            "upstream 401: X-Api-Key=k1&{header}=;Custom {canary}",
            "GET /v1/x?{header}=OpaqueScheme {canary}&next=1",
        ]),
    )
        .prop_map(|(canary, header, template)| {
            let text = template
                .replace("{header}", header)
                .replace("{canary}", &canary);
            frame(
                text,
                canary,
                RuleSet::AUTH_HEADERS_STRICT,
                &[RuleSet::ALL],
                None,
            )
        });
    prop_oneof![shared_param, extended_param, auth_query_shape]
}

fn conninfo_frame_strategy() -> impl Strategy<Value = Frame> {
    (
        canary_strategy(),
        pick(CONNINFO_KEYS),
        pick(&[
            "{key}={canary}",
            "{key}='{canary}'",
            "{key}=\"{canary}\"",
            "host=db user=app {key} = '{canary}' dbname=prod",
            "host=db {key}={canary} user=app",
        ]),
    )
        .prop_map(|(canary, key, template)| {
            let text = template.replace("{key}", key).replace("{canary}", &canary);
            frame(
                text,
                canary,
                RuleSet::LIBPQ_CONNINFO_CREDS,
                &[RuleSet::DEFAULT, RuleSet::ALL],
                None,
            )
        })
}

fn cookie_frame_strategy() -> impl Strategy<Value = Frame> {
    (
        canary_strategy(),
        pick(COOKIE_HEADERS),
        pick(COOKIE_NAMES),
        pick(LOG_PREFIXES),
        pick(&[
            "{header}: {name}={canary}",
            "{header}: theme=dark; {name}={canary}",
            "{header}: {name}=\"{canary}\"; Path=/; HttpOnly",
            "{header}: prefs=\"v1\", {name}={canary}",
        ]),
    )
        .prop_map(|(canary, header, name, prefix, template)| {
            let text = template
                .replace("{header}", header)
                .replace("{name}", name)
                .replace("{canary}", &canary);
            let text = format!("{prefix}{text}");
            frame(
                text,
                canary,
                RuleSet::COOKIE_HEADERS,
                &[RuleSet::DEFAULT, RuleSet::ALL],
                None,
            )
        })
}

fn oauth_frame_strategy() -> impl Strategy<Value = Frame> {
    (
        canary_strategy(),
        pick(OAUTH_KEYS),
        pick(&[
            "{key}={canary}",
            "?{key}={canary}&next=1",
            "{key}: {canary}",
            "{key}=\"{canary}\"",
            "{key}='{canary}'",
            "{{\"{key}\": \"{canary}\"}}",
        ]),
    )
        .prop_map(|(canary, key, template)| {
            let text = template.replace("{key}", key).replace("{canary}", &canary);
            frame(
                text,
                canary,
                RuleSet::OAUTH_TOKENS,
                &[RuleSet::DEFAULT, RuleSet::ALL],
                None,
            )
        })
}

fn serialized_frame_strategy() -> impl Strategy<Value = Frame> {
    let api_key_array = canary_strategy().prop_map(|canary| {
        let text = format!("{{\"x-api-key\": [\"{canary}\", \"{canary}\"], \"user\": \"ada\"}}");
        frame(
            text,
            canary,
            RuleSet::API_KEY_HEADERS,
            &[RuleSet::ALL],
            None,
        )
    });
    let repr_api_key_array = canary_strategy().prop_map(|canary| {
        let text = format!("{{'x-api-key': ['{canary}'], 'user': 'ada'}}");
        frame(
            text,
            canary,
            RuleSet::API_KEY_HEADERS,
            &[RuleSet::ALL],
            None,
        )
    });
    let auth_array_known = canary_strategy().prop_map(|canary| {
        let text = format!("{{\"authorization\": [\"Bearer {canary}\"], \"user\": \"ada\"}}");
        frame(
            text,
            canary,
            RuleSet::AUTH_HEADERS,
            &[
                RuleSet::AUTH_HEADERS_EXTENDED,
                RuleSet::AUTH_HEADERS_STRICT,
                RuleSet::DEFAULT,
                RuleSet::ALL,
            ],
            None,
        )
    });
    let auth_array_mixed = canary_strategy().prop_map(|canary| {
        let text =
            format!("{{\"authorization\": [\"Bearer {canary}\", \"CustomScheme {canary}\"]}}");
        frame(
            text,
            canary,
            RuleSet::AUTH_HEADERS_STRICT,
            &[RuleSet::ALL],
            None,
        )
    });
    let cookie_array = (
        canary_strategy(),
        pick(&[
            "{{\"set-cookie\": [\"session={canary}; Path=/\"], \"user\": \"ada\"}}",
            "{{\"cookie\": [\"session={canary}\"], \"user\": \"ada\"}}",
        ]),
    )
        .prop_map(|(canary, template)| {
            let text = template.replace("{canary}", &canary);
            frame(
                text,
                canary,
                RuleSet::COOKIE_HEADERS,
                &[RuleSet::DEFAULT, RuleSet::ALL],
                None,
            )
        });
    let pretty_array = canary_strategy().prop_map(|canary| {
        let text = format!("{{\n  \"x-api-key\": [\n    \"{canary}\"\n  ]\n}}");
        frame(
            text,
            canary,
            RuleSet::API_KEY_HEADERS,
            &[RuleSet::ALL],
            None,
        )
    });
    let quoted_api_key_list = canary_strategy().prop_map(|canary| {
        let text = format!("x-api-key: \"k1\", \"{canary}\"");
        frame(
            text,
            canary,
            RuleSet::API_KEY_HEADERS,
            &[RuleSet::ALL],
            None,
        )
    });
    let quoted_cookie_list = canary_strategy().prop_map(|canary| {
        let text = format!("Cookie: theme=\"dark\", session={canary}");
        frame(
            text,
            canary,
            RuleSet::COOKIE_HEADERS,
            &[RuleSet::DEFAULT, RuleSet::ALL],
            None,
        )
    });
    let quoted_auth_list = canary_strategy().prop_map(|canary| {
        let text = format!("Authorization: CustomScheme k1, \"{canary}\"");
        frame(
            text,
            canary,
            RuleSet::AUTH_HEADERS_STRICT,
            &[RuleSet::ALL],
            None,
        )
    });
    prop_oneof![
        api_key_array,
        repr_api_key_array,
        auth_array_known,
        auth_array_mixed,
        cookie_array,
        pretty_array,
        quoted_api_key_list,
        quoted_cookie_list,
        quoted_auth_list,
    ]
}

#[derive(Clone, Copy, Debug)]
enum Obfuscation {
    Between(char),
    Fullwidth,
}

fn obfuscate(target: &str, obfuscation: Obfuscation) -> String {
    match obfuscation {
        Obfuscation::Between(mark) => {
            let mut out = String::new();
            for (index, c) in target.chars().enumerate() {
                if index > 0 {
                    out.push(mark);
                }
                out.push(c);
            }
            out
        }
        Obfuscation::Fullwidth => target
            .chars()
            .map(|c| {
                if matches!(c, '!'..='~') {
                    char::from_u32(c as u32 + 0xFEE0).expect("fullwidth ASCII is a scalar")
                } else {
                    c
                }
            })
            .collect(),
    }
}

static MINIMAL_MARKS: &[char] = &[
    '\u{00AD}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{200E}', '\u{200F}', '\u{2060}', '\u{FEFF}',
];
static DEFAULT_IGNORABLE_MARKS: &[char] = &[
    '\u{034F}',
    '\u{061C}',
    '\u{180B}',
    '\u{2063}',
    '\u{3164}',
    '\u{FE0F}',
    '\u{E0100}',
];
static RENDERLESS_MARKS: &[char] = &[
    '\n', '\r', '\t', '\u{0000}', '\u{0007}', '\u{00A0}', '\u{200B}', '\u{2800}',
];
static NFKC_RENDERLESS_MARKS: &[char] = &[
    '\n', '\r', '\t', '\u{0000}', '\u{0007}', '\u{00A0}', '\u{200B}', '\u{FFFD}', '\u{2800}',
    '\u{034F}',
];
static NON_ASCII_MARKS: &[char] = &['é', '中', '😀', '\u{00A0}', '\u{200B}'];
static MALFORMED_SUFFIX_CHARS: &[char] = &['"', '\'', '\\', '&', ';', ',', ')', ']', '}', '>'];

fn between_marks(marks: &'static [char]) -> impl Strategy<Value = Obfuscation> {
    prop::sample::select(marks).prop_map(Obfuscation::Between)
}

fn mode_obfuscation_strategy() -> impl Strategy<Value = (Mode, Obfuscation)> {
    prop_oneof![
        between_marks(MINIMAL_MARKS).prop_map(|o| (Mode::NfkcInvisible, o)),
        Just(Obfuscation::Fullwidth).prop_map(|o| (Mode::NfkcInvisible, o)),
        between_marks(DEFAULT_IGNORABLE_MARKS).prop_map(|o| (Mode::NfkcDefaultIgnorable, o)),
        Just(Obfuscation::Fullwidth).prop_map(|o| (Mode::NfkcDefaultIgnorable, o)),
        between_marks(NFKC_RENDERLESS_MARKS).prop_map(|o| (Mode::NfkcRenderless, o)),
        Just(Obfuscation::Fullwidth).prop_map(|o| (Mode::NfkcRenderless, o)),
        between_marks(MINIMAL_MARKS).prop_map(|o| (Mode::Strip(StripMode::Minimal), o)),
        between_marks(DEFAULT_IGNORABLE_MARKS)
            .prop_map(|o| (Mode::Strip(StripMode::DefaultIgnorable), o)),
        between_marks(RENDERLESS_MARKS).prop_map(|o| (Mode::Strip(StripMode::Renderless), o)),
        between_marks(NON_ASCII_MARKS).prop_map(|o| (Mode::AsciiPrintable, o)),
    ]
}

fn fold_obfuscated_frame_strategy() -> impl Strategy<Value = Frame> {
    let auth_target = (canary_strategy(), mode_obfuscation_strategy()).prop_map(
        |(canary, (mode, obfuscation))| {
            let header = obfuscate("Authorization", obfuscation);
            let scheme = obfuscate("Bearer", obfuscation);
            let text = format!("{header}: {scheme} {canary}");
            frame(
                text,
                canary,
                RuleSet::AUTH_HEADERS,
                &[
                    RuleSet::AUTH_HEADERS_EXTENDED,
                    RuleSet::AUTH_HEADERS_STRICT,
                    RuleSet::DEFAULT,
                    RuleSet::ALL,
                ],
                Some(mode),
            )
        },
    );
    let api_key_target = (canary_strategy(), mode_obfuscation_strategy()).prop_map(
        |(canary, (mode, obfuscation))| {
            let header = obfuscate("X-Api-Key", obfuscation);
            let text = format!("{header}: {canary}");
            frame(
                text,
                canary,
                RuleSet::API_KEY_HEADERS,
                &[RuleSet::ALL],
                Some(mode),
            )
        },
    );
    prop_oneof![auth_target, api_key_target]
}

fn plain_frame_strategy() -> impl Strategy<Value = Frame> {
    prop_oneof![
        header_frame_strategy(),
        wrapped_frame_strategy(),
        query_frame_strategy(),
        conninfo_frame_strategy(),
        cookie_frame_strategy(),
        oauth_frame_strategy(),
        serialized_frame_strategy(),
    ]
}

fn any_frame_strategy() -> impl Strategy<Value = Frame> {
    prop_oneof![plain_frame_strategy(), fold_obfuscated_frame_strategy()]
}

fn all_modes() -> Vec<Mode> {
    fold_impl::MODE_NAMES
        .iter()
        .map(|name| Mode::from_name(name).expect("published fold mode name parses"))
        .collect()
}

fn all_rule_selections() -> Vec<RuleSet> {
    let mut sets = vec![RuleSet::EMPTY, RuleSet::DEFAULT, RuleSet::ALL];
    for name in LOG_RULES_ALL_NAMES {
        sets.push(RuleSet::from_name(name).expect("published log rule name parses"));
    }
    sets
}

fn validate_spans(text: &str, spans: &[SpanInfo], require_non_overlap: bool) -> Result<(), String> {
    let char_count = text.chars().count();
    let mut byte_offsets: Vec<usize> = text.char_indices().map(|(offset, _)| offset).collect();
    byte_offsets.push(text.len());
    let mut utf16_offsets = Vec::with_capacity(char_count + 1);
    let mut units = 0usize;
    utf16_offsets.push(0);
    for c in text.chars() {
        units += c.len_utf16();
        utf16_offsets.push(units);
    }
    let utf16_units: Vec<u16> = text.encode_utf16().collect();
    if utf16_units.len() != units {
        return Err(format!("UTF-16 unit accounting drifted for {text:?}"));
    }
    for span in spans {
        if span.start > span.end || span.end > char_count {
            return Err(format!(
                "span {:?} out of bounds for {char_count} chars in {text:?}",
                (span.start, span.end)
            ));
        }
        let byte_start = byte_offsets[span.start];
        let byte_end = byte_offsets[span.end];
        if !text.is_char_boundary(byte_start) || !text.is_char_boundary(byte_end) {
            return Err(format!(
                "span {:?} is not on scalar boundaries in {text:?}",
                (span.start, span.end)
            ));
        }
        let utf16_start = utf16_offsets[span.start];
        let utf16_end = utf16_offsets[span.end];
        if utf16_start > utf16_end || utf16_end > utf16_units.len() {
            return Err(format!(
                "span {:?} UTF-16 range {utf16_start}..{utf16_end} out of bounds for {text:?}",
                (span.start, span.end)
            ));
        }
        if String::from_utf16(&utf16_units[utf16_start..utf16_end]).is_err() {
            return Err(format!(
                "span {:?} UTF-16 slice is not valid for {text:?}",
                (span.start, span.end)
            ));
        }
    }
    for pair in spans.windows(2) {
        if pair[0].start > pair[1].start {
            return Err(format!(
                "span starts are not nondecreasing: {:?} then {:?} in {text:?}",
                (pair[0].start, pair[0].end, &pair[0].rule),
                (pair[1].start, pair[1].end, &pair[1].rule),
            ));
        }
        if require_non_overlap && pair[0].end > pair[1].start {
            return Err(format!(
                "spans overlap within one stage: {:?} then {:?} in {text:?}",
                (pair[0].start, pair[0].end, &pair[0].rule),
                (pair[1].start, pair[1].end, &pair[1].rule),
            ));
        }
    }
    Ok(())
}

fn single_lane_of(rules: RuleSet) -> (LogRule, &'static str) {
    let mut matching = LOG_RULES_ALL_NAMES
        .iter()
        .copied()
        .filter(|name| RuleSet::from_name(name) == Some(rules));
    let name = matching.next().expect("frame rules name one log lane");
    assert!(
        matching.next().is_none(),
        "expected exactly one log lane for {rules:?}"
    );
    let log_rule = LogRule::from_name(name).expect("published log lane name parses");
    (log_rule, name)
}

fn one_round_redactor(builtin: BuiltinRule) -> CompiledRedactor {
    let replace = if matches!(builtin, BuiltinRule::Log(LogRule::PgDetailLines)) {
        Replace::Drop
    } else {
        Replace::Literal("***".to_owned())
    };
    let spec = RuleSpec {
        name: "one_round".to_owned(),
        label: None,
        priority: 0,
        stage: 0,
        validator: None,
        allow_prefixes: Vec::new(),
        allow_exact: Vec::new(),
        allow_case_insensitive: false,
        replace: Some(replace),
        kind: RuleSpecKind::Builtin { builtin },
    };
    CompiledRedactor::compile(vec![spec], None, None).expect("one-round builtin compiles")
}

fn assert_one_round_stable(
    text: &str,
    canary: &str,
    rules: RuleSet,
    label: &str,
    redactor: &CompiledRedactor,
) -> Result<String, String> {
    let converged = scrub_log_text(text, rules).into_owned();
    let again = scrub_log_text(&converged, rules);
    if again.as_ref() != converged {
        return Err(format!(
            "{label}: scrub_log_text is not a fixed point on {converged:?} for {text:?}: got {:?}",
            again.as_ref()
        ));
    }
    if converged.contains(canary) {
        return Err(format!(
            "{label}: planted canary {canary:?} survived converged output {converged:?} for {text:?}"
        ));
    }
    let once = redactor
        .scrub(&converged)
        .map_err(|error| format!("{label}: one-round pass failed on {converged:?}: {error}"))?;
    if once.as_ref() != converged {
        return Err(format!(
            "{label}: one-round pass changed converged output {converged:?} to {:?} for {text:?}",
            once.as_ref()
        ));
    }
    Ok(converged)
}

fn check_span_splice_and_report<F>(
    text: &str,
    spans: &[SpanInfo],
    scrubbed: &str,
    report: &Report,
    replacement_for: F,
) -> Result<(), String>
where
    F: Fn(&str) -> Option<&'static str>,
{
    let char_count = text.chars().count();
    let mut byte_offsets: Vec<usize> = text.char_indices().map(|(offset, _)| offset).collect();
    byte_offsets.push(text.len());
    let mut spliced = String::new();
    let mut cursor = 0usize;
    for span in spans {
        if !(cursor <= span.start && span.start < span.end && span.end <= char_count) {
            return Err(format!(
                "span {:?} is empty, unordered, or out of bounds for {text:?}",
                (span.start, span.end)
            ));
        }
        let replacement = replacement_for(&span.rule)
            .ok_or_else(|| format!("no replacement configured for rule {:?}", span.rule))?;
        spliced.push_str(&text[byte_offsets[cursor]..byte_offsets[span.start]]);
        spliced.push_str(replacement);
        cursor = span.end;
    }
    spliced.push_str(&text[byte_offsets[cursor]..]);
    if spliced != scrubbed {
        return Err(format!(
            "splicing resolved spans gave {spliced:?}, scrub gave {scrubbed:?}"
        ));
    }
    if report.text != scrubbed {
        return Err(format!(
            "scrub_report text {:?} differs from scrub {scrubbed:?}",
            report.text
        ));
    }
    if report.spans.as_slice() != spans {
        return Err(format!(
            "scrub_report spans {:?} differ from find_spans {spans:?}",
            report.spans
        ));
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for span in spans {
        *counts.entry(span.rule.as_str()).or_insert(0) += 1;
    }
    let mut report_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (rule, count) in &report.counts {
        if report_counts.insert(rule.as_str(), *count).is_some() {
            return Err(format!("scrub_report counts repeat rule {rule:?}"));
        }
    }
    if report_counts != counts {
        return Err(format!(
            "scrub_report counts {:?} differ from span counts {:?}",
            report.counts, counts
        ));
    }
    Ok(())
}

fn arbitrary_unicode_strategy() -> impl Strategy<Value = String> {
    let interesting = prop::sample::select(&[
        'a', 'Z', '0', ' ', '\n', '\t', '\0', '\u{0007}', '\u{200B}', '\u{FEFF}', '\u{FFFD}',
        '\u{00A0}', '\u{FF21}', 'é', '中', '\u{0301}', '😀', '🔐', '\u{202E}',
    ]);
    let char_strategy = prop_oneof![interesting, any::<char>()];
    prop::collection::vec(char_strategy, 0..=32).prop_map(|chars| chars.into_iter().collect())
}

#[derive(Clone, Debug)]
struct FoldCase {
    frame: Frame,
    mode: Mode,
}

fn folded_case_strategy() -> impl Strategy<Value = FoldCase> {
    let plain =
        (plain_frame_strategy(), 0..fold_impl::MODE_NAMES.len()).prop_map(|(frame, index)| {
            FoldCase {
                frame,
                mode: Mode::from_name(fold_impl::MODE_NAMES[index])
                    .expect("published fold mode name parses"),
            }
        });
    let obfuscated = fold_obfuscated_frame_strategy().prop_map(|frame| FoldCase {
        mode: frame.fold_mode.expect("fold frames carry their mode"),
        frame,
    });
    prop_oneof![plain, obfuscated]
}

fn benign_fragment_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        pick(&[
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
        ])
        .prop_map(str::to_owned),
        "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}".prop_map(String::from),
    ]
}

fn single_line_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        (
            canary_strategy(),
            pick(AUTH_HEADER_NAMES),
            pick(&["Bearer ", "CustomScheme "])
        )
            .prop_map(|(canary, header, scheme)| format!("{header}: {scheme}{canary}")),
        (canary_strategy(), pick(API_KEY_HEADER_NAMES))
            .prop_map(|(canary, header)| format!("{header}: {canary}")),
        (canary_strategy(), pick(EXTENDED_QUERY_KEYS))
            .prop_map(|(canary, key)| format!("GET /v1/x?{key}={canary}&next=1")),
        (canary_strategy(), pick(CONNINFO_KEYS))
            .prop_map(|(canary, key)| format!("host=db {key}='{canary}' user=app")),
        (canary_strategy(), pick(COOKIE_HEADERS), pick(COOKIE_NAMES))
            .prop_map(|(canary, header, name)| format!("{header}: {name}={canary}; Path=/")),
        (canary_strategy(), pick(OAUTH_KEYS))
            .prop_map(|(canary, key)| format!("{key}=\"{canary}\" next=1")),
        canary_strategy()
            .prop_map(|canary| { format!("{{\"x-api-key\": [\"{canary}\"], \"user\": \"ada\"}}") }),
        canary_strategy().prop_map(|canary| {
            let header = obfuscate("Authorization", Obfuscation::Between('\u{200B}'));
            format!("{header}: Bearer {canary}")
        }),
    ]
}

proptest! {
    #![proptest_config(property_config())]

    #[test]
    fn generated_canaries_never_survive_claiming_selections(frame in plain_frame_strategy()) {
        for rules in &frame.claiming {
            let log_out = scrub_log_text(&frame.text, *rules);
            prop_assert!(
                !log_out.contains(&frame.canary),
                "canary survived scrub_log_text({:?}, {:?}): {:?}",
                frame.text,
                rules,
                log_out
            );
            let redactor = compiled(*rules);
            let out = redactor
                .scrub(&frame.text)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            prop_assert!(
                !out.contains(&frame.canary),
                "canary survived CompiledRedactor::scrub({:?}, {:?}): {:?}",
                frame.text,
                rules,
                out
            );
        }
    }

    #[test]
    fn fold_obfuscated_frames_are_masked_in_their_fold_mode(frame in fold_obfuscated_frame_strategy()) {
        let mode = frame.fold_mode.expect("fold frames carry their mode");
        let raw = compiled(frame.rules)
            .scrub(&frame.text)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert!(
            raw.contains(&frame.canary),
            "obfuscated frame was already masked in the raw pass for {:?}: {:?}",
            frame.text,
            raw.as_ref()
        );
        for rules in &frame.claiming {
            let redactor = compiled(*rules);
            let out = redactor
                .scrub_folded(&frame.text, mode, mode.folds_fullstop(), None)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            prop_assert!(
                !out.contains(&frame.canary),
                "canary survived scrub_folded({:?}, {:?}, {:?}): {:?}",
                frame.text,
                rules,
                mode,
                out
            );
            let rendered =
                fold_impl::fold_with_offsets(out.as_ref(), mode, mode.folds_fullstop(), None, false)
                    .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            prop_assert!(
                !rendered.text.contains(&frame.canary),
                "canary reappeared after folding the output for {:?}, {:?}: {:?}",
                frame.text,
                mode,
                rendered.text
            );
        }
    }

    #[test]
    fn fold_obfuscated_secret_values_are_masked_in_their_fold_mode(
        (canary, (mode, obfuscation)) in (canary_strategy(), mode_obfuscation_strategy()),
    ) {
        let secret = obfuscate(&canary, obfuscation);
        let text = format!("Authorization: Bearer {secret}");
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::DEFAULT,
            RuleSet::ALL,
        ] {
            let out = compiled(rules)
                .scrub_folded(&text, mode, mode.folds_fullstop(), None)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            prop_assert!(
                !out.contains(&secret),
                "obfuscated secret survived scrub_folded({mode:?}, {rules:?}): input {text:?}, output {out:?}"
            );
            let rendered = fold_impl::fold_with_offsets(out.as_ref(), mode, mode.folds_fullstop(), None, false)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            prop_assert!(
                !rendered.text.contains(&canary),
                "folding the output reconstructed the secret for {text:?}, {mode:?}, {rules:?}: {:?}",
                rendered.text
            );
        }
    }

    #[test]
    fn malformed_suffixes_never_expose_a_recognized_canary(
        frame in any_frame_strategy(),
        suffix in prop_oneof![
            Just(String::new()),
            prop::collection::vec(prop::sample::select(MALFORMED_SUFFIX_CHARS), 1..=4)
                .prop_map(|chars| chars.into_iter().collect()),
        ],
        space in prop::sample::select(&["", " ", "\t"]).prop_map(str::to_owned),
    ) {
        let text = format!("{}{space}{suffix}", frame.text);
        for rules in &frame.claiming {
            let redactor = compiled(*rules);
            if let Some(mode) = frame.fold_mode {
                let folded_out = redactor
                    .scrub_folded(&text, mode, mode.folds_fullstop(), None)
                    .map_err(|error| TestCaseError::fail(format!("{error}")))?;
                prop_assert!(
                    !folded_out.contains(&frame.canary),
                    "suffix mutation exposed canary in compiled scrub_folded({mode:?}) under {:?}: input {:?} output {:?}",
                    rules,
                    text,
                    folded_out
                );
                continue;
            }
            let out = scrub_log_text(&text, *rules);
            prop_assert!(
                !out.contains(&frame.canary),
                "suffix mutation exposed canary under {:?}: input {:?} output {:?}",
                rules,
                text,
                out
            );
            let compiled_out = redactor
                .scrub(&text)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            prop_assert!(
                !compiled_out.contains(&frame.canary),
                "suffix mutation exposed canary in compiled scrub under {:?}: input {:?} output {:?}",
                rules,
                text,
                compiled_out
            );
        }
    }

    #[test]
    fn scrub_log_text_is_a_one_call_fixed_point(
        text in prop_oneof![any_frame_strategy().prop_map(|frame| frame.text), arbitrary_unicode_strategy()],
        rules in prop::sample::select(all_rule_selections()),
    ) {
        let once = scrub_log_text(&text, rules);
        let twice = scrub_log_text(once.as_ref(), rules);
        prop_assert!(
            once.as_ref() == twice.as_ref(),
            "scrub_log_text is not a one-call fixed point for rules {:?}:\ninput: {:?}\nonce: {:?}\ntwice: {:?}",
            rules,
            text,
            once.as_ref(),
            twice.as_ref()
        );
    }

    #[test]
    fn scrub_log_text_keeps_cow_identity_for_changed_outputs_and_empty_selection(
        text in prop_oneof![any_frame_strategy().prop_map(|frame| frame.text), arbitrary_unicode_strategy()],
        rules in prop::sample::select(all_rule_selections()),
    ) {
        let out = scrub_log_text(&text, rules);
        if out.as_ref() != text.as_str() {
            prop_assert!(
                matches!(out, Cow::Owned(_)),
                "changed output must be owned for rules {:?}: input {:?} output {:?}",
                rules,
                text,
                out.as_ref()
            );
        }
        let identity = scrub_log_text(&text, RuleSet::EMPTY);
        prop_assert!(
            matches!(identity, Cow::Borrowed(_)),
            "empty selection must borrow the input for {:?}",
            text
        );
        prop_assert_eq!(identity.as_ref(), text.as_str());
    }

    #[test]
    fn converged_raw_scrub_and_single_pass_literal_scrub_are_idempotent(
        frame in any_frame_strategy(),
    ) {
        let redactor = CompiledRedactor::compile_with_options(
            vec![builtin_spec(frame.rules)],
            redactor_options(2, LimitPolicy::Throw),
        )
        .expect("built-in log selection compiles");
        let out = redactor.scrub(&frame.text).map_err(|error| {
            TestCaseError::fail(format!("built-in scrub did not converge for {:?}: {error}", frame.text))
        })?;
        let again = redactor
            .scrub(out.as_ref())
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert!(
            out.as_ref() == again.as_ref(),
            "converged scrub is not idempotent for {:?}: {:?} then {:?}",
            frame.text,
            out.as_ref(),
            again.as_ref()
        );

        let literal = CompiledRedactor::compile(
            vec![literal_rule("literal_canary", 0, &frame.canary, None)],
            None,
            None,
        )
        .expect("literal rule compiles");
        let first = literal
            .scrub(&frame.text)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        let second = literal
            .scrub(first.as_ref())
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert!(
            first.as_ref() == second.as_ref(),
            "single-pass non-cascading scrub is not idempotent for {:?}: {:?} then {:?}",
            frame.text,
            first.as_ref(),
            second.as_ref()
        );
        for mode in all_modes() {
            let folded = literal
                .scrub_folded(&frame.text, mode, mode.folds_fullstop(), None)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            let folded_again = literal
                .scrub_folded(folded.as_ref(), mode, mode.folds_fullstop(), None)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            prop_assert!(
                folded.as_ref() == folded_again.as_ref(),
                "single-pass non-cascading scrub_folded({mode:?}) is not idempotent for {:?}: {:?} then {:?}",
                frame.text,
                folded.as_ref(),
                folded_again.as_ref()
            );
        }
    }

    #[test]
    fn converged_folded_scrub_is_idempotent(case in folded_case_strategy()) {
        let redactor = CompiledRedactor::compile_with_options(
            vec![builtin_spec(case.frame.rules)],
            redactor_options(2, LimitPolicy::Throw),
        )
        .expect("built-in log selection compiles");
        let out = redactor
            .scrub_folded(
                &case.frame.text,
                case.mode,
                case.mode.folds_fullstop(),
                None,
            )
            .map_err(|error| {
                TestCaseError::fail(format!(
                    "built-in folded scrub did not converge for {:?}, {:?}: {error}",
                    case.frame.text, case.mode
                ))
            })?;
        let again = redactor
            .scrub_folded(out.as_ref(), case.mode, case.mode.folds_fullstop(), None)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert!(
            out.as_ref() == again.as_ref(),
            "converged scrub_folded is not idempotent for {:?}, {:?}: {:?} then {:?}",
            case.frame.text,
            case.mode,
            out.as_ref(),
            again.as_ref()
        );
    }

    #[test]
    fn single_lane_one_round_is_stable_on_converged_claiming_frames(
        frame in plain_frame_strategy(),
    ) {
        let (log_rule, name) = single_lane_of(frame.rules);
        let label = format!("log:{name}");
        let redactor = one_round_redactor(BuiltinRule::Log(log_rule));
        assert_one_round_stable(
            &frame.text,
            &frame.canary,
            frame.rules,
            &label,
            &redactor,
        )
        .map_err(TestCaseError::fail)?;
    }

    #[test]
    fn preset_one_round_is_stable_on_converged_claiming_frames(
        frame in plain_frame_strategy(),
    ) {
        let mut exercised = 0usize;
        for (label, rules) in [
            ("log:default", RuleSet::DEFAULT),
            ("log:all", RuleSet::ALL),
        ] {
            if !frame.claiming.contains(&rules) {
                continue;
            }
            exercised += 1;
            let redactor = one_round_redactor(BuiltinRule::LogPreset(rules));
            assert_one_round_stable(&frame.text, &frame.canary, rules, label, &redactor)
                .map_err(TestCaseError::fail)?;
        }
        prop_assert!(exercised > 0, "no preset claimed frame {:?}", frame.text);
    }

    #[test]
    fn adding_a_rule_never_reintroduces_a_scrubbed_canary(
        frame in plain_frame_strategy(),
        extra in prop::sample::select(all_rule_selections()),
    ) {
        let wider = frame.rules | extra;
        for (base, broader) in [(frame.rules, wider), (frame.rules, RuleSet::ALL)] {
            if scrub_log_text(&frame.text, base).contains(&frame.canary) {
                continue;
            }
            let wider_log = scrub_log_text(&frame.text, broader);
            prop_assert!(
                !wider_log.contains(&frame.canary),
                "adding a rule re-exposed canary: base {:?}, wider {:?}, input {:?}, output {:?}",
                base,
                broader,
                frame.text,
                wider_log
            );
            let wider_compiled = compiled(broader)
                .scrub(&frame.text)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            prop_assert!(
                !wider_compiled.contains(&frame.canary),
                "adding a rule re-exposed canary in compiled scrub: base {:?}, wider {:?}, input {:?}, output {:?}",
                base,
                broader,
                frame.text,
                wider_compiled
            );
        }
    }

    #[test]
    fn enabling_a_fold_lane_never_reintroduces_a_scrubbed_canary(
        frame in plain_frame_strategy(),
    ) {
        let redactor = compiled(frame.rules);
        let raw = redactor
            .scrub(&frame.text)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        if !raw.contains(&frame.canary) {
            for mode in all_modes() {
                let folded = redactor
                    .scrub_folded(&frame.text, mode, mode.folds_fullstop(), None)
                    .map_err(|error| TestCaseError::fail(format!("{error}")))?;
                prop_assert!(
                    !folded.contains(&frame.canary),
                    "fold lane {:?} re-exposed canary for {:?}: raw {:?}, folded {:?}",
                    mode,
                    frame.text,
                    raw.as_ref(),
                    folded.as_ref()
                );
            }
        }
    }

    #[test]
    fn arbitrary_unicode_and_masks_terminate_totally(text in arbitrary_unicode_strategy()) {
        for rules in [RuleSet::EMPTY, RuleSet::DEFAULT, RuleSet::ALL, RuleSet::AUTH_HEADERS_STRICT] {
            let out = scrub_log_text(&text, rules);
            prop_assert!(std::str::from_utf8(out.as_bytes()).is_ok());
        }
        let redactor = compiled(RuleSet::ALL);
        let raw = redactor
            .scrub(&text)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert!(std::str::from_utf8(raw.as_bytes()).is_ok());
        for resolve_overlaps in [true, false] {
            let spans = redactor
                .find_spans(&text, resolve_overlaps)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            validate_spans(&text, &spans, false).map_err(TestCaseError::fail)?;
        }
        for mode in all_modes() {
            let folded = redactor
                .scrub_folded(&text, mode, mode.folds_fullstop(), None)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            prop_assert!(std::str::from_utf8(folded.as_bytes()).is_ok());
            let resolved = redactor
                .find_spans_folded(&text, mode, mode.folds_fullstop(), None, true)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            validate_spans(&text, &resolved, false).map_err(TestCaseError::fail)?;
            let unresolved = redactor
                .find_spans_folded(&text, mode, mode.folds_fullstop(), None, false)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            validate_spans(&text, &unresolved, false).map_err(TestCaseError::fail)?;
        }
    }

    #[test]
    fn printability_mask_bearing_folded_calls_terminate_totally(
        case in arbitrary_unicode_strategy().prop_flat_map(|text| {
            let count = text.chars().count();
            (Just(text), prop::collection::vec(any::<bool>(), count))
        }),
    ) {
        let (text, bits) = case;
        let mut masked_text = String::new();
        let mut mask: Vec<usize> = Vec::new();
        for (index, c) in text.chars().enumerate() {
            if bits.get(index).copied().unwrap_or(false) {
                masked_text.push('\u{FFFD}');
                mask.push(index);
            } else {
                masked_text.push(c);
            }
        }
        let mask_slice: PrintabilityMask<'_> = &mask;
        let redactor = compiled(RuleSet::ALL);
        for mode in all_modes() {
            let out = redactor
                .scrub_folded_masked(&masked_text, mode, mode.folds_fullstop(), None, mask_slice)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            prop_assert!(std::str::from_utf8(out.as_bytes()).is_ok());
            let resolved = redactor
                .find_spans_folded_masked(&masked_text, mode, mode.folds_fullstop(), None, true, mask_slice)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            validate_spans(&masked_text, &resolved, false).map_err(TestCaseError::fail)?;
            let unresolved = redactor
                .find_spans_folded_masked(&masked_text, mode, mode.folds_fullstop(), None, false, mask_slice)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            validate_spans(&masked_text, &unresolved, false).map_err(TestCaseError::fail)?;
        }
    }

    // Built-in log replacements are the fixed 3-byte `***` (or a deletion),
    // so a single-stage pass over non-empty spans cannot exceed 3x the input
    // bytes. A converged multi-round scan is bounded by the documented
    // `max(8 * input_bytes, 64 KiB, 2 * first_round_output_bytes)` ceiling.
    #[test]
    fn scrubbed_output_stays_within_replacement_and_growth_bounds(
        frame in plain_frame_strategy(),
    ) {
        let input_len = frame.text.len();
        let log_out = scrub_log_text(&frame.text, frame.rules);
        prop_assert!(
            log_out.len() <= 3 * input_len,
            "scrub_log_text grew {:?} from {input_len} to {} bytes",
            frame.text,
            log_out.len()
        );
        let single_pass = CompiledRedactor::compile_with_options(
            vec![builtin_spec(frame.rules)],
            redactor_options(1, LimitPolicy::Throw),
        )
        .expect("built-in log selection compiles");
        let first_round = single_pass
            .scrub(&frame.text)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert!(
            first_round.len() <= 3 * input_len,
            "CompiledRedactor single pass grew {:?} from {input_len} to {} bytes",
            frame.text,
            first_round.len()
        );
        let multi_round = CompiledRedactor::compile_with_options(
            vec![builtin_spec(frame.rules)],
            redactor_options(2, LimitPolicy::Throw),
        )
        .expect("built-in log selection compiles");
        let ceiling = (input_len.saturating_mul(8))
            .max(64 * 1024)
            .max(first_round.len().saturating_mul(2));
        let multi_out = multi_round.scrub(&frame.text).map_err(|error| {
            TestCaseError::fail(format!(
                "built-in multi-round scrub did not converge for {:?}: {error}",
                frame.text
            ))
        })?;
        prop_assert!(
            multi_out.len() <= ceiling,
            "multi-round output {} bytes exceeds growth ceiling {ceiling} for {:?}",
            multi_out.len(),
            frame.text
        );
        for mode in [
            Mode::Strip(StripMode::Minimal),
            Mode::NfkcInvisible,
        ] {
            let first_folded = single_pass
                .scrub_folded(&frame.text, mode, mode.folds_fullstop(), None)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            let folded_ceiling = (input_len.saturating_mul(8))
                .max(64 * 1024)
                .max(first_folded.len().saturating_mul(2));
            let folded_out = multi_round
                .scrub_folded(&frame.text, mode, mode.folds_fullstop(), None)
                .map_err(|error| {
                    TestCaseError::fail(format!(
                        "built-in multi-round folded scrub did not converge for {:?}, {:?}: {error}",
                        frame.text, mode
                    ))
                })?;
            prop_assert!(
                folded_out.len() <= folded_ceiling,
                "multi-round folded output {} bytes exceeds growth ceiling {folded_ceiling} for {:?}, {:?}",
                folded_out.len(),
                frame.text,
                mode
            );
        }
    }

    #[test]
    fn single_stage_one_round_span_reports_are_ordered_bounded_and_non_overlapping(
        frame in (
            plain_frame_strategy(),
            prop::sample::select(&["😀", "中", "é", "🔐"]),
            prop::sample::select(&["😀", "中", "é", "🔐"]),
        ).prop_map(|(mut frame, prefix, suffix)| {
            frame.text = format!("{prefix}{}{suffix}", frame.text);
            frame
        }),
        mode in prop::sample::select(all_modes()),
    ) {
        let redactor = compiled(frame.rules);
        let resolved = redactor
            .find_spans(&frame.text, true)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        validate_spans(&frame.text, &resolved, true).map_err(TestCaseError::fail)?;
        let unresolved = redactor
            .find_spans(&frame.text, false)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        validate_spans(&frame.text, &unresolved, false).map_err(TestCaseError::fail)?;
        let folded = redactor
            .find_spans_folded(&frame.text, mode, mode.folds_fullstop(), None, true)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        validate_spans(&frame.text, &folded, true).map_err(TestCaseError::fail)?;
        let unresolved_folded = redactor
            .find_spans_folded(&frame.text, mode, mode.folds_fullstop(), None, false)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        validate_spans(&frame.text, &unresolved_folded, false).map_err(TestCaseError::fail)?;
    }

    #[test]
    fn single_stage_resolved_span_splice_and_report_agree_with_scrub(
        frame in (
            plain_frame_strategy(),
            prop::sample::select(&["😀", "中", "é", "🔐"]),
            prop::sample::select(&["😀", "中", "é", "🔐"]),
        ).prop_map(|(mut frame, prefix, suffix)| {
            frame.text = format!("{prefix}{}{suffix}", frame.text);
            frame
        }),
    ) {
        let (log_rule, name) = single_lane_of(frame.rules);
        let redactor = one_round_redactor(BuiltinRule::Log(log_rule));
        let text = frame.text.as_str();
        let spans = redactor
            .find_spans(text, true)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert!(
            !spans.is_empty(),
            "claiming frame produced no resolved spans for {:?}",
            frame.text
        );
        let scrubbed = redactor
            .scrub(text)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert!(
            !scrubbed.contains(&frame.canary),
            "claiming frame left its canary in place for {:?}",
            frame.text
        );
        let report = redactor
            .scrub_report(text)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        let replacement = if name == "pg_detail_lines" {
            ""
        } else {
            "***"
        };
        check_span_splice_and_report(text, &spans, scrubbed.as_ref(), &report, |rule| {
            (rule == "one_round").then_some(replacement)
        })
        .map_err(TestCaseError::fail)?;
    }

    // Line independence is scoped to single-line frames and the rule lanes
    // whose documented frames stop at real newlines. The excluded contract
    // classes are newline-deleting fold modes (`renderless`,
    // `nfkc_renderless`, `ascii_printable`), the byte-0
    // `uri_query_creds_bare` anchor, `pg_detail_lines` line deletion,
    // multi-line PEM blocks (`secret_tokens`/`pem_key_truncated`), and
    // pretty-printed serialized arrays.
    #[test]
    fn line_local_scrubbing_is_line_independent(
        lines in prop::collection::vec(single_line_strategy(), 1..=4),
    ) {
        let rules = RuleSet::AUTH_HEADERS
            | RuleSet::AUTH_HEADERS_STRICT
            | RuleSet::COOKIE_HEADERS
            | RuleSet::API_KEY_HEADERS
            | RuleSet::OAUTH_TOKENS
            | RuleSet::URI_QUERY_CREDS_EXTENDED
            | RuleSet::LIBPQ_CONNINFO_CREDS;
        let joined = lines.join("\n");
        let whole = scrub_log_text(&joined, rules);
        let per_line = lines
            .iter()
            .map(|line| scrub_log_text(line, rules).into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        prop_assert!(
            whole.as_ref() == per_line,
            "scrub_log_text is not line independent:\nlines: {:?}\nwhole: {:?}\nper-line: {:?}",
            lines,
            whole.as_ref(),
            per_line
        );
        let redactor = compiled(rules);
        let whole_compiled = redactor
            .scrub(&joined)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        let per_line_compiled = lines
            .iter()
            .map(|line| {
                redactor
                    .scrub(line)
                    .map(|out| out.into_owned())
                    .map_err(|error| TestCaseError::fail(format!("{error}")))
            })
            .collect::<Result<Vec<_>, _>>()?
            .join("\n");
        prop_assert!(
            whole_compiled.as_ref() == per_line_compiled,
            "CompiledRedactor::scrub is not line independent:\nlines: {:?}\nwhole: {:?}\nper-line: {:?}",
            lines,
            whole_compiled.as_ref(),
            per_line_compiled
        );
        for mode_name in [
            "minimal",
            "default_ignorable",
            "nfkc_invisible",
            "nfkc_default_ignorable",
        ] {
            let mode = Mode::from_name(mode_name).expect("published fold mode name parses");
            let whole_folded = redactor
                .scrub_folded(&joined, mode, mode.folds_fullstop(), None)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            let per_line_folded = lines
                .iter()
                .map(|line| {
                    redactor
                        .scrub_folded(line, mode, mode.folds_fullstop(), None)
                        .map(|out| out.into_owned())
                        .map_err(|error| TestCaseError::fail(format!("{error}")))
                })
                .collect::<Result<Vec<_>, _>>()?
                .join("\n");
            prop_assert!(
                whole_folded.as_ref() == per_line_folded,
                "CompiledRedactor::scrub_folded({mode_name:?}) is not line independent:\nlines: {:?}\nwhole: {:?}\nper-line: {:?}",
                lines,
                whole_folded.as_ref(),
                per_line_folded
            );
        }
    }

    #[test]
    fn benign_records_survive_intact(
        fragments in prop::collection::vec(benign_fragment_strategy(), 1..=5),
    ) {
        let text = fragments.join(" ");
        for rules in [
            RuleSet::DEFAULT,
            RuleSet::ALL,
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::COOKIE_HEADERS,
            RuleSet::API_KEY_HEADERS,
            RuleSet::OAUTH_TOKENS,
            RuleSet::URI_QUERY_CREDS_EXTENDED,
            RuleSet::LIBPQ_CONNINFO_CREDS,
        ] {
            let out = scrub_log_text(&text, rules);
            prop_assert!(
                out.as_ref() == text,
                "benign record changed under {:?}: {:?} -> {:?}",
                rules,
                text,
                out.as_ref()
            );
        }
        let compiled_all = compiled(RuleSet::ALL)
            .scrub(&text)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert!(
            compiled_all.as_ref() == text,
            "benign record changed under compiled log:all: {:?} -> {:?}",
            text,
            compiled_all.as_ref()
        );
    }
}

#[test]
fn multi_round_span_reports_keep_equal_start_overlaps() {
    let redactor = CompiledRedactor::compile_with_options(
        vec![
            literal_rule(
                "expand",
                0,
                "XY",
                Some(Replace::Literal("abcdefghijkl".to_owned())),
            ),
            literal_rule("grow", 1, "G", Some(Replace::Literal("XY".to_owned()))),
        ],
        redactor_options(2, LimitPolicy::Throw),
    )
    .expect("cascade compiles");
    let spans = redactor.find_spans("G", true).expect("spans run");
    validate_spans("G", &spans, false).expect("span geometry");
    assert_eq!(spans.len(), 2, "{spans:?}");
    assert_eq!(spans[0].start, 0);
    assert_eq!(spans[0].end, 1);
    assert_eq!(spans[1].start, 0);
    assert_eq!(spans[1].end, 1);
    assert!(spans[1].start < spans[0].end, "equal-start spans overlap");
    assert_eq!(spans[0].rule, "grow");
    assert_eq!(spans[1].rule, "expand");
    let folded = redactor
        .find_spans_folded("G", Mode::Strip(StripMode::Minimal), false, None, true)
        .expect("folded spans run");
    validate_spans("G", &folded, false).expect("folded span geometry");
    assert_eq!(folded.len(), 2, "{folded:?}");
}

#[test]
fn cross_stage_spans_can_overlap_and_remain_globally_ordered() {
    let redactor = CompiledRedactor::compile(
        vec![
            literal_rule("inner", 0, "TOKEN", Some(Replace::Literal("X".to_owned()))),
            literal_rule("outer", 1, "ab X cd", None),
        ],
        None,
        None,
    )
    .expect("staged rules compile");
    let scrubbed = redactor.scrub("ab TOKEN cd").expect("staged scrub runs");
    assert_eq!(scrubbed.as_ref(), "***");
    let spans = redactor
        .find_spans("ab TOKEN cd", true)
        .expect("span report runs");
    validate_spans("ab TOKEN cd", &spans, false).expect("span geometry");
    let names: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
    assert!(names.contains(&"inner"), "{spans:?}");
    assert!(names.contains(&"outer"), "{spans:?}");
    assert!(
        spans.windows(2).any(|pair| pair[0].end > pair[1].start),
        "expected a cross-stage overlap: {spans:?}"
    );
}

#[test]
fn default_one_pass_does_not_claim_cascade_convergence() {
    let cascade = |max_rounds| {
        CompiledRedactor::compile_with_options(
            vec![
                literal_rule(
                    "expand",
                    0,
                    "XY",
                    Some(Replace::Literal("abcdefghijkl".to_owned())),
                ),
                literal_rule("grow", 1, "G", Some(Replace::Literal("XY".to_owned()))),
            ],
            redactor_options(max_rounds, LimitPolicy::Throw),
        )
        .expect("cascade compiles")
    };
    let single = cascade(1);
    assert_eq!(single.scrub("G").expect("single pass runs"), "XY");
    let multi = cascade(2);
    let converged = multi.scrub("G").expect("two rounds converge");
    assert_eq!(converged, "abcdefghijkl");
    assert_eq!(
        multi.scrub(&converged).expect("converged scrub runs"),
        converged
    );
}

#[test]
fn non_converging_rounds_refuse_or_redact_fail_closed() {
    let doubler = |policy| {
        CompiledRedactor::compile_with_options(
            vec![literal_rule(
                "double",
                0,
                "a",
                Some(Replace::Literal("aa".to_owned())),
            )],
            redactor_options(2, policy),
        )
        .expect("doubler compiles")
    };
    let throwing = doubler(LimitPolicy::Throw);
    for error in [
        throwing.scrub("a").expect_err("raw scrub refuses"),
        throwing
            .scrub_folded("a", Mode::Strip(StripMode::Minimal), false, None)
            .expect_err("folded scrub refuses"),
        throwing
            .find_spans("a", true)
            .expect_err("span report refuses"),
        throwing
            .find_spans_folded("a", Mode::Strip(StripMode::Minimal), false, None, true)
            .expect_err("folded span report refuses"),
        throwing
            .scrub_report("a")
            .map(|_| ())
            .expect_err("scrub report refuses"),
    ] {
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    }
    let redacting = doubler(LimitPolicy::Redact("[overflow]".to_owned()));
    assert_eq!(redacting.scrub("a").expect("policy answers"), "[overflow]");
    assert_eq!(
        redacting
            .scrub_folded("a", Mode::Strip(StripMode::Minimal), false, None)
            .expect("policy answers folded"),
        "[overflow]"
    );
    for error in [
        redacting
            .find_spans("a", true)
            .expect_err("report still refuses"),
        redacting
            .find_spans_folded("a", Mode::Strip(StripMode::Minimal), false, None, true)
            .expect_err("folded report still refuses"),
        redacting
            .scrub_report("a")
            .map(|_| ())
            .expect_err("report still refuses"),
    ] {
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    }
}

#[test]
fn every_fold_mode_recovers_zero_width_obfuscated_headers() {
    let canary = "zzzzz11111abcdef";
    let header = obfuscate("Authorization", Obfuscation::Between('\u{200B}'));
    let scheme = obfuscate("Bearer", Obfuscation::Between('\u{200B}'));
    let text = format!("{header}: {scheme} {canary}");
    let redactor = compiled(RuleSet::AUTH_HEADERS);
    let raw = redactor.scrub(&text).expect("raw scrub runs");
    assert!(raw.contains(canary), "raw pass unexpectedly masked {raw:?}");
    for mode in all_modes() {
        let out = redactor
            .scrub_folded(&text, mode, mode.folds_fullstop(), None)
            .expect("folded scrub runs");
        assert!(!out.contains(canary), "{mode:?} left the canary in {out:?}");
    }
}

#[test]
fn nfkc_fullwidth_and_renderless_newline_obfuscations_are_recovered() {
    let canary = "zzzzz11111abcdef";
    let redactor = compiled(RuleSet::AUTH_HEADERS);
    let fullwidth_header = obfuscate("Authorization", Obfuscation::Fullwidth);
    let fullwidth_scheme = obfuscate("Bearer", Obfuscation::Fullwidth);
    let fullwidth_text = format!("{fullwidth_header}: {fullwidth_scheme} {canary}");
    for mode in [
        Mode::NfkcInvisible,
        Mode::NfkcDefaultIgnorable,
        Mode::NfkcRenderless,
    ] {
        let out = redactor
            .scrub_folded(&fullwidth_text, mode, mode.folds_fullstop(), None)
            .expect("folded scrub runs");
        assert!(!out.contains(canary), "{mode:?} left {out:?}");
    }
    let newline_header = obfuscate("Authorization", Obfuscation::Between('\n'));
    let newline_scheme = obfuscate("Bearer", Obfuscation::Between('\n'));
    let newline_text = format!("{newline_header}: {newline_scheme} {canary}");
    for mode in [Mode::Strip(StripMode::Renderless), Mode::NfkcRenderless] {
        let out = redactor
            .scrub_folded(&newline_text, mode, mode.folds_fullstop(), None)
            .expect("folded scrub runs");
        assert!(!out.contains(canary), "{mode:?} left {out:?}");
    }
}

#[test]
fn short_replacements_stay_within_the_replacement_growth_bound() {
    for (text, rules) in [
        ("?pwd=a", RuleSet::URI_QUERY_CREDS),
        ("Authorization: a", RuleSet::AUTH_HEADERS_STRICT),
        ("x-api-key: a", RuleSet::API_KEY_HEADERS),
        ("pwd=a", RuleSet::LIBPQ_CONNINFO_CREDS),
    ] {
        let log_out = scrub_log_text(text, rules);
        assert!(
            log_out.len() <= 3 * text.len(),
            "scrub_log_text grew {text:?} to {log_out:?}"
        );
        assert!(
            log_out.contains("***"),
            "{text:?} did not receive a replacement: {log_out:?}"
        );
        let out = compiled(rules).scrub(text).expect("scrub runs");
        assert!(
            out.len() <= 3 * text.len(),
            "CompiledRedactor grew {text:?} to {out:?}"
        );
        assert!(
            out.contains("***"),
            "{text:?} did not receive a replacement: {out:?}"
        );
    }
}

fn explicit_branch_frames(canary: &str) -> Vec<Frame> {
    let mut frames = Vec::new();
    let mut push = |text: String, rules: RuleSet, extra: &[RuleSet], mode: Option<Mode>| {
        frames.push(frame(text, canary.to_owned(), rules, extra, mode));
    };
    push(
        format!("Authorization: Bearer {canary}"),
        RuleSet::AUTH_HEADERS,
        &[
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::DEFAULT,
            RuleSet::ALL,
        ],
        None,
    );
    push(
        format!("Authorization: CustomScheme {canary}"),
        RuleSet::AUTH_HEADERS_STRICT,
        &[RuleSet::ALL],
        None,
    );
    push(
        format!("Authorization: {canary}"),
        RuleSet::AUTH_HEADERS_STRICT,
        &[RuleSet::ALL],
        None,
    );
    push(
        format!("x-api-key: {canary}"),
        RuleSet::API_KEY_HEADERS,
        &[RuleSet::ALL],
        None,
    );
    push(
        format!("{{\"authorization\": \"Bearer {canary}\"}}"),
        RuleSet::AUTH_HEADERS,
        &[
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::DEFAULT,
            RuleSet::ALL,
        ],
        None,
    );
    push(
        format!("{{\"Authorization\": \"CustomScheme {canary}\"}}"),
        RuleSet::AUTH_HEADERS_STRICT,
        &[RuleSet::ALL],
        None,
    );
    push(
        format!("{{\"x-api-key\": \"{canary}\"}}"),
        RuleSet::API_KEY_HEADERS,
        &[RuleSet::ALL],
        None,
    );
    push(
        format!("{{\"Cookie\": \"sid={canary}; Path=/\"}}"),
        RuleSet::COOKIE_HEADERS,
        &[RuleSet::DEFAULT, RuleSet::ALL],
        None,
    );
    push(
        format!("{{'Authorization': 'Bearer {canary}'}}"),
        RuleSet::AUTH_HEADERS,
        &[
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::DEFAULT,
            RuleSet::ALL,
        ],
        None,
    );
    push(
        format!("{{'Cookie': 'session={canary}'}}"),
        RuleSet::COOKIE_HEADERS,
        &[RuleSet::DEFAULT, RuleSet::ALL],
        None,
    );
    push(
        format!("{{\"msg\": \"Authorization: Bearer {canary}\", \"level\": \"INFO\"}}"),
        RuleSet::AUTH_HEADERS,
        &[
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::DEFAULT,
            RuleSet::ALL,
        ],
        None,
    );
    push(
        format!("{{\"msg\": \"request had Cookie: sid={canary}\", \"level\": \"INFO\"}}"),
        RuleSet::COOKIE_HEADERS,
        &[RuleSet::DEFAULT, RuleSet::ALL],
        None,
    );
    push(
        format!("'{{\\\"authorization\\\": \\\"Bearer {canary}\\\"}}'"),
        RuleSet::AUTH_HEADERS,
        &[
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::DEFAULT,
            RuleSet::ALL,
        ],
        None,
    );
    push(
        format!("GET /v1/x?password={canary}&next=1"),
        RuleSet::URI_QUERY_CREDS,
        &[
            RuleSet::URI_QUERY_CREDS_EXTENDED,
            RuleSet::DEFAULT,
            RuleSet::ALL,
        ],
        None,
    );
    push(
        format!("GET /v1/x?token={canary}&next=1"),
        RuleSet::URI_QUERY_CREDS_EXTENDED,
        &[RuleSet::DEFAULT, RuleSet::ALL],
        None,
    );
    push(
        format!("GET /v1/x?Authorization=OpaqueScheme {canary}&next=1"),
        RuleSet::AUTH_HEADERS_STRICT,
        &[RuleSet::ALL],
        None,
    );
    push(
        format!("host=db password='{canary}' user=app"),
        RuleSet::LIBPQ_CONNINFO_CREDS,
        &[RuleSet::DEFAULT, RuleSet::ALL],
        None,
    );
    push(
        format!("Cookie: sid={canary}; Path=/"),
        RuleSet::COOKIE_HEADERS,
        &[RuleSet::DEFAULT, RuleSet::ALL],
        None,
    );
    push(
        format!("access_token=\"{canary}\" next=1"),
        RuleSet::OAUTH_TOKENS,
        &[RuleSet::DEFAULT, RuleSet::ALL],
        None,
    );
    push(
        format!("{{\"x-api-key\": [\"{canary}\", \"{canary}\"], \"user\": \"ada\"}}"),
        RuleSet::API_KEY_HEADERS,
        &[RuleSet::ALL],
        None,
    );
    push(
        format!("{{'x-api-key': ['{canary}'], 'user': 'ada'}}"),
        RuleSet::API_KEY_HEADERS,
        &[RuleSet::ALL],
        None,
    );
    push(
        format!("{{\"authorization\": [\"Bearer {canary}\"], \"user\": \"ada\"}}"),
        RuleSet::AUTH_HEADERS,
        &[
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::DEFAULT,
            RuleSet::ALL,
        ],
        None,
    );
    push(
        format!("{{\"authorization\": [\"Bearer {canary}\", \"CustomScheme {canary}\"]}}"),
        RuleSet::AUTH_HEADERS_STRICT,
        &[RuleSet::ALL],
        None,
    );
    push(
        format!("{{\"set-cookie\": [\"session={canary}; Path=/\"], \"user\": \"ada\"}}"),
        RuleSet::COOKIE_HEADERS,
        &[RuleSet::DEFAULT, RuleSet::ALL],
        None,
    );
    push(
        format!("{{\n  \"x-api-key\": [\n    \"{canary}\"\n  ]\n}}"),
        RuleSet::API_KEY_HEADERS,
        &[RuleSet::ALL],
        None,
    );
    push(
        format!("x-api-key: \"k1\", \"{canary}\""),
        RuleSet::API_KEY_HEADERS,
        &[RuleSet::ALL],
        None,
    );
    push(
        format!("Cookie: theme=\"dark\", session={canary}"),
        RuleSet::COOKIE_HEADERS,
        &[RuleSet::DEFAULT, RuleSet::ALL],
        None,
    );
    push(
        format!("Authorization: CustomScheme k1, \"{canary}\""),
        RuleSet::AUTH_HEADERS_STRICT,
        &[RuleSet::ALL],
        None,
    );
    let auth_header = obfuscate("Authorization", Obfuscation::Between('\u{200B}'));
    let auth_scheme = obfuscate("Bearer", Obfuscation::Between('\u{200B}'));
    push(
        format!("{auth_header}: {auth_scheme} {canary}"),
        RuleSet::AUTH_HEADERS,
        &[
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::DEFAULT,
            RuleSet::ALL,
        ],
        Some(Mode::Strip(StripMode::Minimal)),
    );
    let api_key_header = obfuscate("X-Api-Key", Obfuscation::Between('\u{200B}'));
    push(
        format!("{api_key_header}: {canary}"),
        RuleSet::API_KEY_HEADERS,
        &[RuleSet::ALL],
        Some(Mode::Strip(StripMode::Minimal)),
    );
    frames
}

#[test]
fn explicit_branch_examples_cover_every_generator_family_non_vacuously() {
    let canary = "abcd1234567890abcdef";
    for example in explicit_branch_frames(canary) {
        assert!(example.text.contains(&example.canary), "{example:?}");
        for rules in &example.claiming {
            let redactor = compiled(*rules);
            match example.fold_mode {
                Some(mode) => {
                    let raw = redactor
                        .scrub(&example.text)
                        .expect("raw example scrub runs");
                    assert!(
                        raw.contains(&example.canary),
                        "folded branch example was already masked raw: {:?}",
                        example.text
                    );
                    let out = redactor
                        .scrub_folded(&example.text, mode, mode.folds_fullstop(), None)
                        .expect("folded branch example scrub runs");
                    assert!(
                        !out.contains(&example.canary),
                        "branch example canary survived {mode:?} under {rules:?}: {:?}",
                        example.text
                    );
                    let rendered = fold_impl::fold_with_offsets(
                        out.as_ref(),
                        mode,
                        mode.folds_fullstop(),
                        None,
                        false,
                    )
                    .expect("folded branch example render runs");
                    assert!(
                        !rendered.text.contains(&example.canary),
                        "branch example canary reappeared after folding {mode:?}: {:?}",
                        example.text
                    );
                }
                None => {
                    let log_out = scrub_log_text(&example.text, *rules);
                    assert!(
                        !log_out.contains(&example.canary),
                        "branch example canary survived scrub_log_text under {rules:?}: {:?}",
                        example.text
                    );
                    let out = redactor
                        .scrub(&example.text)
                        .expect("branch example scrub runs");
                    assert!(
                        !out.contains(&example.canary),
                        "branch example canary survived CompiledRedactor::scrub under {rules:?}: {:?}",
                        example.text
                    );
                }
            }
        }
    }

    let line_rules = RuleSet::AUTH_HEADERS
        | RuleSet::AUTH_HEADERS_STRICT
        | RuleSet::COOKIE_HEADERS
        | RuleSet::API_KEY_HEADERS
        | RuleSet::OAUTH_TOKENS
        | RuleSet::URI_QUERY_CREDS_EXTENDED
        | RuleSet::LIBPQ_CONNINFO_CREDS;
    let redactor = compiled(line_rules);
    for line in [
        format!("Authorization: Bearer {canary}"),
        format!("Authorization: CustomScheme {canary}"),
        format!("x-api-key: {canary}"),
        format!("GET /v1/x?access_token={canary}&next=1"),
        format!("host=db password='{canary}' user=app"),
        format!("Set-Cookie: session={canary}; Path=/"),
        format!("access_token=\"{canary}\" next=1"),
        format!("{{\"x-api-key\": [\"{canary}\"], \"user\": \"ada\"}}"),
    ] {
        assert!(line.contains(canary) && !line.contains('\n'), "{line:?}");
        assert!(
            !scrub_log_text(&line, line_rules).contains(canary),
            "single-line branch example survived scrub_log_text: {line:?}"
        );
        let out = redactor
            .scrub(&line)
            .expect("single-line branch example scrub runs");
        assert!(
            !out.contains(canary),
            "single-line branch example survived CompiledRedactor::scrub: {line:?}"
        );
    }
    let obfuscated = format!(
        "{}: Bearer {canary}",
        obfuscate("Authorization", Obfuscation::Between('\u{200B}'))
    );
    for mode in all_modes() {
        let out = redactor
            .scrub_folded(&obfuscated, mode, mode.folds_fullstop(), None)
            .expect("obfuscated single-line example scrub runs");
        assert!(
            !out.contains(canary),
            "obfuscated single-line branch example survived {mode:?}"
        );
    }
}

#[test]
fn printability_mask_lets_renderless_folding_reveal_a_split_token() {
    let canary = "abcd123456";
    let text = "Bearer abcd\u{FFFD}123456".to_owned();
    let split_index = text
        .chars()
        .position(|c| c == '\u{FFFD}')
        .expect("split marker is present");
    let redactor = compiled(RuleSet::BARE_BEARER);
    let masked = redactor
        .scrub_folded_masked(
            &text,
            Mode::Strip(StripMode::Renderless),
            false,
            None,
            &[split_index],
        )
        .expect("masked folded scrub runs");
    assert_eq!(masked.as_ref(), "Bearer ***");
    assert!(!masked.contains(canary));
    let unmasked = redactor
        .scrub_folded_masked(&text, Mode::Strip(StripMode::Renderless), false, None, &[])
        .expect("unmasked folded scrub runs");
    assert!(unmasked.contains('\u{FFFD}'), "{unmasked:?}");
    assert!(!unmasked.contains("***"), "{unmasked:?}");
}

fn deterministic_one_round_text(lane: &str) -> (String, &'static str) {
    const CANARY: &str = "abcd1234567890abcdef";
    let text = match lane {
        "uri_userinfo" => format!("postgres://user:{CANARY}@db.internal/app"),
        "pg_detail_lines" => {
            format!("ok\nDETAIL:  Key (id)=({CANARY}) exists.\nnext")
        }
        "auth_headers" => format!("Authorization: Bearer {CANARY}"),
        "cookie_headers" => format!("Cookie: sid={CANARY}; Path=/"),
        "oauth_tokens" => format!("?access_token={CANARY}&next=1"),
        "jwt_tokens" => {
            format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.{CANARY}")
        }
        "presigned_url_sigs" => {
            format!("https://bucket.s3.amazonaws.com/obj?X-Amz-Signature={CANARY}")
        }
        "uri_query_creds" => format!("GET /v1?password={CANARY}&next=1"),
        "uri_query_creds_extended" => {
            format!("GET /v1?api_key={CANARY}&next=1")
        }
        "libpq_conninfo_creds" => {
            format!("host=db password='{CANARY}' user=app")
        }
        "secret_tokens" => {
            format!("-----BEGIN PRIVATE KEY-----\n{CANARY}\n-----END PRIVATE KEY-----")
        }
        "pem_key_truncated" => format!("-----BEGIN PRIVATE KEY-----\n{CANARY}"),
        "uri_userinfo_full" => format!("https://{CANARY}@host.example/app"),
        "bare_bearer" => format!("Bearer {CANARY}"),
        "uri_query_creds_bare" => format!("token={CANARY}&next=1"),
        "auth_headers_extended" => format!("Authorization: Bearer {CANARY}"),
        "uri_userinfo_passwordless" => format!("https://{CANARY}@host.example/app"),
        "auth_headers_strict" => format!("Authorization: CustomScheme {CANARY}"),
        "bare_bearer_strict" => format!("Bearer {CANARY}"),
        "api_key_headers" => format!("x-api-key: {CANARY}"),
        other => panic!("missing deterministic one-round frame for lane {other}"),
    };
    (text, CANARY)
}

#[test]
fn deterministic_single_lanes_are_one_round_stable_and_claiming() {
    for name in LOG_RULES_ALL_NAMES {
        let (text, canary) = deterministic_one_round_text(name);
        let rules = RuleSet::from_name(name).expect("published log lane name parses");
        let builtin =
            BuiltinRule::Log(LogRule::from_name(name).expect("published log lane name parses"));
        let redactor = one_round_redactor(builtin);
        let label = format!("log:{name}");
        assert_one_round_stable(&text, canary, rules, &label, &redactor)
            .unwrap_or_else(|error| panic!("{error}"));
    }
}

#[test]
fn deterministic_presets_are_one_round_stable_and_claiming() {
    let canary = "abcd1234567890abcdef";
    for (label, rules, text) in [
        (
            "log:default",
            RuleSet::DEFAULT,
            format!("Authorization: Bearer {canary}"),
        ),
        ("log:all", RuleSet::ALL, format!("x-api-key: {canary}")),
    ] {
        let redactor = one_round_redactor(BuiltinRule::LogPreset(rules));
        assert_one_round_stable(&text, canary, rules, label, &redactor)
            .unwrap_or_else(|error| panic!("{error}"));
    }
}

#[test]
fn dropped_pg_detail_line_span_splice_and_report_agree_with_drop() {
    let canary = "abcd1234567890abcdef";
    let text = format!("ok\nDETAIL:  Key (id)=({canary}) exists.\nnext");
    let redactor = one_round_redactor(BuiltinRule::Log(LogRule::PgDetailLines));
    let spans = redactor.find_spans(&text, true).expect("spans run");
    assert!(!spans.is_empty(), "DETAIL line produced no resolved span");
    let scrubbed = redactor.scrub(&text).expect("scrub runs").into_owned();
    assert_eq!(scrubbed, "ok\n\nnext");
    let report = redactor.scrub_report(&text).expect("report runs");
    check_span_splice_and_report(&text, &spans, &scrubbed, &report, |rule| {
        (rule == "one_round").then_some("")
    })
    .expect("dropped span splice and report agree");
}

#[test]
fn one_round_stability_rejects_surviving_canaries_and_mutating_passes() {
    let canary = "abcd1234567890abcdef";
    let text = format!("Authorization: Bearer {canary}");
    let cookie_redactor = one_round_redactor(BuiltinRule::Log(LogRule::CookieHeaders));
    let error = assert_one_round_stable(
        &text,
        canary,
        RuleSet::COOKIE_HEADERS,
        "log:cookie_headers",
        &cookie_redactor,
    )
    .expect_err("a surviving canary is rejected");
    assert!(error.contains("planted canary"), "{error}");

    let mutating = CompiledRedactor::compile(
        vec![literal_rule(
            "mutate",
            0,
            "***",
            Some(Replace::Literal("MUTATED".to_owned())),
        )],
        None,
        None,
    )
    .expect("literal rule compiles");
    let error = assert_one_round_stable(
        &text,
        canary,
        RuleSet::AUTH_HEADERS,
        "log:auth_headers",
        &mutating,
    )
    .expect_err("a mutating one-round pass is rejected");
    assert!(
        error.contains("one-round pass changed converged output"),
        "{error}"
    );
}

#[test]
fn span_splice_and_report_consistency_rejects_corrupted_data() {
    let text = "Authorization: Bearer abcd1234567890abcdef";
    let redactor = one_round_redactor(BuiltinRule::Log(LogRule::AuthHeaders));
    let spans = redactor.find_spans(text, true).expect("spans run");
    let scrubbed = redactor.scrub(text).expect("scrub runs").into_owned();
    let report = redactor.scrub_report(text).expect("report runs");
    let replacement_for = |rule: &str| (rule == "one_round").then_some("***");
    check_span_splice_and_report(text, &spans, &scrubbed, &report, replacement_for)
        .expect("consistent data passes");

    let corrupted = format!("{scrubbed}!");
    let error = check_span_splice_and_report(text, &spans, &corrupted, &report, replacement_for)
        .expect_err("corrupted spliced text is rejected");
    assert!(error.contains("splicing resolved spans"), "{error}");

    let error = check_span_splice_and_report(text, &[], &scrubbed, &report, replacement_for)
        .expect_err("dropped spans are rejected");
    assert!(error.contains("splicing resolved spans"), "{error}");

    let mut shifted = spans.clone();
    shifted[0].start += 1;
    let error = check_span_splice_and_report(text, &shifted, &scrubbed, &report, replacement_for)
        .expect_err("shifted spans are rejected");
    assert!(error.contains("splicing resolved spans"), "{error}");

    let mut report_dropped_span = report.clone();
    report_dropped_span.spans.clear();
    let error = check_span_splice_and_report(
        text,
        &spans,
        &scrubbed,
        &report_dropped_span,
        replacement_for,
    )
    .expect_err("a dropped report span is rejected");
    assert!(error.contains("scrub_report spans"), "{error}");

    let mut report_shifted_span = report.clone();
    report_shifted_span.spans[0].start += 1;
    let error = check_span_splice_and_report(
        text,
        &spans,
        &scrubbed,
        &report_shifted_span,
        replacement_for,
    )
    .expect_err("a shifted report span is rejected");
    assert!(error.contains("scrub_report spans"), "{error}");

    let mut wrong_counts = report.clone();
    wrong_counts.counts = vec![("one_round".to_owned(), 2)];
    let error =
        check_span_splice_and_report(text, &spans, &scrubbed, &wrong_counts, replacement_for)
            .expect_err("mismatched per-rule counts are rejected");
    assert!(error.contains("scrub_report counts"), "{error}");

    let mut wrong_report_text = report.clone();
    wrong_report_text.text.push('!');
    let error =
        check_span_splice_and_report(text, &spans, &scrubbed, &wrong_report_text, replacement_for)
            .expect_err("a report text mismatch is rejected");
    assert!(error.contains("scrub_report text"), "{error}");
}
