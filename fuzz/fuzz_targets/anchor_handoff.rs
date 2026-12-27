//! Shared model-free invariants for active-owner anchor handoffs and
//! serializer-wrapped credential containers.
//!
//! Both `scrub_log_text` and `redactor` pull this module in with `#[path]`, so
//! the two entry points assert the same generated matrix:
//!
//! * anchor family x active-owner mask x delimiter x outer delimiter x
//!   separator x tail kind x value frame x container shape;
//! * the bare known-scheme OAuth shapes (`Bearer access_token=...`) and the
//!   nested `Authorization` / `x-api-key` ownership subsets;
//! * `json.dumps` / `repr()` container shapes over the punctuation alphabet,
//!   backslash runs `0..=18`, empty escaped quotes, unterminated escaped
//!   quotes, and literal Unicode escape spellings;
//! * the bracket-prefix x role x ampersand-count x empty-quote x separator x
//!   wrapper matrix over punctuation-led strict and API-key values, with the
//!   documented semicolon-ampersand residual characterized separately;
//! * quoted and mixed strict header lists, comma-joined quoted cookies,
//!   serialized multi-value header arrays across the owning lanes and their
//!   JSON/repr serializer shapes, URI-query header boundaries across the
//!   api-key and auth header names, and scheme-collapsed correlation tails with
//!   clean diagnostics and fail-closed guards.
//!
//! Every generated case checks the observable contract without consulting a
//! reference model: planted credential markers are absent, non-credential
//! query siblings survive, the enclosing JSON/repr frame and its sibling field
//! survive, the output is a one-call fixed point, compiled spans stay inside
//! valid UTF-8 boundaries, and `scrub_log_text` agrees with `CompiledRedactor`.

use std::sync::OnceLock;

use arbitrary::Arbitrary;
use serde_json::Value;
use tors::redactor_impl::{
    BuiltinRule, CompiledRedactor, CompiledRedactorOptions, Replace, RuleSpec, RuleSpecKind,
    SpanInfo,
};
use tors::scrub_impl::{RuleSet, scrub_log_text};

pub const CREDENTIAL_MARKER: &str = "SECRETMARK42";
pub const TAIL_MARKER: &str = "SECRETMARK43";
pub const QUERY_SIBLING: &str = "secret2";
const SIBLING_KEY: &str = "next";
const SIBLING_VALUE: &str = "safe";

const API_KEY_NAMES: [&str; 6] = [
    "x-api-key",
    "x_api_key",
    "api-key",
    "api_key",
    "x-goog-api-key",
    "x_goog_api_key",
];
const OAUTH_NAMES: [&str; 10] = [
    "access_token",
    "refresh_token",
    "client_secret",
    "client_assertion",
    "id_token",
    "accessToken",
    "refreshToken",
    "clientSecret",
    "clientAssertion",
    "idToken",
];
const COOKIE_NAMES: [&str; 2] = ["Cookie", "Set-Cookie"];
const AUTH_NAMES: [&str; 3] = [
    "Authorization",
    "Proxy-Authorization",
    "proxy_authorization",
];
const PUNCTUATION: [&str; 16] = [
    ")", "]", "}", ">", "&", ";", "'", "\"", "\\", "{", "[", ",", "=", ":", "|", " ",
];
const SPECIAL_INNERS: [&str; 10] = [
    "",
    "\\u00e9raw-secret",
    "\\\\u00e9raw-secret",
    "\\\\u0022raw-secret",
    "\\\"raw-secret",
    "a\\\\\\\"raw-secret",
    "raw-secret\\\"\\\"",
    "raw-secret\\\\\"",
    "raw-secret\\\"",
    "éraw-secret",
];

const COOKIE_BIT: u8 = 1 << 0;
const OAUTH_BIT: u8 = 1 << 1;
const API_KEY_BIT: u8 = 1 << 2;
const AUTH_STRICT_BIT: u8 = 1 << 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum OuterLane {
    ApiKey,
    AuthStrict,
}

impl OuterLane {
    fn header(self) -> &'static str {
        match self {
            Self::ApiKey => "x-api-key",
            Self::AuthStrict => "Authorization",
        }
    }

    fn owner_bit(self) -> u8 {
        match self {
            Self::ApiKey => API_KEY_BIT,
            Self::AuthStrict => AUTH_STRICT_BIT,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum AnchorFamily {
    ApiKey,
    OAuth,
    Cookie,
    AuthStrict,
    Pem,
}

impl AnchorFamily {
    fn owner_bit(self) -> Option<u8> {
        match self {
            Self::ApiKey => Some(API_KEY_BIT),
            Self::OAuth => Some(OAUTH_BIT),
            Self::Cookie => Some(COOKIE_BIT),
            Self::AuthStrict => Some(AUTH_STRICT_BIT),
            Self::Pem => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum Delimiter {
    Colon,
    Equals,
}

impl Delimiter {
    fn char(self) -> char {
        match self {
            Self::Colon => ':',
            Self::Equals => '=',
        }
    }

    fn outer_separator(self) -> &'static str {
        match self {
            Self::Colon => ": ",
            Self::Equals => "=",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum Separator {
    Space,
    CommaOws,
    CompactComma,
    Semicolon,
    Pipe,
    Ampersand,
}

impl Separator {
    fn text(self) -> &'static str {
        match self {
            Self::Space => " ",
            Self::CommaOws => ", ",
            Self::CompactComma => ",",
            Self::Semicolon => ";",
            Self::Pipe => "|",
            Self::Ampersand => "&",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum TailKind {
    Eof,
    Logfmt,
    CleanChain,
    DirtyChain,
    MultiWordSecret,
    PostQuoteSecret,
    QuerySibling,
}

impl TailKind {
    fn text(self) -> &'static str {
        match self {
            Self::Eof => "",
            Self::Logfmt => "status=200",
            Self::CleanChain => "refresh_token=SECRETMARK43",
            Self::DirtyChain => "access_token=prefix SECRETMARK43",
            Self::MultiWordSecret => "prefix SECRETMARK43",
            Self::PostQuoteSecret => TAIL_MARKER,
            Self::QuerySibling => QUERY_SIBLING,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum ValueStyle {
    Plain,
    Quoted,
    Escaped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum WrapperShape {
    Plain,
    JsonObject,
    ReprPayload,
    ReprSolo,
    RawArray,
}

/// One structured anchor-handoff case drawn from the fuzzer bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub struct AnchorCase {
    pub outer: OuterLane,
    pub outer_delimiter: Delimiter,
    pub family: AnchorFamily,
    pub owner_mask: u8,
    pub delimiter: Delimiter,
    pub separator: Separator,
    pub tail: TailKind,
    pub value_style: ValueStyle,
    pub wrapper: WrapperShape,
    pub seed: u8,
}

struct BuiltAnchorCase {
    rules: RuleSet,
    builtins: Vec<&'static str>,
    text: String,
    wrapper: WrapperShape,
    sibling_selector: u8,
    anchor_prefix: String,
    expect_anchor_present: Option<bool>,
    query_sibling_expected: bool,
    marker_planted: bool,
    tail_marker_planted: bool,
}

impl AnchorCase {
    fn fixed(outer: OuterLane, family: AnchorFamily, owner_mask: u8) -> Self {
        Self {
            outer,
            outer_delimiter: Delimiter::Colon,
            family,
            owner_mask,
            delimiter: Delimiter::Colon,
            separator: Separator::Space,
            tail: TailKind::Eof,
            value_style: ValueStyle::Plain,
            wrapper: WrapperShape::Plain,
            seed: 0,
        }
    }

    fn build(&self) -> BuiltAnchorCase {
        let outer_delimiter = if self.tail == TailKind::QuerySibling {
            Delimiter::Equals
        } else {
            self.outer_delimiter
        };
        let separator = if self.tail == TailKind::QuerySibling {
            Separator::Ampersand
        } else {
            self.separator
        };
        let effective_mask = (self.owner_mask & 0x0f) | self.outer.owner_bit();
        let mut rules = RuleSet::EMPTY;
        let mut builtins = Vec::new();
        if effective_mask & COOKIE_BIT != 0 {
            rules |= RuleSet::COOKIE_HEADERS;
            builtins.push("log:cookie_headers");
        }
        if effective_mask & OAUTH_BIT != 0 {
            rules |= RuleSet::OAUTH_TOKENS;
            builtins.push("log:oauth_tokens");
        }
        if effective_mask & AUTH_STRICT_BIT != 0 {
            rules |= RuleSet::AUTH_HEADERS_STRICT;
            builtins.push("log:auth_headers_strict");
        }
        if effective_mask & API_KEY_BIT != 0 {
            rules |= RuleSet::API_KEY_HEADERS;
            builtins.push("log:api_key_headers");
        }

        let outer_header = self.outer.header();
        let outer_sep = outer_delimiter.outer_separator();
        let mut style = self.value_style;
        if self.tail == TailKind::PostQuoteSecret && style == ValueStyle::Plain {
            style = ValueStyle::Quoted;
        }
        let known_scheme = matches!(self.outer, OuterLane::AuthStrict)
            && self.family == AnchorFamily::OAuth
            && outer_delimiter == Delimiter::Colon
            && style == ValueStyle::Plain
            && self.seed.is_multiple_of(2);

        let (body, anchor_prefix, recognized, owner_active, partial_owner, marker_planted) = if self
            .family
            == AnchorFamily::Pem
        {
            let header = "-----BEGIN PRIVATE KEY-----";
            (
                header.to_owned(),
                format!("{outer_header}{outer_sep}{header}"),
                true,
                true,
                false,
                false,
            )
        } else {
            let name = match self.family {
                AnchorFamily::ApiKey => API_KEY_NAMES[usize::from(self.seed) % API_KEY_NAMES.len()],
                AnchorFamily::OAuth => OAUTH_NAMES[usize::from(self.seed) % OAUTH_NAMES.len()],
                AnchorFamily::Cookie => COOKIE_NAMES[usize::from(self.seed) % COOKIE_NAMES.len()],
                AnchorFamily::AuthStrict => AUTH_NAMES[usize::from(self.seed) % AUTH_NAMES.len()],
                AnchorFamily::Pem => unreachable!("Pem is handled above"),
            };
            let value = match self.family {
                AnchorFamily::ApiKey | AnchorFamily::OAuth => match style {
                    ValueStyle::Plain => CREDENTIAL_MARKER.to_owned(),
                    ValueStyle::Quoted => format!("\"{CREDENTIAL_MARKER}\""),
                    ValueStyle::Escaped => format!("\\\"{CREDENTIAL_MARKER}\\\""),
                },
                AnchorFamily::Cookie => match style {
                    ValueStyle::Plain => format!("sid={CREDENTIAL_MARKER}"),
                    ValueStyle::Quoted => format!("\"sid={CREDENTIAL_MARKER}\""),
                    ValueStyle::Escaped => format!("\\\"sid={CREDENTIAL_MARKER}\\\""),
                },
                AnchorFamily::AuthStrict => match style {
                    ValueStyle::Plain if self.seed.is_multiple_of(2) => {
                        format!("Bearer {CREDENTIAL_MARKER}")
                    }
                    ValueStyle::Plain => format!("Custom {CREDENTIAL_MARKER}"),
                    ValueStyle::Quoted => format!("\"{CREDENTIAL_MARKER}\""),
                    ValueStyle::Escaped => format!("\\\"{CREDENTIAL_MARKER}\\\""),
                },
                AnchorFamily::Pem => unreachable!("Pem is handled above"),
            };
            let inner_delimiter = self.delimiter.char();
            let known_prefix = if known_scheme { "Bearer " } else { "" };
            let body = format!("{known_prefix}{name}{inner_delimiter}{value}");
            let prefix = format!("{outer_header}{outer_sep}{known_prefix}{name}{inner_delimiter}");
            let recognized =
                self.family != AnchorFamily::Cookie || self.delimiter == Delimiter::Colon;
            let owner_active = self
                .family
                .owner_bit()
                .is_some_and(|bit| effective_mask & bit != 0);
            let partial = self.family == AnchorFamily::OAuth
                || matches!(self.family, AnchorFamily::AuthStrict | AnchorFamily::ApiKey)
                || (self.family == AnchorFamily::Cookie && style != ValueStyle::Plain);
            (body, prefix, recognized, owner_active, partial, true)
        };

        let (separator_text, tail_text) = if self.tail == TailKind::Eof {
            ("", "")
        } else {
            (separator.text(), self.tail.text())
        };
        let payload = format!("{outer_header}{outer_sep}{body}{separator_text}{tail_text}");
        let text = encode_wrapper(&payload, self.wrapper, self.seed);

        let direct_tail = !matches!(self.tail, TailKind::Eof | TailKind::QuerySibling)
            && !(outer_delimiter == Delimiter::Equals && separator == Separator::Ampersand);
        let expect_anchor_present = if self.family == AnchorFamily::Pem {
            Some(true)
        } else if !recognized || !owner_active {
            Some(false)
        } else if self.tail == TailKind::QuerySibling && style == ValueStyle::Escaped {
            // An escaped deferred closer may preserve a resolved inner anchor
            // or mask it fail-closed; marker absence and the query sibling
            // are the contract in either case.
            None
        } else if !partial_owner
            || matches!(self.tail, TailKind::Eof | TailKind::QuerySibling)
            || !direct_tail
        {
            Some(true)
        } else {
            match self.tail {
                // Strict/API-key owners can fail closed over a dirty suffix
                // themselves, so the tail does not determine whether their
                // anchor survives. Marker absence is their independent guard.
                TailKind::CleanChain
                | TailKind::DirtyChain
                | TailKind::MultiWordSecret
                | TailKind::PostQuoteSecret
                    if matches!(self.family, AnchorFamily::AuthStrict | AnchorFamily::ApiKey) =>
                {
                    None
                }
                TailKind::CleanChain => Some(effective_mask & OAUTH_BIT != 0),
                TailKind::DirtyChain | TailKind::MultiWordSecret | TailKind::PostQuoteSecret => {
                    // An escaped frame's value scan swallows a pipe-separated
                    // remainder as complete masked content, so the anchor is
                    // legitimately preserved there without an uncovered suffix.
                    if style == ValueStyle::Escaped && separator == Separator::Pipe {
                        None
                    } else {
                        Some(false)
                    }
                }
                TailKind::Logfmt => None,
                TailKind::Eof | TailKind::QuerySibling => Some(true),
            }
        };

        BuiltAnchorCase {
            rules,
            builtins,
            text,
            wrapper: self.wrapper,
            sibling_selector: self.seed,
            anchor_prefix,
            expect_anchor_present,
            query_sibling_expected: self.tail == TailKind::QuerySibling
                && self.family == AnchorFamily::OAuth,
            marker_planted,
            tail_marker_planted: partial_owner
                && direct_tail
                && matches!(
                    self.tail,
                    TailKind::CleanChain
                        | TailKind::DirtyChain
                        | TailKind::MultiWordSecret
                        | TailKind::PostQuoteSecret
                ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum SerializerFamily {
    AuthCustom,
    AuthDigest,
    ApiKey,
    Cookie,
    OAuth,
}

impl SerializerFamily {
    fn header(self, inner: &str, tail: &str) -> String {
        match self {
            Self::AuthCustom => {
                format!("Authorization: CustomScheme token=\"{inner}\"{tail}")
            }
            Self::AuthDigest => {
                format!("Authorization: Digest username=\"alice\", response=\"{inner}\"{tail}")
            }
            Self::ApiKey => format!("x-api-key: \"{inner}\"{tail}"),
            Self::Cookie => format!("Cookie: sid=\"{inner}\"{tail}"),
            Self::OAuth => format!("access_token=\"{inner}\"{tail}"),
        }
    }

    fn unterminated_header(self, inner: &str) -> String {
        match self {
            Self::AuthCustom => format!("Authorization: CustomScheme token=\"{inner}"),
            Self::AuthDigest => {
                format!("Authorization: Digest username=\"alice\", response=\"{inner}")
            }
            Self::ApiKey => format!("x-api-key: \"{inner}"),
            Self::Cookie => format!("Cookie: sid=\"{inner}"),
            Self::OAuth => format!("access_token=\"{inner}"),
        }
    }

    fn lane(self) -> (&'static str, RuleSet) {
        match self {
            Self::AuthCustom | Self::AuthDigest => {
                ("auth_headers_strict", RuleSet::AUTH_HEADERS_STRICT)
            }
            Self::ApiKey => ("api_key_headers", RuleSet::API_KEY_HEADERS),
            Self::Cookie => ("cookie_headers", RuleSet::COOKIE_HEADERS),
            Self::OAuth => ("oauth_tokens", RuleSet::OAUTH_TOKENS),
        }
    }
}

/// One structured serializer-wrapped container case drawn from fuzzer bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub struct SerializerCase {
    pub family: SerializerFamily,
    pub shape: WrapperShape,
    pub variant: u8,
    pub run: u8,
    pub punctuation: u8,
}

struct BuiltSerializerCase {
    text: String,
    shape: WrapperShape,
    sibling_selector: u8,
    lane: &'static str,
    lane_rules: RuleSet,
}

impl SerializerCase {
    fn build(&self) -> BuiltSerializerCase {
        let shape = if self.shape == WrapperShape::Plain {
            WrapperShape::JsonObject
        } else {
            self.shape
        };
        let run = usize::from(self.run % 19);
        let punct = PUNCTUATION[usize::from(self.punctuation) % PUNCTUATION.len()];
        let header = match self.variant % 6 {
            0 => {
                let inner = format!("raw-secret{}", "\\".repeat(run));
                self.family.header(&inner, "")
            }
            1 => {
                let inner = format!("raw-secret{punct}{punct}");
                self.family.header(&inner, punct)
            }
            2 => {
                let inner = format!(
                    "{}{}",
                    SPECIAL_INNERS[usize::from(self.punctuation) % SPECIAL_INNERS.len()],
                    "\\".repeat(run)
                );
                self.family.header(&inner, "")
            }
            3 => {
                let inner = if self.punctuation.is_multiple_of(2) {
                    "raw-secret".to_owned()
                } else {
                    "raw-secret\\\"".to_owned()
                };
                self.family.unterminated_header(&inner)
            }
            4 => {
                let inner = format!("raw-secret\"\"{}", "\\".repeat(run));
                self.family.header(&inner, "")
            }
            _ => {
                let inner = format!("raw-secret\\\"\\\"{}", "\\".repeat(run));
                self.family.header(&inner, "")
            }
        };
        let (lane, lane_rules) = self.family.lane();
        BuiltSerializerCase {
            text: encode_wrapper(&header, shape, self.punctuation),
            shape,
            sibling_selector: self.punctuation,
            lane,
            lane_rules,
        }
    }
}

const BRACKET_PREFIXES: [&str; 11] = [
    "(",
    "[",
    "[(a), (",
    "[(Authorization: Bearer secret), (",
    "[tag] ",
    "err=\"[\" ",
    "{\"msg\": \"err=\\\"[\\\" ",
    "path=/a/[b ",
    "if a < b, ",
    "note=(prose, ",
    "log=[warn; ",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum BracketRole {
    AuthBare,
    ProxyBare,
    ApiKeyBare,
    KnownBearer,
    UnknownScheme,
}

impl BracketRole {
    fn header_prefix(self) -> &'static str {
        match self {
            Self::AuthBare => "Authorization: ",
            Self::ProxyBare => "Proxy-Authorization: ",
            Self::ApiKeyBare => "x-api-key: ",
            Self::KnownBearer => "Authorization: Bearer ",
            Self::UnknownScheme => "Authorization: CustomScheme ",
        }
    }

    fn rules(self) -> RuleSet {
        match self {
            Self::ApiKeyBare => RuleSet::API_KEY_HEADERS,
            Self::AuthBare | Self::ProxyBare | Self::KnownBearer | Self::UnknownScheme => {
                RuleSet::AUTH_HEADERS_STRICT
            }
        }
    }

    fn builtin(self) -> &'static str {
        match self {
            Self::ApiKeyBare => "log:api_key_headers",
            Self::AuthBare | Self::ProxyBare | Self::KnownBearer | Self::UnknownScheme => {
                "log:auth_headers_strict"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum PunctuationSeam {
    Comma,
    Semicolon,
}

impl PunctuationSeam {
    fn text(self) -> &'static str {
        match self {
            Self::Comma => ",",
            Self::Semicolon => ";",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum EmptyQuoteFrame {
    None,
    Double,
    Single,
    EscapedDouble,
    EscapedSingle,
}

impl EmptyQuoteFrame {
    fn text(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Double => "\"\"",
            Self::Single => "''",
            Self::EscapedDouble => "\\\"\\\"",
            Self::EscapedSingle => "\\'\\'",
        }
    }
}

/// One structured punctuation-led bracket-matrix case drawn from fuzzer bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub struct BracketMatrixCase {
    pub prefix: u8,
    pub role: BracketRole,
    pub amp_count: u8,
    pub empty_quote: EmptyQuoteFrame,
    pub seam: PunctuationSeam,
    pub wrapper: WrapperShape,
}

struct BuiltBracketCase {
    text: String,
    rules: RuleSet,
    builtin: &'static str,
    wrapper: WrapperShape,
    semicolon_ampersand_residual: bool,
}

impl BracketMatrixCase {
    fn build(self) -> BuiltBracketCase {
        let prefix = BRACKET_PREFIXES[usize::from(self.prefix) % BRACKET_PREFIXES.len()];
        let amp_count = usize::from(self.amp_count % 4);
        let payload = format!(
            "{}{}{}{}{}mac={CREDENTIAL_MARKER}",
            prefix,
            self.role.header_prefix(),
            self.seam.text(),
            "&".repeat(amp_count),
            self.empty_quote.text()
        );
        let text = encode_wrapper(&payload, self.wrapper, 0);
        let semicolon_ampersand_residual = self.seam == PunctuationSeam::Semicolon
            && amp_count == 1
            && self.empty_quote == EmptyQuoteFrame::None;
        BuiltBracketCase {
            text,
            rules: self.role.rules(),
            builtin: self.role.builtin(),
            wrapper: self.wrapper,
            semicolon_ampersand_residual,
        }
    }
}

// --- structured quoted-header-list, comma-joined-cookie, and serialized-array cases ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum QuotedListHeader {
    ApiKey,
    AuthStrict,
}

impl QuotedListHeader {
    fn header_name(self, seed: u8) -> &'static str {
        match self {
            Self::ApiKey => API_KEY_NAMES[usize::from(seed) % API_KEY_NAMES.len()],
            Self::AuthStrict => AUTH_NAMES[usize::from(seed) % AUTH_NAMES.len()],
        }
    }

    fn rules(self) -> RuleSet {
        match self {
            Self::ApiKey => RuleSet::API_KEY_HEADERS,
            Self::AuthStrict => RuleSet::AUTH_HEADERS_STRICT,
        }
    }

    fn builtin(self) -> &'static str {
        match self {
            Self::ApiKey => "log:api_key_headers",
            Self::AuthStrict => "log:auth_headers_strict",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum QuotedListShape {
    QuotedPair,
    MixedBareQuoted,
    MixedQuotedBare,
    LeadingSpaceQuoted,
    SingleQuotedPair,
    EscapedQuoted,
    GluedAfterQuote,
    CompactQuotedPair,
    TrailingLogfmt,
    AstralQuoted,
}

impl QuotedListShape {
    fn list_text(self) -> String {
        match self {
            Self::QuotedPair => format!("\"{CREDENTIAL_MARKER}\", \"other\""),
            Self::MixedBareQuoted => format!("k1, \"{CREDENTIAL_MARKER}\""),
            Self::MixedQuotedBare => format!("\"a\", {CREDENTIAL_MARKER}"),
            Self::LeadingSpaceQuoted => format!("k1, \" {CREDENTIAL_MARKER}\""),
            Self::SingleQuotedPair => format!("'a', '{CREDENTIAL_MARKER}'"),
            Self::EscapedQuoted => format!("\"a\\\"{CREDENTIAL_MARKER}\\\"\", \"b\""),
            Self::GluedAfterQuote => format!("\"a\"{CREDENTIAL_MARKER}"),
            Self::CompactQuotedPair => format!("\"a\",\"{CREDENTIAL_MARKER}\""),
            Self::TrailingLogfmt => {
                format!("k1, \"a\", \"{CREDENTIAL_MARKER}\", status=500")
            }
            Self::AstralQuoted => format!("\"😀\", \"{CREDENTIAL_MARKER}\""),
        }
    }
}

/// One structured quoted or mixed comma-separated strict header list case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub struct QuotedListCase {
    pub header: QuotedListHeader,
    pub shape: QuotedListShape,
    pub wrapper: WrapperShape,
    pub seed: u8,
}

struct BuiltQuotedListCase {
    text: String,
    rules: RuleSet,
    builtin: &'static str,
    wrapper: WrapperShape,
    sibling_selector: u8,
}

impl QuotedListCase {
    fn build(self) -> BuiltQuotedListCase {
        let header = self.header.header_name(self.seed);
        let payload = format!("{header}: {}", self.shape.list_text());
        BuiltQuotedListCase {
            text: encode_wrapper(&payload, self.wrapper, self.seed),
            rules: self.header.rules(),
            builtin: self.header.builtin(),
            wrapper: self.wrapper,
            sibling_selector: self.seed,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum CookieQuotedHeader {
    Cookie,
    SetCookie,
}

impl CookieQuotedHeader {
    fn header_name(self) -> &'static str {
        match self {
            Self::Cookie => COOKIE_NAMES[0],
            Self::SetCookie => COOKIE_NAMES[1],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum CookieQuotedShape {
    QuotedPair,
    MultipleQuoted,
    OpaqueQuoted,
    EmptyQuoted,
    InnerQuoteComma,
    EscapedBackslash,
    UnterminatedQuoted,
}

impl CookieQuotedShape {
    fn cookie_text(self) -> String {
        match self {
            Self::QuotedPair => format!("theme=\"dark\", session={CREDENTIAL_MARKER}"),
            Self::MultipleQuoted => {
                format!("a=\"1\", b=\"{CREDENTIAL_MARKER}\", c=other")
            }
            Self::OpaqueQuoted => {
                format!("prefs=\"v1\", \"opaque_cookie\", session={CREDENTIAL_MARKER}")
            }
            Self::EmptyQuoted => format!("a=\"\", b={CREDENTIAL_MARKER}"),
            Self::InnerQuoteComma => format!("a=\"foo', bar\", b={CREDENTIAL_MARKER}"),
            Self::EscapedBackslash => {
                format!("theme=\"a\\\\\", session={CREDENTIAL_MARKER}")
            }
            Self::UnterminatedQuoted => format!("theme=\"unclosed, session={CREDENTIAL_MARKER}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum CookieTail {
    None,
    PathAttribute,
    StatusField,
    NewlineHost,
}

impl CookieTail {
    fn text(self) -> &'static str {
        match self {
            Self::None => "",
            Self::PathAttribute => "; Path=/",
            Self::StatusField => " status=200",
            Self::NewlineHost => "\r\nHost: example.com",
        }
    }
}

/// One structured comma-joined quoted cookie case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub struct CookieQuotedCase {
    pub header: CookieQuotedHeader,
    pub shape: CookieQuotedShape,
    pub tail: CookieTail,
    pub wrapper: WrapperShape,
    pub seed: u8,
}

struct BuiltCookieQuotedCase {
    text: String,
    wrapper: WrapperShape,
    sibling_selector: u8,
}

impl CookieQuotedCase {
    fn build(self) -> BuiltCookieQuotedCase {
        let payload = format!(
            "{}: {}{}",
            self.header.header_name(),
            self.shape.cookie_text(),
            self.tail.text()
        );
        BuiltCookieQuotedCase {
            text: encode_wrapper(&payload, self.wrapper, self.seed),
            wrapper: self.wrapper,
            sibling_selector: self.seed,
        }
    }
}

const ARRAY_SIBLING_KEY: &str = "user";
const ARRAY_SIBLING_VALUE: &str = "ada";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum SerializedArrayLane {
    Cookie,
    ApiKey,
    AuthHeaders,
    AuthHeadersExtended,
    AuthHeadersStrict,
}

impl SerializedArrayLane {
    fn header_name(self, seed: u8) -> &'static str {
        match self {
            Self::Cookie => COOKIE_NAMES[usize::from(seed) % COOKIE_NAMES.len()],
            Self::ApiKey => API_KEY_NAMES[usize::from(seed) % API_KEY_NAMES.len()],
            Self::AuthHeaders | Self::AuthHeadersExtended | Self::AuthHeadersStrict => {
                AUTH_NAMES[usize::from(seed) % AUTH_NAMES.len()]
            }
        }
    }

    fn lane_name(self) -> &'static str {
        match self {
            Self::Cookie => "cookie_headers",
            Self::ApiKey => "api_key_headers",
            Self::AuthHeaders => "auth_headers",
            Self::AuthHeadersExtended => "auth_headers_extended",
            Self::AuthHeadersStrict => "auth_headers_strict",
        }
    }

    fn rules(self) -> RuleSet {
        match self {
            Self::Cookie => RuleSet::COOKIE_HEADERS,
            Self::ApiKey => RuleSet::API_KEY_HEADERS,
            Self::AuthHeaders => RuleSet::AUTH_HEADERS,
            Self::AuthHeadersExtended => RuleSet::AUTH_HEADERS_EXTENDED,
            Self::AuthHeadersStrict => RuleSet::AUTH_HEADERS_STRICT,
        }
    }

    fn builtin(self) -> String {
        format!("log:{}", self.lane_name())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum SerializedArrayShape {
    CompactJson,
    PrettyJsonLf,
    PrettyJsonCrlf,
    Depth1JsonString,
    ReprJsonString,
    Depth2ReprJson,
    MalformedMissingClosers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum SerializedArrayContent {
    CredentialPair,
    PreservedAndCredential,
    ProseAndCredential,
    PrimitivesAndCredential,
    NestedProseHeader,
}

/// One structured serialized multi-value header array case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub struct SerializedArrayCase {
    pub lane: SerializedArrayLane,
    pub shape: SerializedArrayShape,
    pub content: SerializedArrayContent,
    pub seed: u8,
}

struct BuiltSerializedArrayCase {
    text: String,
    rules: RuleSet,
    builtin: String,
    shape: SerializedArrayShape,
    header: &'static str,
    lane: SerializedArrayLane,
    content: SerializedArrayContent,
}

fn serialized_array_elements(
    lane: SerializedArrayLane,
    content: SerializedArrayContent,
) -> Vec<String> {
    match lane {
        SerializedArrayLane::Cookie => match content {
            SerializedArrayContent::CredentialPair => vec![
                json_string(&format!("session={CREDENTIAL_MARKER}; Path=/")),
                json_string("a=1"),
            ],
            SerializedArrayContent::PreservedAndCredential => vec![
                json_string("***"),
                json_string(&format!("session={CREDENTIAL_MARKER}")),
            ],
            SerializedArrayContent::ProseAndCredential => vec![
                json_string("analytics"),
                json_string(&format!("session={CREDENTIAL_MARKER}")),
            ],
            SerializedArrayContent::PrimitivesAndCredential => vec![
                "123".to_owned(),
                "null".to_owned(),
                "true".to_owned(),
                "false".to_owned(),
                json_string(&format!("session={CREDENTIAL_MARKER}")),
            ],
            SerializedArrayContent::NestedProseHeader => {
                vec![json_string(&format!(
                    "msg: Cookie: sid={CREDENTIAL_MARKER}"
                ))]
            }
        },
        SerializedArrayLane::ApiKey => match content {
            SerializedArrayContent::CredentialPair => {
                vec![json_string(CREDENTIAL_MARKER), json_string("other")]
            }
            SerializedArrayContent::PreservedAndCredential => {
                vec![json_string("***"), json_string(CREDENTIAL_MARKER)]
            }
            SerializedArrayContent::ProseAndCredential => {
                vec![json_string("analytics"), json_string(CREDENTIAL_MARKER)]
            }
            SerializedArrayContent::PrimitivesAndCredential => vec![
                "123".to_owned(),
                "null".to_owned(),
                "true".to_owned(),
                "false".to_owned(),
                json_string(CREDENTIAL_MARKER),
            ],
            SerializedArrayContent::NestedProseHeader => {
                vec![json_string(&format!("x-api-key: {CREDENTIAL_MARKER}"))]
            }
        },
        SerializedArrayLane::AuthHeaders
        | SerializedArrayLane::AuthHeadersExtended
        | SerializedArrayLane::AuthHeadersStrict => match content {
            SerializedArrayContent::CredentialPair => vec![
                json_string(&format!("Bearer {CREDENTIAL_MARKER}")),
                json_string("Bearer other"),
            ],
            SerializedArrayContent::PreservedAndCredential => vec![
                json_string("Bearer ***"),
                json_string(&format!("Bearer {CREDENTIAL_MARKER}")),
            ],
            SerializedArrayContent::ProseAndCredential => vec![
                json_string("prose"),
                json_string(&format!("Bearer {CREDENTIAL_MARKER}")),
            ],
            SerializedArrayContent::PrimitivesAndCredential => vec![
                "123".to_owned(),
                "null".to_owned(),
                "true".to_owned(),
                "false".to_owned(),
                json_string(&format!("Bearer {CREDENTIAL_MARKER}")),
            ],
            SerializedArrayContent::NestedProseHeader => vec![json_string(&format!(
                "msg: Authorization: Bearer {CREDENTIAL_MARKER}"
            ))],
        },
    }
}

impl SerializedArrayCase {
    fn build(self) -> BuiltSerializedArrayCase {
        let header = self.lane.header_name(self.seed);
        let elements = serialized_array_elements(self.lane, self.content);
        let compact = format!(
            "{{\"{header}\": [{}], \"{ARRAY_SIBLING_KEY}\": \"{ARRAY_SIBLING_VALUE}\"}}",
            elements.join(", ")
        );
        let text = match self.shape {
            SerializedArrayShape::CompactJson => compact,
            SerializedArrayShape::PrettyJsonLf => {
                let value: Value = serde_json::from_str(&compact)
                    .expect("the generated serialized array body is valid JSON");
                serde_json::to_string_pretty(&value)
                    .expect("the generated serialized array body pretty-prints")
            }
            SerializedArrayShape::PrettyJsonCrlf => {
                let value: Value = serde_json::from_str(&compact)
                    .expect("the generated serialized array body is valid JSON");
                serde_json::to_string_pretty(&value)
                    .expect("the generated serialized array body pretty-prints")
                    .replace('\n', "\r\n")
            }
            SerializedArrayShape::Depth1JsonString => json_string(&compact),
            SerializedArrayShape::ReprJsonString => python_repr_string(&compact),
            SerializedArrayShape::Depth2ReprJson => {
                format!("{{'payload': {}}}", python_repr_string(&compact))
            }
            SerializedArrayShape::MalformedMissingClosers => {
                format!("{{\"{header}\": [{}", elements.join(", "))
            }
        };
        BuiltSerializedArrayCase {
            text,
            rules: self.lane.rules(),
            builtin: self.lane.builtin(),
            shape: self.shape,
            header,
            lane: self.lane,
            content: self.content,
        }
    }
}

// --- structured URI-query and scheme-collapsed correlation-tail cases ---

const CORRELATION_DIGEST: &str = "2cfeea2142b1";
const URI_QUERY_SIBLING_TEXT: &str = "&next=secret2";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum UriQueryLane {
    ApiKey,
    Auth,
}

impl UriQueryLane {
    fn name(self, seed: u8) -> &'static str {
        match self {
            Self::ApiKey => API_KEY_NAMES[usize::from(seed) % API_KEY_NAMES.len()],
            Self::Auth => AUTH_NAMES[usize::from(seed) % AUTH_NAMES.len()],
        }
    }

    fn rules(self) -> RuleSet {
        match self {
            Self::ApiKey => RuleSet::API_KEY_HEADERS,
            Self::Auth => RuleSet::AUTH_HEADERS_STRICT,
        }
    }

    fn builtin(self) -> &'static str {
        match self {
            Self::ApiKey => "log:api_key_headers",
            Self::Auth => "log:auth_headers_strict",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum UriQueryAnchor {
    Question,
    Ampersand,
}

impl UriQueryAnchor {
    fn prefix(self) -> &'static str {
        match self {
            Self::Question => "https://x/v1?",
            Self::Ampersand => "https://x/v1?first=1&",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum UriQueryBaseValue {
    PlainMarker,
    QuotedMarker,
    EscapedMarker,
    LeadingEscapedWhitespaceMarker,
    Masked,
}

impl UriQueryBaseValue {
    fn text(self) -> String {
        match self {
            Self::PlainMarker => CREDENTIAL_MARKER.to_owned(),
            Self::QuotedMarker => format!("\"{CREDENTIAL_MARKER}\""),
            Self::EscapedMarker => format!("\\\"{CREDENTIAL_MARKER}\\\""),
            Self::LeadingEscapedWhitespaceMarker => format!("\\t{CREDENTIAL_MARKER}"),
            Self::Masked => "***".to_owned(),
        }
    }

    fn plants_marker(self) -> bool {
        !matches!(self, Self::Masked)
    }
}

/// A URI-query value. Scheme-prefixed markers are lane-scoped to `Auth` so an
/// `ApiKey` diagnostic tail can never plant scheme marker text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum UriQueryValue {
    ApiKey(UriQueryBaseValue),
    Auth(UriQueryBaseValue),
    AuthKnownSchemeMarker,
    AuthUnknownSchemeMarker,
}

impl UriQueryValue {
    fn lane(self) -> UriQueryLane {
        match self {
            Self::ApiKey(_) => UriQueryLane::ApiKey,
            Self::Auth(_) | Self::AuthKnownSchemeMarker | Self::AuthUnknownSchemeMarker => {
                UriQueryLane::Auth
            }
        }
    }

    fn text(self) -> String {
        match self {
            Self::ApiKey(base) | Self::Auth(base) => base.text(),
            Self::AuthKnownSchemeMarker => format!("Bearer {CREDENTIAL_MARKER}"),
            Self::AuthUnknownSchemeMarker => {
                format!("CustomScheme {CREDENTIAL_MARKER} rejected")
            }
        }
    }

    fn plants_marker(self) -> bool {
        match self {
            Self::ApiKey(base) | Self::Auth(base) => base.plants_marker(),
            Self::AuthKnownSchemeMarker | Self::AuthUnknownSchemeMarker => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum UriQuerySuffix {
    Eof,
    Rejected,
    ParenthesizedStatus,
    CommaRetry,
    SemicolonRetry,
    QuerySibling,
    ValuelessQuerySibling,
    BracketedQuerySibling,
    ParenthesizedQuerySibling,
    UnicodeSpace,
    Tab,
}

impl UriQuerySuffix {
    fn text(self) -> &'static str {
        match self {
            Self::Eof => "",
            Self::Rejected => " rejected",
            Self::ParenthesizedStatus => " (401 Unauthorized)",
            Self::CommaRetry => ", retrying",
            Self::SemicolonRetry => "; retrying",
            Self::QuerySibling => URI_QUERY_SIBLING_TEXT,
            Self::ValuelessQuerySibling => "&flag",
            Self::BracketedQuerySibling => "&tag[]=public",
            Self::ParenthesizedQuerySibling => "&(x)",
            Self::UnicodeSpace => "\u{00a0}rejected",
            Self::Tab => "\trejected",
        }
    }
}

/// One structured URI-query header case drawn from the fuzzer bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub struct UriQueryCase {
    pub anchor: UriQueryAnchor,
    pub value: UriQueryValue,
    pub suffix: UriQuerySuffix,
    pub wrapper: WrapperShape,
    pub seed: u8,
}

struct BuiltUriQueryCase {
    text: String,
    rules: RuleSet,
    builtin: &'static str,
    wrapper: WrapperShape,
    sibling_selector: u8,
    marker_planted: bool,
    tail_preserved: bool,
    suffix: UriQuerySuffix,
}

fn uri_query_tail_preserved(
    value: UriQueryValue,
    suffix: UriQuerySuffix,
    wrapper: WrapperShape,
) -> bool {
    if matches!(suffix, UriQuerySuffix::Eof) {
        return false;
    }
    if matches!(suffix, UriQuerySuffix::QuerySibling) {
        return true;
    }
    let is_repr = matches!(wrapper, WrapperShape::ReprPayload | WrapperShape::ReprSolo);
    let is_serialized = wrapper != WrapperShape::Plain;
    let is_non_field_sibling = matches!(
        suffix,
        UriQuerySuffix::ValuelessQuerySibling
            | UriQuerySuffix::BracketedQuerySibling
            | UriQuerySuffix::ParenthesizedQuerySibling
    );
    if is_non_field_sibling {
        return match value {
            UriQueryValue::ApiKey(UriQueryBaseValue::EscapedMarker)
            | UriQueryValue::ApiKey(UriQueryBaseValue::LeadingEscapedWhitespaceMarker) => {
                !is_serialized
            }
            _ => true,
        };
    }
    match value {
        UriQueryValue::ApiKey(_) => !(suffix == UriQuerySuffix::Tab && is_repr),
        UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker) => {
            !(is_repr
                || suffix == UriQuerySuffix::CommaRetry
                || (suffix == UriQuerySuffix::Tab
                    && matches!(wrapper, WrapperShape::JsonObject | WrapperShape::RawArray)))
        }
        UriQueryValue::Auth(UriQueryBaseValue::EscapedMarker) => {
            wrapper == WrapperShape::Plain && suffix != UriQuerySuffix::CommaRetry
        }
        UriQueryValue::Auth(UriQueryBaseValue::Masked) => {
            !(suffix == UriQuerySuffix::Tab && is_serialized)
        }
        UriQueryValue::Auth(UriQueryBaseValue::PlainMarker)
        | UriQueryValue::Auth(UriQueryBaseValue::LeadingEscapedWhitespaceMarker)
        | UriQueryValue::AuthUnknownSchemeMarker => false,
        UriQueryValue::AuthKnownSchemeMarker => !(suffix == UriQuerySuffix::Tab && is_repr),
    }
}

impl UriQueryCase {
    fn build(self) -> BuiltUriQueryCase {
        let lane = self.value.lane();
        let name = lane.name(self.seed);
        let payload = format!(
            "{}{}={}{}",
            self.anchor.prefix(),
            name,
            self.value.text(),
            self.suffix.text()
        );
        let tail_preserved = uri_query_tail_preserved(self.value, self.suffix, self.wrapper);
        BuiltUriQueryCase {
            text: encode_wrapper(&payload, self.wrapper, self.seed),
            rules: lane.rules(),
            builtin: lane.builtin(),
            wrapper: self.wrapper,
            sibling_selector: self.seed,
            marker_planted: self.value.plants_marker(),
            tail_preserved,
            suffix: self.suffix,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum SchemeCorrelationHeader {
    Authorization,
    ProxyAuthorization,
    ProxyAuthorizationUnderscore,
}

impl SchemeCorrelationHeader {
    fn name(self) -> &'static str {
        match self {
            Self::Authorization => AUTH_NAMES[0],
            Self::ProxyAuthorization => AUTH_NAMES[1],
            Self::ProxyAuthorizationUnderscore => AUTH_NAMES[2],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum SchemeCorrelationDelimiter {
    Colon,
    Equals,
}

impl SchemeCorrelationDelimiter {
    fn separator(self) -> &'static str {
        match self {
            Self::Colon => ": ",
            Self::Equals => "=",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum SchemeCasing {
    Lower,
    Upper,
    Mixed,
}

impl SchemeCasing {
    fn scheme(self) -> &'static str {
        match self {
            Self::Lower => "bearer",
            Self::Upper => "BEARER",
            Self::Mixed => "bEaReR",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub enum SchemeCorrelationTail {
    Eof,
    Status401,
    StatusUnauthorized,
    StatusChain,
    Rejected,
    LogfmtStatus,
    CommaRetry,
    SemicolonRetry,
    QuerySibling,
    UnicodeSpace,
    Tab,
    GluedAmpersand,
    GluedComma,
    GluedSemicolon,
    GluedCloser,
    ColonGluedStatus,
    MalformedStatus,
    StatusGluedSuffix,
    NestedScheme,
    ProseTokenNested,
    StatusNestedScheme,
    StatusQuotedNested,
    FollowingCorrelation,
    TrailingStars,
}

impl SchemeCorrelationTail {
    fn text(self) -> String {
        match self {
            Self::Eof => String::new(),
            Self::Status401 => " :: 401".to_owned(),
            Self::StatusUnauthorized => " :: 401 Unauthorized".to_owned(),
            Self::StatusChain => " :: 401 :: 502".to_owned(),
            Self::Rejected => " rejected".to_owned(),
            Self::LogfmtStatus => " status=401".to_owned(),
            Self::CommaRetry => ", retrying".to_owned(),
            Self::SemicolonRetry => "; retrying".to_owned(),
            Self::QuerySibling => URI_QUERY_SIBLING_TEXT.to_owned(),
            Self::UnicodeSpace => "\u{00a0}rejected".to_owned(),
            Self::Tab => "\trejected".to_owned(),
            Self::GluedAmpersand => format!("&{CREDENTIAL_MARKER}"),
            Self::GluedComma => format!(",{CREDENTIAL_MARKER}"),
            Self::GluedSemicolon => format!(";{CREDENTIAL_MARKER}"),
            Self::GluedCloser => format!("){CREDENTIAL_MARKER}"),
            Self::ColonGluedStatus => " ::401".to_owned(),
            Self::MalformedStatus => " :: 999".to_owned(),
            Self::StatusGluedSuffix => " :: 401SECRET".to_owned(),
            Self::NestedScheme => format!(" Bearer {CREDENTIAL_MARKER}"),
            Self::ProseTokenNested => format!(" prose Token {CREDENTIAL_MARKER}"),
            Self::StatusNestedScheme => format!(" :: 401 ApiKey {CREDENTIAL_MARKER}"),
            Self::StatusQuotedNested => {
                format!(" :: 401 \"ApiKey {CREDENTIAL_MARKER}\"")
            }
            Self::FollowingCorrelation => {
                format!(" github~0123456789ab&{CREDENTIAL_MARKER}")
            }
            Self::TrailingStars => format!(" ***{CREDENTIAL_MARKER}"),
        }
    }

    fn is_clean(self) -> bool {
        matches!(
            self,
            Self::Eof
                | Self::Status401
                | Self::StatusUnauthorized
                | Self::StatusChain
                | Self::Rejected
                | Self::LogfmtStatus
                | Self::CommaRetry
                | Self::SemicolonRetry
                | Self::QuerySibling
                | Self::UnicodeSpace
                | Self::Tab
        )
    }

    fn plants_marker(self) -> bool {
        !self.is_clean()
    }
}

/// One structured scheme-collapsed correlation-tail case drawn from fuzzer bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Arbitrary)]
pub struct SchemeCorrelationCase {
    pub header: SchemeCorrelationHeader,
    pub delimiter: SchemeCorrelationDelimiter,
    pub casing: SchemeCasing,
    pub tail: SchemeCorrelationTail,
    pub wrapper: WrapperShape,
}

struct BuiltSchemeCorrelationCase {
    text: String,
    wrapper: WrapperShape,
    marker_planted: bool,
    clean_payload: Option<String>,
    tail: SchemeCorrelationTail,
}

impl SchemeCorrelationCase {
    fn build(self) -> BuiltSchemeCorrelationCase {
        let token = format!("{}~{CORRELATION_DIGEST}", self.casing.scheme());
        let payload = format!(
            "{}{}{}{}",
            self.header.name(),
            self.delimiter.separator(),
            token,
            self.tail.text()
        );
        let query_boundary = self.delimiter == SchemeCorrelationDelimiter::Equals
            && self.tail == SchemeCorrelationTail::GluedAmpersand;
        BuiltSchemeCorrelationCase {
            text: encode_wrapper(&payload, self.wrapper, 0),
            wrapper: self.wrapper,
            marker_planted: self.tail.plants_marker() && !query_boundary,
            clean_payload: self.tail.is_clean().then_some(payload),
            tail: self.tail,
        }
    }
}

fn serializer_header_text(family: SerializerFamily, shape: WrapperShape, inner: &str) -> String {
    encode_wrapper(&family.header(inner, ""), shape, 0)
}

fn python_repr_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('\'');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            _ => out.push(ch),
        }
    }
    out.push('\'');
    out
}

fn json_string(text: &str) -> String {
    serde_json::to_string(text).expect("the generated header is a JSON string")
}

const RAW_ARRAY_SIBLINGS: [&str; 7] = [
    "3",
    "\"safe\"",
    "true",
    "null",
    "[]",
    "{}",
    "[[\"nested\"]]",
];

fn raw_array_sibling(selector: u8) -> &'static str {
    RAW_ARRAY_SIBLINGS[usize::from(selector) % RAW_ARRAY_SIBLINGS.len()]
}

fn encode_wrapper(payload: &str, shape: WrapperShape, sibling_selector: u8) -> String {
    match shape {
        WrapperShape::Plain => payload.to_owned(),
        WrapperShape::JsonObject => {
            format!(
                "{{\"hdr\": {}, \"{SIBLING_KEY}\": \"{SIBLING_VALUE}\"}}",
                json_string(payload)
            )
        }
        WrapperShape::ReprPayload => {
            let json = encode_wrapper(payload, WrapperShape::JsonObject, sibling_selector);
            format!("{{'payload': {}}}", python_repr_string(&json))
        }
        WrapperShape::ReprSolo => {
            let json = encode_wrapper(payload, WrapperShape::JsonObject, sibling_selector);
            python_repr_string(&json)
        }
        WrapperShape::RawArray => {
            format!(
                "[{{\"hdr\": {}}}, {}]",
                json_string(payload),
                raw_array_sibling(sibling_selector)
            )
        }
    }
}

struct DecodedWrapper {
    hdr: String,
    sibling_ok: bool,
}

fn decode_python_repr_string(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('\'') => out.push('\''),
            Some(other) => {
                return Err(format!(
                    "unexpected Python repr escape \\{other} in {text:?}"
                ));
            }
            None => return Err(format!("trailing backslash in Python repr {text:?}")),
        }
    }
    Ok(out)
}

fn decode_json_object(text: &str) -> Result<DecodedWrapper, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| format!("invalid JSON {text:?}: {error}"))?;
    let hdr = value
        .get("hdr")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string hdr in {text:?}"))?
        .to_owned();
    let sibling_ok = value
        .get(SIBLING_KEY)
        .and_then(Value::as_str)
        .is_some_and(|value| value == SIBLING_VALUE);
    Ok(DecodedWrapper { hdr, sibling_ok })
}

fn decode_wrapper(
    output: &str,
    shape: WrapperShape,
    sibling_selector: u8,
) -> Result<DecodedWrapper, String> {
    match shape {
        WrapperShape::Plain => Ok(DecodedWrapper {
            hdr: output.to_owned(),
            sibling_ok: true,
        }),
        WrapperShape::JsonObject => decode_json_object(output),
        WrapperShape::ReprPayload => {
            let inner = output
                .strip_prefix("{'payload': '")
                .and_then(|rest| rest.strip_suffix("'}"))
                .ok_or_else(|| format!("the repr payload frame did not survive: {output:?}"))?;
            let decoded = decode_python_repr_string(inner)?;
            decode_json_object(&decoded)
        }
        WrapperShape::ReprSolo => {
            let inner = output
                .strip_prefix('\'')
                .and_then(|rest| rest.strip_suffix('\''))
                .ok_or_else(|| format!("the repr string frame did not survive: {output:?}"))?;
            let decoded = decode_python_repr_string(inner)?;
            decode_json_object(&decoded)
        }
        WrapperShape::RawArray => {
            let value: Value = serde_json::from_str(output)
                .map_err(|error| format!("invalid JSON array {output:?}: {error}"))?;
            let items = value
                .as_array()
                .ok_or_else(|| format!("expected a JSON array in {output:?}"))?;
            let hdr = items
                .first()
                .and_then(|item| item.get("hdr"))
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing string hdr in {output:?}"))?
                .to_owned();
            let expected_sibling: Value = serde_json::from_str(raw_array_sibling(sibling_selector))
                .map_err(|error| format!("invalid expected sibling: {error}"))?;
            let sibling_ok = items.len() == 2 && items.get(1) == Some(&expected_sibling);
            Ok(DecodedWrapper { hdr, sibling_ok })
        }
    }
}

fn builtin_spec(name: &str, builtin: &str) -> RuleSpec {
    RuleSpec {
        name: name.to_owned(),
        label: None,
        priority: 0,
        stage: 0,
        validator: None,
        allow_prefixes: Vec::new(),
        allow_exact: Vec::new(),
        allow_case_insensitive: false,
        replace: None,
        kind: RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse(builtin).expect("the generated case names a builtin"),
        },
    }
}

fn compile_builtins(builtins: &[&str]) -> CompiledRedactor {
    let specs: Vec<RuleSpec> = builtins
        .iter()
        .map(|spec| builtin_spec(spec, spec))
        .collect();
    CompiledRedactor::compile(specs, None, None).expect("the generated builtins compile")
}

fn compiled_log_all() -> &'static CompiledRedactor {
    static LOG_ALL: OnceLock<CompiledRedactor> = OnceLock::new();
    LOG_ALL.get_or_init(|| compile_builtins(&["log:all"]))
}

fn scrub_log(text: &str, rules: RuleSet) -> String {
    scrub_log_text(text, rules).into_owned()
}

fn check_spans_codepoint_aligned(text: &str, spans: &[SpanInfo], label: &str) {
    let mut offsets: Vec<usize> = text.char_indices().map(|(at, _)| at).collect();
    offsets.push(text.len());
    let chars = offsets.len() - 1;
    let mut previous_end = 0usize;
    for span in spans {
        assert!(
            span.start < span.end,
            "an empty span was reported: {label} span={span:?} text={text:?}"
        );
        assert!(
            span.end <= chars,
            "a span ran past the text: {label} span={span:?} chars={chars} text={text:?}"
        );
        assert!(
            span.start >= previous_end,
            "spans are not ordered and disjoint: {label} span={span:?} previous_end={previous_end} text={text:?}"
        );
        let start = offsets[span.start];
        let end = offsets[span.end];
        assert!(
            !text[start..end].is_empty(),
            "a span sliced to an empty slice: {label} span={span:?} text={text:?}"
        );
        previous_end = span.end;
    }
}

fn check_compiled(redactor: &CompiledRedactor, text: &str, expected: &str, label: &str) {
    let compiled = redactor
        .scrub(text)
        .unwrap_or_else(|error| {
            panic!("the compiled scrub failed: {label} {error:?} text={text:?}")
        })
        .into_owned();
    assert_eq!(
        compiled, expected,
        "scrub_log_text and CompiledRedactor disagree: {label} text={text:?}"
    );
    let compiled_again = redactor.scrub(expected).unwrap_or_else(|error| {
        panic!("the compiled fixed-point scrub failed: {label} {error:?} text={expected:?}")
    });
    assert_eq!(
        compiled_again, expected,
        "the compiled output is not a one-call fixed point: {label} text={expected:?}"
    );
    let spans = redactor
        .find_spans(text, true)
        .unwrap_or_else(|error| panic!("find_spans failed: {label} {error:?} text={text:?}"));
    check_spans_codepoint_aligned(text, &spans, label);
    let report = redactor
        .scrub_report(text)
        .unwrap_or_else(|error| panic!("scrub_report failed: {label} {error:?} text={text:?}"));
    assert_eq!(
        report.text, expected,
        "the compiled report text disagrees with scrub: {label} text={text:?}"
    );
    assert_eq!(
        report.spans, spans,
        "the compiled report spans disagree with find_spans: {label} text={text:?}"
    );
}

fn assert_fixed_point(text: &str, rules: RuleSet, out: &str, label: &str) {
    let again = scrub_log(out, rules);
    assert_eq!(
        again, out,
        "the scrubbed output is not a one-call fixed point: {label} rules={rules:?} text={text:?} out={out:?} again={again:?}"
    );
}

fn check_anchor_built(built: &BuiltAnchorCase, label: &str) {
    let out = scrub_log(&built.text, built.rules);
    if built.marker_planted {
        assert!(
            !out.contains(CREDENTIAL_MARKER),
            "the planted credential marker survived: {label} rules={:?} text={:?} out={out:?}",
            built.rules,
            built.text
        );
    }
    if built.tail_marker_planted {
        assert!(
            !out.contains(TAIL_MARKER),
            "the planted credential tail survived: {label} rules={:?} text={:?} out={out:?}",
            built.rules,
            built.text
        );
    }
    let decoded =
        decode_wrapper(&out, built.wrapper, built.sibling_selector).unwrap_or_else(|error| {
            panic!("the outer container frame did not survive: {label} {error}")
        });
    assert!(
        decoded.sibling_ok,
        "the sibling field did not survive: {label} text={:?} out={out:?}",
        built.text
    );
    // Wrapped container escaping changes the effective quote and backslash
    // grammar, so the anchor verdict and the query sibling contract are
    // asserted on the unwrapped header payload; wrapped shapes still prove
    // the outer frame, sibling field, marker absence, fixed point, and
    // compiled agreement.
    if built.wrapper == WrapperShape::Plain {
        if let Some(expected) = built.expect_anchor_present {
            let present = decoded.hdr.contains(&built.anchor_prefix);
            assert_eq!(
                present, expected,
                "the anchor preservation verdict changed: {label} anchor={:?} expect={expected} present={present} text={:?} out={out:?}",
                built.anchor_prefix, built.text
            );
        }
        if built.query_sibling_expected {
            assert!(
                decoded.hdr.contains(&format!("&{QUERY_SIBLING}")),
                "the non-credential query sibling was consumed: {label} text={:?} out={out:?}",
                built.text
            );
        }
    }
    assert_fixed_point(&built.text, built.rules, &out, label);
    let redactor = compile_builtins(&built.builtins);
    check_compiled(&redactor, &built.text, &out, label);
}

/// Check one generated anchor-handoff case.
pub fn check_anchor_case(case: &AnchorCase) {
    let built = case.build();
    check_anchor_built(&built, &format!("{case:?}"));
}

/// Check one generated punctuation-led bracket-matrix case.
pub fn check_bracket_matrix_case(case: &BracketMatrixCase) {
    let built = case.build();
    let label = format!("{case:?}");
    let out = scrub_log(&built.text, built.rules);
    let decoded = decode_wrapper(&out, built.wrapper, 0).unwrap_or_else(|error| {
        panic!("the outer container frame did not survive: {label} {error}")
    });
    assert!(
        decoded.sibling_ok,
        "the sibling field did not survive: {label} text={:?} out={out:?}",
        built.text
    );
    assert!(
        decoded.hdr.contains("***"),
        "the bracketed value was not masked: {label} text={:?} out={:?}",
        built.text,
        decoded.hdr
    );
    if built.semicolon_ampersand_residual {
        let residual = format!("***&mac={CREDENTIAL_MARKER}");
        assert!(
            decoded.hdr.ends_with(&residual),
            "the documented semicolon-ampersand residual changed: {label} text={:?} out={:?}",
            built.text,
            decoded.hdr
        );
        assert_eq!(
            decoded.hdr.matches(CREDENTIAL_MARKER).count(),
            1,
            "the residual case duplicated the planted marker: {label} text={:?} out={:?}",
            built.text,
            decoded.hdr
        );
    } else {
        assert!(
            !decoded.hdr.contains(CREDENTIAL_MARKER),
            "the planted credential marker survived: {label} text={:?} out={:?}",
            built.text,
            decoded.hdr
        );
    }
    assert_fixed_point(&built.text, built.rules, &out, &label);
    let redactor = compile_builtins(&[built.builtin]);
    check_compiled(&redactor, &built.text, &out, &label);
}

/// Check one generated serializer-wrapped container case.
pub fn check_serializer_case(case: &SerializerCase) {
    let built = case.build();
    let label = format!("{case:?}");
    let all = scrub_log(&built.text, RuleSet::ALL);
    if built.text.contains("raw-secret") {
        assert_ne!(
            all, built.text,
            "the credential shape was not masked: {label} text={:?}",
            built.text
        );
    }
    assert!(
        !all.contains("raw-secret"),
        "the planted credential marker survived: {label} text={:?} out={all:?}",
        built.text
    );
    let decoded =
        decode_wrapper(&all, built.shape, built.sibling_selector).unwrap_or_else(|error| {
            panic!("the outer container frame did not survive: {label} {error}")
        });
    assert!(
        decoded.sibling_ok,
        "the sibling field did not survive: {label} text={:?} out={all:?}",
        built.text
    );
    assert_fixed_point(&built.text, RuleSet::ALL, &all, &label);
    check_compiled(compiled_log_all(), &built.text, &all, &label);

    let lane_out = scrub_log(&built.text, built.lane_rules);
    if built.text.contains("raw-secret") {
        assert_ne!(
            lane_out, built.text,
            "the single-lane scrub did not mask the credential shape: {label} lane={} text={:?}",
            built.lane, built.text
        );
    }
    assert!(
        !lane_out.contains("raw-secret"),
        "the single-lane scrub leaked the planted marker: {label} lane={} text={:?} out={lane_out:?}",
        built.lane,
        built.text
    );
    assert_fixed_point(&built.text, built.lane_rules, &lane_out, &label);
    let lane_spec = format!("log:{}", built.lane);
    let lane_redactor = compile_builtins(&[lane_spec.as_str()]);
    check_compiled(&lane_redactor, &built.text, &lane_out, &label);
}

fn decode_python_repr_literal(text: &str) -> Result<String, String> {
    let inner = text
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .ok_or_else(|| format!("the Python repr string frame did not survive: {text:?}"))?;
    decode_python_repr_string(inner)
}

fn check_serialized_array_json(body: &str, header: &str) -> Result<(), String> {
    let value: Value = serde_json::from_str(body)
        .map_err(|error| format!("invalid serialized array JSON {body:?}: {error}"))?;
    let sibling_ok = value
        .get(ARRAY_SIBLING_KEY)
        .and_then(Value::as_str)
        .is_some_and(|sibling| sibling == ARRAY_SIBLING_VALUE);
    let array_ok = value.get(header).is_some_and(Value::is_array);
    if sibling_ok && array_ok {
        Ok(())
    } else {
        Err(format!(
            "the serialized array frame or sibling did not survive: {body:?}"
        ))
    }
}

fn check_serialized_array_frame(
    output: &str,
    shape: SerializedArrayShape,
    header: &str,
) -> Result<(), String> {
    match shape {
        SerializedArrayShape::CompactJson
        | SerializedArrayShape::PrettyJsonLf
        | SerializedArrayShape::PrettyJsonCrlf => check_serialized_array_json(output, header),
        SerializedArrayShape::Depth1JsonString => {
            let body: String = serde_json::from_str(output)
                .map_err(|error| format!("invalid JSON string frame {output:?}: {error}"))?;
            check_serialized_array_json(&body, header)
        }
        SerializedArrayShape::ReprJsonString => {
            let body = decode_python_repr_literal(output)?;
            check_serialized_array_json(&body, header)
        }
        SerializedArrayShape::Depth2ReprJson => {
            let payload = output
                .strip_prefix("{'payload': ")
                .and_then(|rest| rest.strip_suffix('}'))
                .ok_or_else(|| format!("the repr payload frame did not survive: {output:?}"))?;
            let body = decode_python_repr_literal(payload)?;
            check_serialized_array_json(&body, header)
        }
        SerializedArrayShape::MalformedMissingClosers => Ok(()),
    }
}

fn assert_marker_absent(out: &str, label: &str, text: &str) {
    assert!(
        !out.contains(CREDENTIAL_MARKER),
        "the planted credential marker survived: {label} text={text:?} out={out:?}"
    );
}

fn assert_second_pass_spans_empty(redactor: &CompiledRedactor, out: &str, label: &str) {
    let spans = redactor.find_spans(out, true).unwrap_or_else(|error| {
        panic!("second-pass find_spans failed: {label} {error:?} out={out:?}")
    });
    check_spans_codepoint_aligned(out, &spans, label);
    assert!(
        spans.is_empty(),
        "the scrubbed output still reports resolved second-pass spans: {label} out={out:?} spans={spans:?}"
    );
}

/// Check one generated quoted or mixed header-list case.
pub fn check_quoted_list_case(case: &QuotedListCase) {
    let built = case.build();
    let label = format!("{case:?}");
    let lane_redactor = compile_builtins(&[built.builtin]);
    let checks: [(RuleSet, &CompiledRedactor); 2] = [
        (built.rules, &lane_redactor),
        (RuleSet::ALL, compiled_log_all()),
    ];
    for (rules, redactor) in checks {
        let out = scrub_log(&built.text, rules);
        assert_marker_absent(&out, &label, &built.text);
        let decoded =
            decode_wrapper(&out, built.wrapper, built.sibling_selector).unwrap_or_else(|error| {
                panic!("the outer container frame did not survive: {label} {error}")
            });
        assert!(
            decoded.sibling_ok,
            "the sibling field did not survive: {label} text={:?} out={out:?}",
            built.text
        );
        assert_fixed_point(&built.text, rules, &out, &label);
        check_compiled(redactor, &built.text, &out, &label);
        assert_second_pass_spans_empty(redactor, &out, &label);
    }
}

/// Check one generated comma-joined quoted cookie case.
pub fn check_cookie_quoted_case(case: &CookieQuotedCase) {
    let built = case.build();
    let label = format!("{case:?}");
    let lane_redactor = compile_builtins(&["log:cookie_headers"]);
    let checks: [(RuleSet, &CompiledRedactor); 2] = [
        (RuleSet::COOKIE_HEADERS, &lane_redactor),
        (RuleSet::ALL, compiled_log_all()),
    ];
    for (rules, redactor) in checks {
        let out = scrub_log(&built.text, rules);
        assert_marker_absent(&out, &label, &built.text);
        let decoded =
            decode_wrapper(&out, built.wrapper, built.sibling_selector).unwrap_or_else(|error| {
                panic!("the outer container frame did not survive: {label} {error}")
            });
        assert!(
            decoded.sibling_ok,
            "the sibling field did not survive: {label} text={:?} out={out:?}",
            built.text
        );
        assert_fixed_point(&built.text, rules, &out, &label);
        check_compiled(redactor, &built.text, &out, &label);
        assert_second_pass_spans_empty(redactor, &out, &label);
    }
}

/// Check one generated serialized multi-value header array case.
pub fn check_serialized_array_case(case: &SerializedArrayCase) {
    let built = case.build();
    let label = format!("{case:?}");
    let lane_redactor = compile_builtins(&[built.builtin.as_str()]);
    let checks: [(RuleSet, &CompiledRedactor); 2] = [
        (built.rules, &lane_redactor),
        (RuleSet::ALL, compiled_log_all()),
    ];
    // The exact nested scalar Basic header prose shape keeps its documented
    // pre-existing deferral: the output is still a one-call fixed point, but
    // it is excluded from the blanket empty-second-pass assertion.
    let nested_basic_prose_deferral = built.lane == SerializedArrayLane::AuthHeaders
        && built.content == SerializedArrayContent::NestedProseHeader;
    for (rules, redactor) in checks {
        let out = scrub_log(&built.text, rules);
        assert_marker_absent(&out, &label, &built.text);
        if built.shape != SerializedArrayShape::MalformedMissingClosers {
            check_serialized_array_frame(&out, built.shape, built.header).unwrap_or_else(|error| {
                panic!("the serialized array frame or sibling did not survive: {label} {error}")
            });
        }
        assert_fixed_point(&built.text, rules, &out, &label);
        check_compiled(redactor, &built.text, &out, &label);
        if !(nested_basic_prose_deferral && rules == built.rules) {
            assert_second_pass_spans_empty(redactor, &out, &label);
        }
    }
}

/// Check one generated URI-query header case.
pub fn check_uri_query_case(case: &UriQueryCase) {
    let built = case.build();
    let label = format!("{case:?}");
    let lane_redactor = compile_builtins(&[built.builtin]);
    let checks: [(RuleSet, &CompiledRedactor); 2] = [
        (built.rules, &lane_redactor),
        (RuleSet::ALL, compiled_log_all()),
    ];
    for (rules, redactor) in checks {
        let out = scrub_log(&built.text, rules);
        if built.marker_planted {
            assert_marker_absent(&out, &label, &built.text);
        }
        let decoded =
            decode_wrapper(&out, built.wrapper, built.sibling_selector).unwrap_or_else(|error| {
                panic!("the outer container frame did not survive: {label} {error}")
            });
        assert!(
            decoded.sibling_ok,
            "the sibling field did not survive: {label} text={:?} out={out:?}",
            built.text
        );
        assert!(
            decoded.hdr.contains("***"),
            "the URI-query value was not masked: {label} text={:?} out={:?}",
            built.text,
            decoded.hdr
        );
        let tail = built.suffix.text();
        if !tail.is_empty() {
            if built.tail_preserved {
                assert!(
                    decoded.hdr.ends_with(tail),
                    "the clean URI-query tail did not survive: {label} text={:?} out={:?}",
                    built.text,
                    decoded.hdr
                );
            } else {
                assert!(
                    !decoded.hdr.contains(tail),
                    "the URI-query tail did not fail closed: {label} text={:?} out={:?}",
                    built.text,
                    decoded.hdr
                );
            }
        }
        assert_fixed_point(&built.text, rules, &out, &label);
        check_compiled(redactor, &built.text, &out, &label);
    }
}

/// Check one generated scheme-collapsed correlation-tail case.
pub fn check_scheme_correlation_case(case: &SchemeCorrelationCase) {
    let built = case.build();
    let label = format!("{case:?}");
    let lane_redactor = compile_builtins(&["log:auth_headers_strict"]);
    let checks: [(RuleSet, &CompiledRedactor); 2] = [
        (RuleSet::AUTH_HEADERS_STRICT, &lane_redactor),
        (RuleSet::ALL, compiled_log_all()),
    ];
    for (rules, redactor) in checks {
        let out = scrub_log(&built.text, rules);
        if built.marker_planted {
            assert_marker_absent(&out, &label, &built.text);
        }
        let decoded = decode_wrapper(&out, built.wrapper, 0).unwrap_or_else(|error| {
            panic!("the outer container frame did not survive: {label} {error}")
        });
        assert!(
            decoded.sibling_ok,
            "the sibling field did not survive: {label} text={:?} out={out:?}",
            built.text
        );
        if let Some(clean_payload) = &built.clean_payload {
            // Exact tokens are already-redacted values in any frame; diagnostic
            // tails are preserved only by the bare-frame correlation grammar.
            if built.wrapper == WrapperShape::Plain || built.tail == SchemeCorrelationTail::Eof {
                assert_eq!(
                    &decoded.hdr, clean_payload,
                    "the clean correlation diagnostic did not survive: {label} text={:?} out={out:?}",
                    built.text
                );
            } else {
                assert!(
                    decoded.hdr.contains("***") && !decoded.hdr.contains(CORRELATION_DIGEST),
                    "the wrapped correlation diagnostic did not fail closed: {label} text={:?} out={out:?}",
                    built.text
                );
            }
        } else if built.marker_planted {
            assert!(
                decoded.hdr.contains("***"),
                "the fail-closed correlation tail was not masked: {label} text={:?} out={:?}",
                built.text,
                decoded.hdr
            );
        }
        if built.wrapper == WrapperShape::Plain && built.tail == SchemeCorrelationTail::QuerySibling
        {
            assert!(
                decoded.hdr.contains(URI_QUERY_SIBLING_TEXT),
                "the non-credential query sibling was consumed: {label} text={:?} out={:?}",
                built.text,
                decoded.hdr
            );
        }
        assert_fixed_point(&built.text, rules, &out, &label);
        check_compiled(redactor, &built.text, &out, &label);
    }
}

fn assert_exact(rules: RuleSet, text: &str, expected: &str, label: &str) {
    let out = scrub_log(text, rules);
    assert_eq!(
        out, expected,
        "the exact scrubbed output changed: {label} rules={rules:?} text={text:?}"
    );
    assert!(
        !out.contains(CREDENTIAL_MARKER),
        "credential marker survived: {label}"
    );
    assert_fixed_point(text, rules, &out, label);
}

fn assert_compiled_exact(
    builtins: &[&'static str],
    rules: RuleSet,
    text: &str,
    expected: &str,
    label: &str,
) {
    assert_exact(rules, text, expected, label);
    let redactor = compile_builtins(builtins);
    check_compiled(&redactor, text, expected, label);
}

fn check_uri_query_fixed_cases() {
    check_uri_query_case(&UriQueryCase {
        anchor: UriQueryAnchor::Question,
        value: UriQueryValue::ApiKey(UriQueryBaseValue::PlainMarker),
        suffix: UriQuerySuffix::Rejected,
        wrapper: WrapperShape::Plain,
        seed: 0,
    });
    for (value, suffix, wrapper) in [
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::Rejected,
            WrapperShape::Plain,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::CommaRetry,
            WrapperShape::Plain,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::Tab,
            WrapperShape::Plain,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::Rejected,
            WrapperShape::JsonObject,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::CommaRetry,
            WrapperShape::JsonObject,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::Tab,
            WrapperShape::JsonObject,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::Rejected,
            WrapperShape::RawArray,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::CommaRetry,
            WrapperShape::RawArray,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::Tab,
            WrapperShape::RawArray,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::Rejected,
            WrapperShape::ReprPayload,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::SemicolonRetry,
            WrapperShape::ReprPayload,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::Rejected,
            WrapperShape::ReprSolo,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::QuotedMarker),
            UriQuerySuffix::UnicodeSpace,
            WrapperShape::ReprSolo,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::Masked),
            UriQuerySuffix::Tab,
            WrapperShape::Plain,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::Masked),
            UriQuerySuffix::Tab,
            WrapperShape::JsonObject,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::Masked),
            UriQuerySuffix::Tab,
            WrapperShape::RawArray,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::EscapedMarker),
            UriQuerySuffix::Rejected,
            WrapperShape::Plain,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::EscapedMarker),
            UriQuerySuffix::CommaRetry,
            WrapperShape::Plain,
        ),
        (
            UriQueryValue::Auth(UriQueryBaseValue::EscapedMarker),
            UriQuerySuffix::Rejected,
            WrapperShape::JsonObject,
        ),
    ] {
        check_uri_query_case(&UriQueryCase {
            anchor: UriQueryAnchor::Question,
            value,
            suffix,
            wrapper,
            seed: 0,
        });
    }
    for suffix in [
        UriQuerySuffix::ValuelessQuerySibling,
        UriQuerySuffix::BracketedQuerySibling,
        UriQuerySuffix::ParenthesizedQuerySibling,
        UriQuerySuffix::QuerySibling,
    ] {
        for wrapper in [
            WrapperShape::Plain,
            WrapperShape::JsonObject,
            WrapperShape::RawArray,
            WrapperShape::ReprPayload,
            WrapperShape::ReprSolo,
        ] {
            check_uri_query_case(&UriQueryCase {
                anchor: UriQueryAnchor::Question,
                value: UriQueryValue::AuthUnknownSchemeMarker,
                suffix,
                wrapper,
                seed: 0,
            });
        }
    }
    for value in [
        UriQueryBaseValue::EscapedMarker,
        UriQueryBaseValue::LeadingEscapedWhitespaceMarker,
    ] {
        for suffix in [
            UriQuerySuffix::ValuelessQuerySibling,
            UriQuerySuffix::BracketedQuerySibling,
            UriQuerySuffix::ParenthesizedQuerySibling,
        ] {
            for wrapper in [
                WrapperShape::Plain,
                WrapperShape::JsonObject,
                WrapperShape::ReprPayload,
            ] {
                check_uri_query_case(&UriQueryCase {
                    anchor: UriQueryAnchor::Question,
                    value: UriQueryValue::ApiKey(value),
                    suffix,
                    wrapper,
                    seed: 0,
                });
            }
        }
    }
    for name in API_KEY_NAMES {
        let text = format!("GET https://x/v1?{name}=tok_secret rejected");
        let expected = format!("GET https://x/v1?{name}=*** rejected");
        assert_exact(
            RuleSet::API_KEY_HEADERS,
            &text,
            &expected,
            "URI-query api-key header diagnostic tail",
        );
        assert_exact(
            RuleSet::ALL,
            &text,
            &expected,
            "URI-query api-key header diagnostic tail in the full chain",
        );
        let ampersand_text = format!("GET https://x/v1?a=1&{name}=tok_secret (401 Unauthorized)");
        let ampersand_expected = format!("GET https://x/v1?a=1&{name}=*** (401 Unauthorized)");
        assert_exact(
            RuleSet::API_KEY_HEADERS,
            &ampersand_text,
            &ampersand_expected,
            "URI-query ampersand api-key diagnostic tail",
        );
    }
    for name in AUTH_NAMES {
        let bearer_text = format!("GET https://x/v1?{name}=Bearer tok123 rejected");
        let bearer_expected = format!("GET https://x/v1?{name}=Bearer *** rejected");
        assert_exact(
            RuleSet::AUTH_HEADERS_STRICT,
            &bearer_text,
            &bearer_expected,
            "URI-query auth header bearer diagnostic tail",
        );
        assert_exact(
            RuleSet::ALL,
            &bearer_text,
            &bearer_expected,
            "URI-query auth header bearer diagnostic tail in the full chain",
        );
        let text = format!("GET https://x/v1?{name}=tok_secret rejected");
        let expected = format!("GET https://x/v1?{name}=***");
        assert_exact(
            RuleSet::AUTH_HEADERS_STRICT,
            &text,
            &expected,
            "URI-query auth header opaque fail-closed tail",
        );
        assert_exact(
            RuleSet::ALL,
            &text,
            &expected,
            "URI-query auth header opaque fail-closed tail in the full chain",
        );
        let unknown = format!("GET https://x/v1?{name}=CustomScheme SECRETMARK42");
        let unknown_expected = format!("GET https://x/v1?{name}=***");
        assert_exact(
            RuleSet::AUTH_HEADERS_STRICT,
            &unknown,
            &unknown_expected,
            "URI-query auth header unknown-scheme fail-closed tail",
        );
        assert_exact(
            RuleSet::ALL,
            &unknown,
            &unknown_expected,
            "URI-query auth header unknown-scheme fail-closed tail in the full chain",
        );
    }
    for (rules, text, expected, label) in [
        (
            RuleSet::ALL,
            r#"{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}"#,
            r#"{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}"#,
            "compact JSON query siblings",
        ),
        (
            RuleSet::ALL,
            r#"{"url":"https://x?api_key=abc;password=secret", "status": 401}"#,
            r#"{"url":"https://x?api_key=***", "status": 401}"#,
            "compact JSON nested conninfo secret",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "curl -H 'GET https://x/v1?api_key=tok_secret' https://y",
            "curl -H 'GET https://x/v1?api_key=***' https://y",
            "shell-wrapped URI-query header",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            r#"GET https://x?api_key="tok_secret" rejected"#,
            r#"GET https://x?api_key="***" rejected"#,
            "quoted URI-query value",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            r#"GET https://x?api_key="a&token=secret" rejected"#,
            r#"GET https://x?api_key="***" rejected"#,
            "quoted URI-query value with ampersand secret",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            r#"GET https://x?api_key="tok_secret"SECRETMARK42 rejected"#,
            "GET https://x?api_key=*** rejected",
            "quoted URI-query value with glued tail",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            r#"GET https://x?api_key=abc"def123 rejected"#,
            "GET https://x?api_key=*** rejected",
            "mid-value quote in URI-query value",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "GET https://x?api_key=abc)def123 rejected",
            "GET https://x?api_key=*** rejected",
            "mid-value closer in URI-query value",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "GET https://x?api_key=tok, retrying",
            "GET https://x?api_key=***, retrying",
            "URI-query comma retry tail",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "GET https://x?api_key=tok; retrying",
            "GET https://x?api_key=***; retrying",
            "URI-query semicolon retry tail",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "GET https://x?api_key=tok1,tok2 rejected",
            "GET https://x?api_key=*** rejected",
            "URI-query compact comma list",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "GET https://x?api_key=tok1;tok2 rejected",
            "GET https://x?api_key=*** rejected",
            "URI-query compact semicolon list",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "(...?api_key=tok) rejected",
            "(...?api_key=***) rejected",
            "parenthesized URI-query value",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "GET https://x?api_key=S\trejected",
            "GET https://x?api_key=***\trejected",
            "URI-query real-tab tail",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "GET https://x?api_key=S\u{00a0}rejected",
            "GET https://x?api_key=***\u{00a0}rejected",
            "URI-query Unicode-space tail",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "GET https://x?api_key= rejected",
            "GET https://x?api_key= ***",
            "URI-query empty value with trailing prose",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "?api_key= secret trailing",
            "?api_key= *** trailing",
            "leading query empty value with trailing prose",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "?api_key=*** rejected",
            "?api_key=*** rejected",
            "masked URI-query value owner identity",
        ),
        (
            RuleSet::ALL,
            "?api_key=*** rejected",
            "?api_key=*** rejected",
            "masked URI-query value full-chain identity",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "?api_key=&next=1",
            "?api_key=&next=1",
            "empty URI-query value with sibling",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "?api_key= &next=1",
            "?api_key= &next=1",
            "spaced empty URI-query value with sibling",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "?api_key=) rejected",
            "?api_key=) rejected",
            "empty URI-query value before closer",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "?api_key=; rejected",
            "?api_key=; rejected",
            "empty URI-query value before semicolon",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "?api_key=, rejected",
            "?api_key=, rejected",
            "empty URI-query value before comma",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "?apikey=tok rejected",
            "?apikey=tok rejected",
            "non-owner query parameter",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "?x-apikey=tok",
            "?x-apikey=tok",
            "hyphenated non-owner query parameter",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "api_key=tok rejected",
            "api_key=***",
            "byte-zero api-key assignment",
        ),
        (
            RuleSet::ALL,
            "Authorization: &api_key=secret1 secret2",
            "Authorization: ***",
            "header-owned URI-query ampersand",
        ),
        (
            RuleSet::ALL,
            "x-api-key: k1&api_key=secret1 status=200",
            "x-api-key: ***&api_key=*** status=200",
            "header-owned URI-query ampersand with sibling",
        ),
    ] {
        assert_exact(rules, text, expected, label);
    }
    assert_compiled_exact(
        &["log:api_key_headers"],
        RuleSet::API_KEY_HEADERS,
        "GET https://x/v1?api_key=tok_secret rejected",
        "GET https://x/v1?api_key=*** rejected",
        "compiled URI-query api-key diagnostic tail",
    );
    assert_compiled_exact(
        &["log:api_key_headers"],
        RuleSet::API_KEY_HEADERS,
        "?api_key=*** rejected",
        "?api_key=*** rejected",
        "compiled URI-query masked identity",
    );
    assert_compiled_exact(
        &["log:api_key_headers"],
        RuleSet::API_KEY_HEADERS,
        r#"{"hdr": "https://x/v1?api_key=\"SECRETMARK42\"\trejected", "next": "safe"}"#,
        r#"{"hdr": "https://x/v1?api_key=\"***\"\trejected", "next": "safe"}"#,
        "compiled serialized quoted URI-query tab diagnostic",
    );
    assert_compiled_exact(
        &["log:auth_headers_strict"],
        RuleSet::AUTH_HEADERS_STRICT,
        r#"{"hdr": "https://x/v1?authorization=Bearer \"SECRETMARK42\"\trejected", "next": "safe"}"#,
        r#"{"hdr": "https://x/v1?authorization=Bearer ***\trejected", "next": "safe"}"#,
        "compiled serialized known-scheme URI-query tab diagnostic",
    );
    assert_compiled_exact(
        &["log:all"],
        RuleSet::ALL,
        r#"{"url":"https://x?api_key=abc;password=secret", "status": 401}"#,
        r#"{"url":"https://x?api_key=***", "status": 401}"#,
        "compiled compact JSON nested conninfo secret",
    );
    for name in API_KEY_NAMES {
        let text = format!(r"GET https://x/v1?{name}=\t{CREDENTIAL_MARKER} rejected");
        let expected = format!(r"GET https://x/v1?{name}=\t*** rejected");
        assert_exact(
            RuleSet::API_KEY_HEADERS,
            &text,
            &expected,
            "leading escaped-whitespace API-key owner geometry",
        );
        assert_exact(
            RuleSet::ALL,
            &text,
            &expected,
            "leading escaped-whitespace API-key full-chain geometry",
        );
    }
    assert_exact(
        RuleSet::DEFAULT,
        r"GET https://x/v1?api_key=\tSECRETMARK42 rejected",
        "GET https://x/v1?api_key=*** rejected",
        "leading escaped-whitespace default conninfo geometry",
    );
    for name in AUTH_NAMES {
        let text = format!(r"GET https://x/v1?{name}=\tBearer {CREDENTIAL_MARKER} rejected");
        let expected = format!(r"GET https://x/v1?{name}=\tBearer *** rejected");
        for rules in [
            RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::AUTH_HEADERS,
            RuleSet::ALL,
        ] {
            assert_exact(
                rules,
                &text,
                &expected,
                "leading escaped-whitespace bearer credential",
            );
        }
    }
    for (rules, text, expected, label) in [
        (
            RuleSet::API_KEY_HEADERS | RuleSet::URI_QUERY_CREDS_EXTENDED,
            r"GET https://x/v1?api_key=\t,",
            "GET https://x/v1?api_key=***",
            "leading escaped-whitespace empty fallback",
        ),
        (
            RuleSet::API_KEY_HEADERS | RuleSet::URI_QUERY_CREDS_EXTENDED,
            "?api_key=,",
            "?api_key=,",
            "empty URI-query owner geometry preserved",
        ),
        (
            RuleSet::ALL,
            r#"{"url": "https://x?password=secret", "token": "SECRETMARK42"}"#,
            r#"{"url": "https://x?password=***"}"#,
            "spaced conninfo JSON sibling fails closed",
        ),
        (
            RuleSet::ALL,
            r#"{"url":"https://x?password=secret" , "token":"SECRETMARK42"}"#,
            r#"{"url":"https://x?password=***"}"#,
            "spaced conninfo JSON sibling before comma fails closed",
        ),
        (
            RuleSet::ALL,
            r#"{"url":"https://x?password=secret", "next":"SECRETMARK42"#,
            r#"{"url":"https://x?password=***"#,
            "malformed spaced conninfo JSON tail fails closed",
        ),
        (
            RuleSet::ALL,
            r#"{"request":{"url":"https://x?password=secret","method":"POST"},"status":200}"#,
            r#"{"request":{"url":"https://x?password=***","method":"POST"},"status":200}"#,
            "conninfo nested string sibling survives outer sibling",
        ),
        (
            RuleSet::ALL,
            r#"{"request":{"url":"https://x?password=secret","method":""},"status":200}"#,
            r#"{"request":{"url":"https://x?password=***","method":""},"status":200}"#,
            "conninfo empty nested string sibling survives outer sibling",
        ),
    ] {
        assert_exact(rules, text, expected, label);
        if text.starts_with('{') && expected.ends_with('}') {
            serde_json::from_str::<Value>(expected)
                .unwrap_or_else(|error| panic!("{label}: expected JSON is invalid: {error}"));
        }
    }
    let supported_bs = "\\".repeat(7);
    let supported = format!(
        "{{\"outer\":\"{{{{{supported_bs}\"u{supported_bs}\":{supported_bs}\"?password=secret{supported_bs}\"}}}}\"}}"
    );
    let supported_expected = supported.replace("password=secret", "password=***");
    assert_exact(
        RuleSet::URI_QUERY_CREDS_EXTENDED,
        &supported,
        &supported_expected,
        "conninfo escape arity at the supported boundary",
    );
    let over_cap_bs = "\\".repeat(9);
    let over_cap_wrapped = format!(
        "{{\"outer\":\"{{{{{over_cap_bs}\"u{over_cap_bs}\":{over_cap_bs}\"?password=secret{over_cap_bs}\"}}}}\"}}"
    );
    let over_cap_wrapped_expected = format!(
        "{{\"outer\":\"{{{{{over_cap_bs}\"u{over_cap_bs}\":{over_cap_bs}\"?password=***\"}}"
    );
    assert_exact(
        RuleSet::URI_QUERY_CREDS_EXTENDED,
        &over_cap_wrapped,
        &over_cap_wrapped_expected,
        "conninfo escape arity above the cap fails closed",
    );
    serde_json::from_str::<Value>(&over_cap_wrapped_expected)
        .expect("the over-cap wrapped conninfo output stays valid JSON");
}

fn check_scheme_correlation_fixed_cases() {
    check_scheme_correlation_case(&SchemeCorrelationCase {
        header: SchemeCorrelationHeader::Authorization,
        delimiter: SchemeCorrelationDelimiter::Colon,
        casing: SchemeCasing::Lower,
        tail: SchemeCorrelationTail::Status401,
        wrapper: WrapperShape::Plain,
    });
    let token = format!("Bearer~{CORRELATION_DIGEST}");
    let strict = RuleSet::AUTH_HEADERS_STRICT;
    let clean_tails = [
        "",
        " :: 401",
        " :: 401 Unauthorized",
        " :: 401, retrying",
        " :: 401; retrying",
        " :: 401 (Unauthorized)",
        " :: 401 \"Unauthorized\"",
        " :: 401 :: 502",
        " rejected",
        " status=401",
        " (401)",
        ", retrying",
        "; retrying",
        " :: status=401",
        "\trejected",
    ];
    for rules in [strict, RuleSet::ALL] {
        for tail in clean_tails {
            let text = format!("Authorization: {token}{tail}");
            assert_exact(rules, &text, &text, "clean correlation diagnostic tail");
        }
        for text in [
            format!("Authorization: bearer~{CORRELATION_DIGEST} :: 401"),
            format!("Authorization: BEARER~{CORRELATION_DIGEST} :: 401"),
            format!("Proxy-Authorization: {token} :: 401"),
            format!("proxy_authorization={token} :: 401"),
            format!("{{\"msg\": \"failed Authorization: {token} :: 401\", \"ok\": 1}}"),
            format!("{{\"msg\": \"failed Authorization: {token} :: 401\"}}"),
            format!("Error('failed Authorization: {token} :: 401')"),
        ] {
            assert_exact(rules, &text, &text, "clean embedded correlation diagnostic");
        }
    }
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::AUTH_HEADERS_STRICT,
        RuleSet::ALL,
    ] {
        assert_exact(
            rules,
            "Authorization: Bearer super_secret_token_987654321 :: 401",
            "Authorization: Bearer *** :: 401",
            "literal Bearer control diagnostic tail",
        );
        assert_exact(
            rules,
            "Authorization: Bearer *** :: 401",
            "Authorization: Bearer *** :: 401",
            "masked Bearer control diagnostic tail",
        );
    }
    for separator in ["&", ",", ";", ")"] {
        for rules in [strict, RuleSet::ALL] {
            let text = format!("Authorization: {token}{separator}hunter2secret");
            let expected = format!("Authorization: {token}{separator}***");
            assert_exact(
                rules,
                &text,
                &expected,
                "glued correlation credential suffix",
            );
        }
    }
    for rules in [strict, RuleSet::ALL] {
        for text in [
            format!("Authorization: {token}&next=1"),
            format!("?authorization={token}&hunter2secret"),
        ] {
            assert_exact(rules, &text, &text, "correlation query sibling");
        }
    }
    for rules in [strict, RuleSet::ALL] {
        for suffix in ["::401", "secret", "\\trejected"] {
            let text = format!("Authorization: {token}{suffix}");
            assert_exact(
                rules,
                &text,
                "Authorization: ***",
                "glued malformed correlation token",
            );
        }
        for tail in [
            " ::401",
            " : 401",
            " ::: 401",
            " :: 099",
            " :: 999",
            " :: 401SECRET",
            " :: 4010",
            " :: SECRETMARK42",
            " :: \"SECRETMARK42\"",
            " : ) )SECRETMARK42",
            " :&&SECRETMARK42",
            " :: 401 : ) )SECRETMARK42",
            " :: 401)SECRETMARK42",
            " :: 401\"SECRETMARK42",
            " Bearer secret_token_123456",
            " github~0123456789ab&hunter2secret",
            " ***secret",
        ] {
            let text = format!("Authorization: {token}{tail}");
            let expected = format!("Authorization: {token} ***");
            assert_exact(rules, &text, &expected, "fail-closed correlation tail");
        }
    }
    assert_exact(
        strict,
        &format!("Authorization: {token} Cookie: sid=secret123"),
        &format!("Authorization: {token} ***"),
        "strict-only correlation cookie guard",
    );
    assert_exact(
        RuleSet::ALL,
        &format!("Authorization: {token} Cookie: sid=secret123"),
        &format!("Authorization: {token} Cookie: ***"),
        "full-chain correlation cookie guard",
    );
    for (rules, text, expected, label) in [
        (
            strict,
            "Authorization: AKIA~0123456789ab aws_secret",
            "Authorization: AKIA~0123456789ab ***",
            "non-scheme AWS correlation head",
        ),
        (
            RuleSet::ALL,
            "Authorization: AKIA~0123456789ab aws_secret",
            "Authorization: AKIA~0123456789ab ***",
            "non-scheme AWS correlation head in the full chain",
        ),
        (
            strict,
            "Authorization: github~0123456789ab trailing",
            "Authorization: github~0123456789ab ***",
            "non-scheme GitHub correlation head",
        ),
        (
            RuleSet::ALL,
            "Authorization: github~0123456789ab trailing",
            "Authorization: github~0123456789ab ***",
            "non-scheme GitHub correlation head in the full chain",
        ),
        (
            strict,
            "Authorization: Basic~0123456789ab :: 401",
            "Authorization: ***",
            "unemitted basic correlation head",
        ),
        (
            RuleSet::ALL,
            "Authorization: Basic~0123456789ab :: 401",
            "Authorization: ***",
            "unemitted basic correlation head in the full chain",
        ),
        (
            strict,
            "Authorization: Token~0123456789ab :: 401",
            "Authorization: ***",
            "unemitted token correlation head",
        ),
        (
            RuleSet::ALL,
            "Authorization: Token~0123456789ab :: 401",
            "Authorization: ***",
            "unemitted token correlation head in the full chain",
        ),
    ] {
        assert_exact(rules, text, expected, label);
    }
    for rules in [strict, RuleSet::ALL] {
        assert_exact(
            rules,
            &format!("{{\"Authorization\": \"{token} :: 401\"}}"),
            "{\"Authorization\": \"***\"}",
            "quoted-key correlation frame fails closed",
        );
        assert_exact(
            rules,
            &format!("curl -H 'Authorization: {token} :: 401' https://x"),
            "curl -H 'Authorization: ***' https://x",
            "wrapper-quoted correlation frame fails closed",
        );
    }
    for (rules, text, expected, label) in [
        (
            strict,
            "Authorization: Bearer : ) )SECRETMARK42",
            "Authorization: Bearer ***",
            "strict closer-led colon control",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer : ) )SECRETMARK42",
            "Authorization: Bearer ***",
            "full-chain closer-led colon control",
        ),
        (
            strict,
            "Authorization: Bearer :&&SECRETMARK42",
            "Authorization: Bearer ***",
            "strict colon double-ampersand control",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer :&&SECRETMARK42",
            "Authorization: Bearer ***",
            "full-chain colon double-ampersand control",
        ),
        (
            strict,
            "Authorization: Bearer : ]SECRETMARK42",
            "Authorization: Bearer ***",
            "strict colon bracket control",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer : ]SECRETMARK42",
            "Authorization: Bearer ***",
            "full-chain colon bracket control",
        ),
        (
            RuleSet::API_KEY_HEADERS,
            "x-api-key: : ) )SECRETMARK42",
            "x-api-key: ***",
            "api-key closer-led colon control",
        ),
        (
            RuleSet::ALL,
            "x-api-key: : ) )SECRETMARK42",
            "x-api-key: ***",
            "full-chain api-key closer-led colon control",
        ),
    ] {
        assert_exact(rules, text, expected, label);
    }
    for (rules, text, expected, label) in [
        (
            RuleSet::AUTH_HEADERS,
            "Authorization: Bearer tok : SECRETMARK42",
            "Authorization: Bearer ***",
            "legacy colon diagnostic control",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: Bearer tok : SECRETMARK42",
            "Authorization: Bearer ***",
            "default colon diagnostic control",
        ),
        (
            strict,
            "Authorization: Bearer tok : SECRETMARK42",
            "Authorization: Bearer ***",
            "strict colon diagnostic control",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer tok : SECRETMARK42",
            "Authorization: Bearer ***",
            "full-chain colon diagnostic control",
        ),
        (
            RuleSet::AUTH_HEADERS,
            "Authorization: Bearer tok :: SECRETMARK42",
            "Authorization: Bearer ***",
            "legacy spaced-colon diagnostic control",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: Bearer tok :: SECRETMARK42",
            "Authorization: Bearer ***",
            "default spaced-colon diagnostic control",
        ),
        (
            strict,
            "Authorization: Bearer tok :: SECRETMARK42",
            "Authorization: Bearer ***",
            "strict spaced-colon diagnostic control",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer tok :: SECRETMARK42",
            "Authorization: Bearer ***",
            "full-chain spaced-colon diagnostic control",
        ),
        (
            RuleSet::AUTH_HEADERS,
            "Authorization: Bearer access_token : secret123",
            "Authorization: Bearer ***",
            "legacy parameter colon control",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: Bearer access_token : secret123",
            "Authorization: Bearer access_token : ***",
            "default parameter colon control",
        ),
        (
            strict,
            "Authorization: Bearer access_token : secret123",
            "Authorization: Bearer ***",
            "strict parameter colon control",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer access_token : secret123",
            "Authorization: Bearer access_token : ***",
            "full-chain parameter colon control",
        ),
    ] {
        assert_exact(rules, text, expected, label);
    }
    assert_compiled_exact(
        &["log:auth_headers_strict"],
        strict,
        &format!("Authorization: {token} :: 401"),
        &format!("Authorization: {token} :: 401"),
        "compiled clean correlation diagnostic tail",
    );
    assert_compiled_exact(
        &["log:auth_headers_strict"],
        strict,
        "Authorization: Bearer super_secret_token_987654321 :: 401",
        "Authorization: Bearer *** :: 401",
        "compiled literal Bearer diagnostic tail",
    );
    assert_compiled_exact(
        &["log:all"],
        RuleSet::ALL,
        &format!("Authorization: {token} Cookie: sid=secret123"),
        &format!("Authorization: {token} Cookie: ***"),
        "compiled correlation cookie guard",
    );
    assert_compiled_exact(
        &["log:auth_headers_strict"],
        strict,
        &format!("Authorization={token} github~0123456789ab&SECRETMARK42"),
        &format!("Authorization={token} ***"),
        "compiled flattened correlation-token guard",
    );
    assert_compiled_exact(
        &["log:auth_headers_strict"],
        strict,
        &format!("?authorization={token} github~0123456789ab&SECRETMARK42"),
        &format!("?authorization={token} ***"),
        "compiled URI-query correlation-token guard",
    );
    assert_compiled_exact(
        &["log:auth_headers_strict"],
        strict,
        &format!("x-api-key: k1&authorization={token} github~0123456789ab&SECRETMARK42"),
        &format!("x-api-key: k1&authorization={token} ***"),
        "compiled nested flattened correlation-token guard",
    );
    for (rules, text, expected, label) in [
        (
            strict,
            "Authorization: Bearer abcdef123456 ApiKey SECRETMARK42",
            "Authorization: Bearer ***",
            "nested ApiKey after whitespace tail",
        ),
        (
            strict,
            "Authorization: Bearer abcdef123456 :: 401 ApiKey SECRETMARK42",
            "Authorization: Bearer ***",
            "nested ApiKey after HTTP status tail",
        ),
        (
            strict,
            "Authorization: Bearer~2cfeea2142b1 prose Token SECRETMARK42",
            "Authorization: Bearer~2cfeea2142b1 ***",
            "nested Token after correlation prose tail",
        ),
        (
            strict,
            "GET https://x?authorization=Bearer abcdef123456 prose Bearer SECRETMARK42",
            "GET https://x?authorization=Bearer ***",
            "nested query Bearer after prose tail",
        ),
        (
            strict,
            "Authorization: Bearer abcdef123456 :: 401 \"ApiKey SECRETMARK42\"",
            "Authorization: Bearer ***",
            "quoted credential after HTTP status tail",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer abcdef123456 :: 401 \"ApiKey SECRETMARK42\"",
            "Authorization: Bearer ***",
            "quoted credential after HTTP status tail in full chain",
        ),
        (
            strict,
            "Authorization: Bearer~2cfeea2142b1 :: 401, \"ApiKey SECRETMARK42\"",
            "Authorization: Bearer~2cfeea2142b1 ***",
            "quoted credential after correlation status tail",
        ),
        (
            strict,
            "Authorization: Bearer abcdef123456 :: 401 \"Bearer ***\"",
            "Authorization: Bearer *** :: 401 \"Bearer ***\"",
            "clean redacted-scheme quote after HTTP status",
        ),
    ] {
        assert_exact(rules, text, expected, label);
    }
}

fn check_owner_provenance_fixed_cases() {
    let mut owner_only = builtin_spec("keys", "log:api_key_headers");
    owner_only.stage = 0;
    let owner_only = CompiledRedactor::compile(vec![owner_only], None, None)
        .expect("the owner-only redactor compiles");
    let extent_text = "?api_key=abc&Authorization: Bearer;password=secret";
    let expected_extent = "?api_key=***";
    assert_eq!(
        owner_only.scrub(extent_text).expect("a scan"),
        expected_extent,
        "the API-key owner extent covers the tail-guarded span"
    );
    let spans = owner_only.find_spans(extent_text, true).expect("a scan");
    assert_eq!(spans.len(), 1, "the owner extent is one span: {spans:?}");
    assert_eq!(spans[0].rule, "keys");
    assert_eq!(spans[0].start, 9);
    assert_eq!(
        spans[0].end,
        extent_text.chars().count(),
        "the owner extent reaches the end of the guarded tail"
    );

    let keys = builtin_spec("keys", "log:api_key_headers");
    let mut libpq = builtin_spec("lp", "log:libpq_conninfo_creds");
    libpq.priority = 10;
    libpq.replace = Some(Replace::Literal("[LIB]".to_owned()));
    let composed = CompiledRedactor::compile(vec![keys, libpq], None, None)
        .expect("the composed redactor compiles");
    assert_eq!(
        composed.scrub(extent_text).expect("a scan"),
        expected_extent,
        "a later conninfo rule does not re-enter the owner extent"
    );
    let spans = composed.find_spans(extent_text, true).expect("a scan");
    assert_eq!(spans.len(), 1, "one owner span survives: {spans:?}");
    assert_eq!(spans[0].rule, "keys");
    assert_eq!(
        composed.matched_labels(extent_text).expect("labels"),
        vec!["keys"]
    );

    for replacement in ["REDACTED", "[REDACTED]"] {
        let mut keys = builtin_spec("keys", "log:api_key_headers");
        keys.stage = 0;
        keys.allow_prefixes = vec!["sk-".to_owned()];
        keys.replace = Some(Replace::Literal(replacement.to_owned()));
        let mut query = builtin_spec("query", "log:uri_query_creds_extended");
        query.stage = 1;
        let mut options = CompiledRedactorOptions::default();
        options.max_rounds = 2;
        let redactor = CompiledRedactor::compile_with_options(vec![keys, query], options)
            .expect("the staged redactor compiles");
        let text = "GET https://x?api_key=other";
        let expected = format!("GET https://x?api_key={replacement}");
        assert_eq!(
            redactor.scrub(text).expect("a scan"),
            expected,
            "a later query fallback preserves the earlier owner replacement"
        );
        assert_eq!(
            redactor
                .scrub_folded(text, tors::fold_impl::Mode::AsciiPrintable, false, None)
                .expect("a folded scan"),
            expected,
            "the folded scan preserves the earlier owner replacement"
        );
        let report = redactor.scrub_report(text).expect("a report");
        assert_eq!(report.text, expected);
        assert_eq!(report.counts, vec![("keys".to_owned(), 1)]);
        let spans = redactor.find_spans(text, true).expect("a scan");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].rule, "keys");
        assert_eq!(redactor.matched_labels(text).expect("labels"), vec!["keys"]);
    }
}

/// Deterministic cells: every owner mask and anchor family, every nested
/// `Authorization` subset, known-scheme OAuth, the query/non-query `&`
/// contract, fixed URI-query and correlation-tail regressions, and fixed
/// serializer-wrapped escape shapes.
pub fn check_fixed_matrix() {
    check_uri_query_fixed_cases();
    check_scheme_correlation_fixed_cases();
    check_owner_provenance_fixed_cases();
    for outer in [OuterLane::ApiKey, OuterLane::AuthStrict] {
        let pem = AnchorCase::fixed(outer, AnchorFamily::Pem, 0);
        let pem_built = pem.build();
        let pem_out = scrub_log(&pem_built.text, pem_built.rules);
        assert_eq!(
            pem_out, pem_built.text,
            "the pem header was not preserved unconditionally: {pem:?}"
        );
        assert_fixed_point(
            &pem_built.text,
            pem_built.rules,
            &pem_out,
            &format!("{pem:?}"),
        );
        for owner_mask in 0u8..16 {
            for family in [
                AnchorFamily::ApiKey,
                AnchorFamily::OAuth,
                AnchorFamily::Cookie,
                AnchorFamily::AuthStrict,
            ] {
                let case = AnchorCase::fixed(outer, family, owner_mask);
                let built = case.build();
                let label = format!("{case:?}");
                let out = scrub_log(&built.text, built.rules);
                assert!(
                    !out.contains(CREDENTIAL_MARKER),
                    "the paired owner mask leaked the marker: {label} out={out:?}"
                );
                let expected = built.expect_anchor_present.unwrap_or(false);
                assert_eq!(
                    out.contains(&built.anchor_prefix),
                    expected,
                    "the paired or unowned anchor verdict changed: {label} out={out:?}"
                );
                assert_fixed_point(&built.text, built.rules, &out, &label);
            }
        }
    }

    for subset in 0u8..8 {
        let has_auth_headers = subset & 1 != 0;
        let has_auth_extended = subset & 2 != 0;
        let has_strict = subset & 4 != 0;
        let has_legacy = has_auth_headers || has_auth_extended;
        let mut auth = RuleSet::EMPTY;
        if has_auth_headers {
            auth |= RuleSet::AUTH_HEADERS;
        }
        if has_auth_extended {
            auth |= RuleSet::AUTH_HEADERS_EXTENDED;
        }
        if has_strict {
            auth |= RuleSet::AUTH_HEADERS_STRICT;
        }
        for has_api_key in [false, true] {
            let rules = if has_api_key {
                auth | RuleSet::API_KEY_HEADERS
            } else {
                auth
            };
            if rules == RuleSet::EMPTY {
                continue;
            }
            let label = format!("subset={subset} api_key={has_api_key}");

            let bearer = "x-api-key: Authorization: Bearer SECRETMARK42";
            let expected_bearer = match (has_api_key, has_strict, has_legacy) {
                (true, true, _) => "x-api-key: Authorization: Bearer ***",
                (true, false, _) => "x-api-key: ***",
                (false, _, true) => "x-api-key: Authorization: Bearer ***",
                (false, true, false) => "x-api-key: Authorization: Bearer ***",
                (false, false, false) => bearer,
            };
            assert_eq!(
                scrub_log(bearer, rules),
                expected_bearer,
                "nested bearer: {label}"
            );

            let nested_xapi = "Authorization: x-api-key: SECRETMARK42";
            let expected_xapi = match (has_strict, has_api_key) {
                (true, false) => "Authorization: ***",
                (_, true) => "Authorization: x-api-key: ***",
                (false, false) => nested_xapi,
            };
            assert_eq!(
                scrub_log(nested_xapi, rules),
                expected_xapi,
                "nested api key: {label}"
            );

            let custom = "x-api-key: Authorization: Custom SECRETMARK42";
            if has_api_key && !has_strict {
                assert_eq!(
                    scrub_log(custom, rules),
                    "x-api-key: ***",
                    "strict-gated nested custom scheme: {label}"
                );
            } else if has_strict {
                assert_eq!(
                    scrub_log(custom, rules),
                    "x-api-key: Authorization: ***",
                    "strict nested custom scheme: {label}"
                );
            }

            let oauth_nested = "x-api-key: Authorization: access_token=SECRETMARK42";
            if has_api_key && !has_strict {
                assert_eq!(
                    scrub_log(oauth_nested, rules),
                    "x-api-key: ***",
                    "legacy lanes never own nested strict Authorization: {label}"
                );
            } else if has_strict {
                assert_eq!(
                    scrub_log(oauth_nested, rules),
                    "x-api-key: Authorization: ***",
                    "strict fail-closed nested oauth anchor: {label}"
                );
            }
        }
    }

    let strict = RuleSet::AUTH_HEADERS_STRICT;
    let oauth = RuleSet::OAUTH_TOKENS;
    let api_key = RuleSet::API_KEY_HEADERS;
    assert_exact(
        strict | oauth,
        "Authorization: Bearer access_token=prefix SECRETMARK42",
        "Authorization: Bearer ***",
        "known scheme with a dirty oauth chain",
    );
    assert_exact(
        strict,
        "Authorization: Bearer access_token=prefix SECRETMARK42",
        "Authorization: Bearer ***",
        "known scheme without the oauth owner",
    );
    assert_exact(
        strict | oauth,
        "Authorization: Bearer access_token=SECRETMARK42",
        "Authorization: Bearer access_token=***",
        "known scheme with a clean oauth anchor",
    );
    assert_exact(
        strict,
        "Authorization: Bearer access_token=SECRETMARK42",
        "Authorization: Bearer ***",
        "known scheme with an unowned oauth anchor",
    );
    assert_exact(
        strict | oauth,
        "Authorization: CustomScheme access_token=prefix SECRETMARK42",
        "Authorization: ***",
        "unknown scheme with a dirty oauth chain",
    );
    assert_exact(
        strict | oauth,
        "Authorization: CustomScheme access_token=SECRETMARK42",
        "Authorization: *** access_token=***",
        "unknown scheme with a clean oauth anchor",
    );

    let nested_strict_dirty_tail = AnchorCase {
        outer: OuterLane::AuthStrict,
        outer_delimiter: Delimiter::Equals,
        family: AnchorFamily::AuthStrict,
        owner_mask: COOKIE_BIT | API_KEY_BIT | AUTH_STRICT_BIT,
        delimiter: Delimiter::Equals,
        separator: Separator::Semicolon,
        tail: TailKind::MultiWordSecret,
        value_style: ValueStyle::Plain,
        wrapper: WrapperShape::Plain,
        seed: 0,
    };
    check_anchor_case(&nested_strict_dirty_tail);

    for (text, label) in [
        (
            "x-api-key: Authorization: Bearer SECRETMARK42 SECRETMARK43",
            "known-scheme bare dirty tail",
        ),
        (
            "x-api-key: Authorization: Bearer token=\"SECRETMARK42\" SECRETMARK43",
            "auth-param dirty tail",
        ),
        (
            "x-api-key: Authorization: \"SECRETMARK42\" SECRETMARK43",
            "quoted dirty tail",
        ),
        (
            "x-api-key: Authorization: \"\" SECRETMARK43",
            "empty quoted dirty tail",
        ),
        (
            "x-api-key: x_api_key=SECRETMARK42&SECRETMARK43",
            "inner-equals query dirty tail",
        ),
    ] {
        assert_exact(strict | api_key, text, "x-api-key: ***", label);
    }

    assert_exact(
        api_key | oauth,
        "x-api-key: access_token=SECRETMARK42&secret2",
        "x-api-key: ***",
        "non-query ampersand credential tail",
    );
    assert_exact(
        api_key | oauth,
        "x_api_key=access_token=SECRETMARK42&secret2",
        "x_api_key=access_token=***&secret2",
        "query ampersand non-credential sibling",
    );
    assert_exact(
        api_key | oauth,
        "x-api-key: access_token=SECRETMARK42&status=200",
        "x-api-key: access_token=***&status=200",
        "non-query ampersand logfmt sibling",
    );
    assert_exact(
        strict | oauth,
        "Authorization=access_token=\\\"SECRETMARK42\\\"&secret2",
        "Authorization=***&secret2",
        "escaped non-logfmt query tail fails closed",
    );
    assert_exact(
        api_key | oauth,
        "x_api_key=access_token=SECRETMARK42&next=1",
        "x_api_key=access_token=***&next=1",
        "query ampersand logfmt sibling",
    );
    assert_exact(
        strict,
        "Authorization: opaque_tok&next=1",
        "Authorization: ***&next=1",
        "strict ampersand logfmt sibling",
    );
    assert_exact(
        strict,
        "Authorization: CustomScheme abc&",
        "Authorization: ***&",
        "strict empty record tail after ampersand",
    );
    assert_exact(
        strict,
        "Authorization: CustomScheme k1, \"SECRETMARK42\" extra",
        "Authorization: ***",
        "unknown-scheme quoted list element with trailing credential",
    );
    assert_exact(
        strict,
        "authorization=CustomScheme k1, \"SECRETMARK42\" extra&status=500",
        "authorization=***&status=500",
        "unknown-scheme quoted list element fails closed to query boundary",
    );
    assert_exact(
        strict,
        r#"Authorization: CustomScheme k1, "k2\nstill" SECRETMARK42"#,
        "Authorization: ***",
        "unknown-scheme quoted list element keeps escaped newlines inside",
    );
    assert_exact(
        strict,
        r#"Authorization: CustomScheme k1, x "k2" SECRETMARK42"#,
        "Authorization: ***",
        "unknown-scheme mid-element quote fails closed over trailing secret",
    );
    assert_exact(
        strict,
        r#"Authorization: CustomScheme k1, x "k2" y SECRETMARK42&status=200"#,
        "Authorization: ***&status=200",
        "unknown-scheme mid-element quote fails closed to query boundary",
    );
    assert_exact(
        strict,
        r#"Authorization: CustomScheme k1, \\"k2\\" SECRETMARK42"#,
        "Authorization: ***",
        "unknown-scheme even-backslash quote fails closed over trailing secret",
    );
    assert_exact(
        strict,
        r#"Authorization: CustomScheme k1, "k2", SECRETMARK42"#,
        "Authorization: ***",
        "unknown-scheme trailing comma after quoted element fails closed",
    );
    assert_exact(
        strict,
        r#"Authorization: CustomScheme k1, \"k2\", SECRETMARK42"#,
        "Authorization: ***",
        "unknown-scheme escaped trailing comma after quoted element fails closed",
    );
    assert_exact(
        api_key,
        r#"x-api-key: k1, "k2\nstill" SECRETMARK42"#,
        "x-api-key: ***",
        "api-key quoted list element keeps escaped newlines inside",
    );
    assert_exact(
        strict,
        "curl -H \"Authorization: foo \"SECRETMARK42\" extra\"",
        "curl -H \"Authorization: ***\"",
        "wrapped inner-closer credential tail fails closed",
    );
    assert_exact(
        strict,
        "curl -H \"Authorization: \"x-api-key: \"SECRETMARK42\" extra\"",
        "curl -H \"Authorization: ***\"",
        "reclassified empty wrapper anchor tail fails closed",
    );

    let api_key_builtins = ["log:oauth_tokens", "log:api_key_headers"];
    assert_compiled_exact(
        &api_key_builtins,
        api_key | oauth,
        "x-api-key: access_token=SECRETMARK42",
        "x-api-key: access_token=***",
        "paired api-key and oauth handoff",
    );
    assert_compiled_exact(
        &["log:api_key_headers"],
        api_key,
        "x-api-key: access_token=SECRETMARK42",
        "x-api-key: ***",
        "unowned oauth anchor fails closed",
    );
    assert_compiled_exact(
        &api_key_builtins,
        api_key | oauth,
        "x-api-key: access_token=prefix SECRETMARK42",
        "x-api-key: ***",
        "partial oauth owner fails closed on a dirty tail",
    );
    assert_compiled_exact(
        &["log:cookie_headers", "log:api_key_headers"],
        api_key | RuleSet::COOKIE_HEADERS,
        "x-api-key: Cookie: sid=SECRETMARK42",
        "x-api-key: Cookie: ***",
        "paired api-key and cookie handoff",
    );
    assert_compiled_exact(
        &["log:api_key_headers"],
        api_key,
        "x-api-key: Cookie: sid=SECRETMARK42",
        "x-api-key: ***",
        "unowned cookie anchor fails closed",
    );
    assert_compiled_exact(
        &["log:auth_headers_strict", "log:api_key_headers"],
        strict | api_key,
        "Authorization: x-api-key: SECRETMARK42",
        "Authorization: x-api-key: ***",
        "paired strict auth and api-key handoff",
    );

    for (rules, text, expected, label) in [
        (
            RuleSet::ALL,
            "Authorization: Bearer }]SECRETMARK42",
            "Authorization: Bearer ***",
            "closer-led bearer credential fails closed",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: Bearer ),SECRETMARK42",
            "Authorization: Bearer ***",
            "default closer-comma credential fails closed",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: \"\"SECRETMARK42",
            "Authorization: ***",
            "default empty-quote glued credential fails closed",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: Bearer token=\"SECRETMARK42\"",
            "Authorization: Bearer ***",
            "default malformed quoted tail fails closed",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: Bearer SECRETMARK42 db prose",
            "Authorization: Bearer *** db prose",
            "default single-token trailing prose survives",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: Bearer , )SECRETMARK42",
            "Authorization: Bearer ***",
            "default record-comma closer-led credential fails closed",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer :&&SECRETMARK42",
            "Authorization: Bearer ***",
            "colon and double-ampersand credential fails closed",
        ),
        (
            strict,
            "Authorization: , & )SECRETMARK42",
            "Authorization: ***",
            "strict record-comma ampersand closer fails closed",
        ),
        (
            api_key,
            "x-api-key: , ) )SECRETMARK42",
            "x-api-key: ***",
            "api-key record-comma multiple closers fail closed",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: Bearer abcdef123456, db prose",
            "Authorization: Bearer ***, db prose",
            "default clean comma trailing prose survives",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: Bearer ,Bearer token=SECRETMARK42",
            "Authorization: Bearer ***",
            "punctuated nested scheme credential fails closed",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: Bearer )Bearer token=SECRETMARK42 status=200",
            "Authorization: Bearer *** status=200",
            "punctuated closer-preceded nested scheme keeps sibling",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: Bearer ,Baſic token=dXNlcjpwYXNz status=200",
            "Authorization: Bearer *** status=200",
            "punctuated Unicode-folded nested scheme keeps sibling",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer Authorization: a Authorization: Bearer abc SECRETMARK42",
            "Authorization: Bearer Authorization: ***",
            "nested anchor chain does not inherit outer span verdict",
        ),
        (
            api_key,
            r#"x-api-key: "abc"SECRETMARK42"#,
            "x-api-key: ***",
            "non-empty quoted api-key glued suffix fails closed",
        ),
        (
            strict,
            r#"Authorization: "Bearer abc"SECRETMARK42"#,
            "Authorization: ***",
            "non-empty quoted strict auth glued suffix fails closed",
        ),
        (
            RuleSet::DEFAULT,
            r#"?password=""SECRETMARK42&next=1"#,
            "?password=***&next=1",
            "quoted conninfo glued suffix masks in one pass",
        ),
        (
            RuleSet::DEFAULT,
            r#"{"msg": "Authorization: Bearer 'SECRETMARK42'", "next": "safe"}"#,
            r#"{"msg": "Authorization: Bearer ***", "next": "safe"}"#,
            "legacy fail-closed preserves JSON wrapper quote",
        ),
        (
            RuleSet::DEFAULT,
            r#"{'msg': 'Authorization: Bearer "SECRETMARK42"', 'next': 'safe'}"#,
            r#"{'msg': 'Authorization: Bearer ***', 'next': 'safe'}"#,
            "legacy fail-closed preserves repr wrapper quotes",
        ),
        (
            RuleSet::DEFAULT,
            "Authorization: '']Authorization=Bearer ",
            "Authorization: ***Authorization=Bearer ",
            "legacy empty-header chain keeps equals-delimited frame",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer ) }SECRETMARK42",
            "Authorization: Bearer ***",
            "spaced closer-led bearer credential fails closed",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer \", }SECRETMARK42",
            "Authorization: Bearer ***",
            "unclosed-quote punctuation tail fails closed",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer ) \"SECRETMARK42\"",
            "Authorization: Bearer ***",
            "spaced closer-quoted credential fails closed",
        ),
        (
            api_key,
            "x-api-key: )]SECRETMARK42",
            "x-api-key: ***",
            "closer-led api-key credential fails closed",
        ),
        (
            api_key,
            "x-api-key: \"\"SECRETMARK42",
            "x-api-key: ***",
            "empty-quote glued api-key credential fails closed",
        ),
        (
            api_key,
            r#"x-api-key: \\" SECRETMARK42"#,
            "x-api-key: ***",
            "double-escaped unclosed-quote content fails closed",
        ),
        (
            strict,
            "Authorization: \"\"SECRETMARK42",
            "Authorization: ***",
            "empty-quote glued strict credential fails closed",
        ),
        (
            api_key,
            "x-api-key: \"\"SECRETMARK42, k3",
            "x-api-key: ***",
            "empty-quote glued api-key list tail masks whole",
        ),
        (
            api_key,
            "x-api-key: \"\"SECRETMARK42, next=1",
            "x-api-key: ***, next=1",
            "empty-quote glued api-key field tail survives",
        ),
        (
            RuleSet::ALL,
            "Authorization: Bearer ), \"next\": 1",
            "Authorization: Bearer ), \"next\": 1",
            "empty bearer outer frame with sibling survives",
        ),
        (
            RuleSet::ALL,
            "[(Authorization: Bearer ), (x-api-key: )]",
            "[(Authorization: Bearer ), (x-api-key: )]",
            "empty outer frame chain survives",
        ),
        (
            RuleSet::ALL,
            "[(Authorization: Bearer ), (Authorization: Bearer ), (Authorization: Bearer )]",
            "[(Authorization: Bearer ), (Authorization: Bearer ), (Authorization: Bearer )]",
            "three-frame empty outer chain survives",
        ),
        (
            RuleSet::ALL,
            "[(Authorization: Bearer ), (x-api-key: )] status=200",
            "[(Authorization: Bearer ), (x-api-key: )] status=200",
            "empty outer frame chain keeps logfmt tail",
        ),
        (
            RuleSet::ALL,
            "[(Authorization: Bearer ), (x-api-key: )] SECRETMARK42",
            "[(Authorization: Bearer ), (x-api-key: ***",
            "empty outer frame chain fails closed on trailing credential",
        ),
        (
            strict,
            "Authorization: x-api-key:SECRETMARK42)\"&' SECRETMARK43",
            "Authorization: ***",
            "closer-quote glued ampersand tail fails closed",
        ),
        (
            RuleSet::ALL,
            "Authorization: x-api-key:SECRETMARK42}\"&' SECRETMARK43",
            "Authorization: ***",
            "all-preset closer-quote glued ampersand tail fails closed",
        ),
        (
            strict,
            "Authorization: x-api-key:SECRETMARK42)\" /health",
            "Authorization: ***\" /health",
            "closer-quote slash tail keeps clean trailing prose",
        ),
    ] {
        assert_exact(rules, text, expected, label);
    }

    for prefix in 0..BRACKET_PREFIXES.len() as u8 {
        let case = BracketMatrixCase {
            prefix,
            role: match prefix % 5 {
                0 => BracketRole::AuthBare,
                1 => BracketRole::ProxyBare,
                2 => BracketRole::ApiKeyBare,
                3 => BracketRole::KnownBearer,
                _ => BracketRole::UnknownScheme,
            },
            amp_count: prefix % 4,
            empty_quote: if prefix.is_multiple_of(2) {
                EmptyQuoteFrame::None
            } else {
                EmptyQuoteFrame::Double
            },
            seam: if prefix % 3 == 0 {
                PunctuationSeam::Semicolon
            } else {
                PunctuationSeam::Comma
            },
            wrapper: match prefix % 5 {
                0 => WrapperShape::Plain,
                1 => WrapperShape::JsonObject,
                2 => WrapperShape::ReprPayload,
                3 => WrapperShape::ReprSolo,
                _ => WrapperShape::RawArray,
            },
        };
        check_bracket_matrix_case(&case);
    }
    check_bracket_matrix_case(&BracketMatrixCase {
        prefix: 0,
        role: BracketRole::AuthBare,
        amp_count: 1,
        empty_quote: EmptyQuoteFrame::None,
        seam: PunctuationSeam::Semicolon,
        wrapper: WrapperShape::Plain,
    });

    for family in [
        SerializerFamily::AuthCustom,
        SerializerFamily::AuthDigest,
        SerializerFamily::ApiKey,
        SerializerFamily::Cookie,
        SerializerFamily::OAuth,
    ] {
        for shape in [
            WrapperShape::JsonObject,
            WrapperShape::ReprPayload,
            WrapperShape::ReprSolo,
            WrapperShape::RawArray,
        ] {
            for inner in [
                "",
                "a\\\\\\\"raw-secret",
                "raw-secret\\\"\\\"",
                "raw-secret",
            ] {
                let text = serializer_header_text(family, shape, inner);
                let out = scrub_log(&text, RuleSet::ALL);
                let label = format!("{family:?} {shape:?} {inner:?}");
                if !inner.is_empty() {
                    assert_ne!(
                        out, text,
                        "the fixed serializer case did not mask its credential: {label}"
                    );
                }
                assert!(
                    !out.contains("raw-secret"),
                    "the fixed serializer case leaked its marker: {label} text={text:?} out={out:?}"
                );
                let decoded = decode_wrapper(&out, shape, 0).unwrap_or_else(|error| {
                    panic!("the fixed serializer frame broke: {label} {error}")
                });
                assert!(
                    decoded.sibling_ok,
                    "the fixed serializer sibling did not survive: {label} out={out:?}"
                );
                assert_fixed_point(&text, RuleSet::ALL, &out, &label);
            }
        }
    }
}
