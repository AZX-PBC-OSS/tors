//! Secret-token redaction grammars, the pure-Rust core of
//! `tors.scrub_secrets` (and the `secret_tokens` rule of
//! `tors.scrub_log_text`): the credential shapes operators hit in logs,
//! each a hand-rolled single-pass scanner over a pinned, cited vendor
//! shape; the major-service rows are shared with `scrub_pii`.
//!
//! ## The grammars
//!
//! Two families of grammar live here. The core grammars keep their
//! pinned shapes (the one behavioural change is `pem_key`'s RFC 7468 §4
//! fix: the zero-word PKCS#8 `PRIVATE KEY` label is the private-key
//! label, so that block now redacts instead of leaking), and the
//! major-service vendor grammars
//! share their canonical spelling with the keys rule's table
//! (`pii_impl::KeyGrammar`, the one source both scanners consume — a
//! grammar can never drift between `scrub_secrets` and `scrub_pii`):
//!
//! * `aws_access_key`: `AKIA`/`ASIA` + at least 16 chars of `[0-9A-Z]`,
//!   the tail consumed MAXIMALLY (a key glued to further tail-class
//!   material is one long key — the keys rule's own doctrine, and what
//!   keeps the pass strictly idempotent: a width-cut residue glued
//!   behind the token's own 12-hex digest composes the prefixless
//!   legacy class's 40-hex shape, a fuzz-proven break); a shorter run
//!   is a near-miss non-match.
//!   The two prefixes are the access-key-ID heads AWS's own docs spell
//!   (the `AKIA` + `IOSFODNN7EXAMPLE` example, IAM's "Manage access
//!   keys" page); the tail
//!   alphabet is uppercase letters and digits, Amazon's example carrying
//!   both `I` and `O`, so there is no I/O exclusion to implement (the
//!   base32-ish folklore is not in Amazon's docs and is not pinned
//!   here). detect-secrets' AWS detector
//!   (`(?:A3T[A-Z0-9]|ABIA|ACCA|AKIA|ASIA)[0-9A-Z]{16}`) has no
//!   trailing boundary and tors's maximal tail redacts a SUPERSET of
//!   its span; trufflehog's
//!   (`\b(?:AKIA|ABIA|ACCA)[A-Z0-9]{16}\b`) brackets the
//!   exact-width spellings the same way. tors pins
//!   the two live/temporary credential prefixes and the 16-char
//!   minimum. AWS documents no checksum for access key IDs, so none is
//!   validated and none is claimed. The keys rule's wider AWS
//!   resource-ID prefix set (`AGPA`/`AIDA`/…) stays keys-rule-only: this
//!   rule's 0.18 surface is the two credential prefixes.
//! * `slack_token`: case-insensitive `xox[abprso]-` + one or more
//!   digit-run/dash sections + a final alphanumeric run
//!   (`pii_impl::slack_match_at`, the shared canonical matcher). Slack's
//!   docs pin the prefixes they document today (`xoxb-` bot, `xoxp-`
//!   user) and the dash-separated section structure whose final section
//!   is the secret (32 chars now, 6/10 before August 2016); the full
//!   grammar is detect-secrets' Slack detector,
//!   `xox(?:a|b|p|o|s|r)-(?:\d+-)+[a-z0-9]+` under IGNORECASE, pinned
//!   verbatim including its case-insensitivity (the head's Unicode simple
//!   folds included). The digit and final-run classes are ASCII only:
//!   Python's `\d` under the cited pattern
//!   would also match Unicode digits (`xoxb-١٢٣-…`), which the scanner
//!   refuses — the documented scanner/oracle divergence. Trufflehog's stricter
//!   two-numeric-sections spelling (`xoxb\-[0-9]{10,13}\-[0-9]{10,13}…`)
//!   is a subset; the looser cited grammar is the one pinned (a
//!   redactor's misses are the dangerous direction). Slack's `xapp-`
//!   app-level prefix is a different head and stays out.
//! * `stripe_key`: `(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{24,}`, the
//!   tail consumed maximally (the shared table's six heads). Stripe's
//!   docs pin the six prefixes
//!   (`pk_live_`/`rk_live_`/`sk_live_` and the `_test_` spellings) and
//!   do not pin a length; trufflehog's detector
//!   (`[rs]k_live_[a-zA-Z0-9]{20,247}`) brackets the documented example
//!   key spelling (`sk_live_` + 24). tors pins 24+ so the documented
//!   shape always matches and newer longer keys match too. No checksum
//!   is documented by Stripe; none is validated or claimed. Live versus
//!   test is visible in the prefix and the REPORT says which
//!   (`stripe_live`/`stripe_test`); publishable `pk_` keys are not
//!   secrets by Stripe's own table and scrub anyway (over-redaction,
//!   safe direction). Stripe's organization key prefix `sk_org_` (no
//!   live/test half in Stripe's docs) stays a documented exclusion.
//! * `github_token`: `(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}` — at
//!   least 36, the tail consumed maximally (the aws posture). The
//!   pre-2021 legacy class (a maximal hex run of exactly 40 chars at a
//!   word boundary) is the SEPARATE opt-in `github_legacy_token` lane:
//!   it is indistinguishable from a git SHA, so it never rides a
//!   high-precision default. GitHub's token-format post pins the five
//!   prefixes, the `_` separator, the base62 random portion, and the
//!   old formats it replaced ("hex-encoded 40 character strings that
//!   are indistinguishable from other encoded data like SHA hashes");
//!   trufflehog's detector
//!   (`\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[a-zA-Z0-9_]{36,255}\b`)
//!   carries the same prefix set. GitHub DEFINES a checksum (a 32-bit
//!   CRC32 base62-encoded in the last 6 chars) but does not publish its
//!   exact construction, so tors validates no checksum and claims none:
//!   the shape is recall-biased by design. The fine-grained
//!   `github_pat_` shape is a DIFFERENT rule here (`github_pat`).
//! * `pem_key`: the `-----BEGIN [words] PRIVATE KEY-----` …
//!   `-----END [same words] PRIVATE KEY-----` block span (RFC 7468's
//!   framing; zero algorithm words is §4's PKCS#8 `PRIVATE KEY` label),
//!   the WHOLE block the redacted span. The marker parser and END index
//!   are the keys rule's own (`pii_impl::pem_marker_end`,
//!   `pii_impl::pem_end_index`), reused, not reimplemented: both
//!   markers required, the label's words equal, the PGP
//!   ` PRIVATE KEY BLOCK-----` close accepted the same way.
//!
//! The major-service grammars added on top of the 0.18 set, one row each
//! in the shared table (provenance, citations and recall-broadening
//! disclosures live once, on `pii_impl::KeyGrammar`):
//!
//! * `github_pat` — `github_pat_[A-Za-z0-9_-]{22,}` (GitHub's
//!   fine-grained PAT head; observed/consumer grammar, 22+ floor).
//! * `github_legacy_token` — the bare 40-hex class alone (opt-in).
//! * `airtable_token` — `pat[A-Za-z0-9]{14}\.[0-9a-fA-F]{64,}`.
//! * `sendgrid_key` — `SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43,}`.
//! * `webhook_secret` — `whsec_[A-Za-z0-9+/=_-]{24,}` and
//!   `whsk_[A-Za-z0-9+/=]{24,}` (Standard Webhooks v1/v2a and Stripe).
//! * `huggingface_token` — `hf_[A-Za-z0-9]{20,}`.
//! * `groq_key` — `gsk_[A-Za-z0-9]{20,}`.
//! * `npm_token` — `npm_[A-Za-z0-9]{36,}`.
//! * `pypi_token` — `pypi-AgE[A-Za-z0-9_-]{50,}`.
//! * `pem_key_truncated` — the fused superset lane of `pem_key`: a
//!   complete block keeps its normal span, an unterminated
//!   `-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----` redacts through EOF.
//!
//! ## Rule selection and presets
//!
//! `rules=None` and `rules="default"` both select `SECRET_RULES_DEFAULT`,
//! the high-precision lane: every prefixed/marker vendor grammar
//! (`github_token` is the prefixed `gh[posur]_` heads only) plus
//! complete `pem_key` blocks, excluding the bare 40-hex class and the
//! truncated-PEM lane — no git-SHA false positives. `SECRET_RULES_ALL`
//! is every grammar: the default set plus `github_legacy_token` and
//! `pem_key_truncated`. An explicit sequence selects exactly its names,
//! `[]` is the identity.
//!
//! ## Composition
//!
//! One left-to-right scan. At each non-blocked boundary, the enabled
//! grammars eligible for that boundary are tried in deterministic
//! longest-prefix-first order over the shared table (`github_pat_`
//! before any `gh[posur]_` head, so the fine-grained kind is reported),
//! the first holding grammar winning the span. `github_legacy_token`
//! (bare 40-hex) is tried only when no prefixed/marker grammar matched
//! at that position. `pem_key` and `pem_key_truncated` are ONE fused
//! PEM scan when both are selected (the truncated lane is a superset),
//! both reporting `pem_private_key`.
//!
//!
//! ## Boundary discipline
//!
//! Anchored boundaries everywhere, no mid-token matches. The shared
//! left-boundary gate (`pii_impl::key_left_boundary`) classifies the byte
//! before `pos` into three states while keeping `'-'` inside the shared
//! tail class `[A-Za-z0-9_-]` (`pii_impl::is_key_tail_byte`):
//!
//! * `Clean`: start of input, non-tail byte, complete escape sequence
//!   (`%XX`, `\uXXXX`, …), ANSI CSI sequence, or PEM BEGIN head — every
//!   grammar may fire.
//! * `Hyphen`: literal ASCII `'-'` (not ending an escape/CSI or opening
//!   PEM) — allowed for unambiguous vendor prefixes (`allows_hyphen_left`,
//!   plus the modern `gh?_` and Slack lanes) so hyphen-joined labels and
//!   flags (`-AKIA…`, `build-hf_…`, `prefix-xoxb-…`) scrub cleanly, while
//!   short 1–3 lowercase hyphenated heads (`sk-`, `xai-`, `ak-`, `wk-`,
//!   `fw-`, `cn-`, `wd-`, `w-`, `wa-`), `Bearer` JWTs, and bare 40-hex legacy
//!   tokens require `Clean`.
//! * `Blocked`: word byte (`[A-Za-z0-9_]`) without escape/CSI/PEM
//!   carve-out — mid-token for every grammar (`XAKIA…`, `my_AKIA…`,
//!   `env_hf_…`).
//!
//! The escape/CSI carve-outs do NOT start the legacy hex class's head
//! fresh: that class adds its own word-boundary rule (before- and
//! after-chars outside `[A-Za-z0-9_]`), and an escape or CSI tail byte
//! can itself be a word char (`%4D`, a CSI final letter), so a hex run
//! behind such a tail stays glued and refused even where a prefix grammar
//! fires — pinned by `test_legacy_hex_after_a_json_escape_stays_glued`.
//! The tail runs are maximal over their own alphabets. The prefixless
//! legacy hex class is exact-width: a candidate inside a LONGER run of
//! its own alphabet is a near-miss and does not match.
//!
//! ## Linearity
//!
//! One pass over the input, linear in it, the contract every pass here
//! owes the scrub API. Every failed `KeyTail::Run` walk is bounded by
//! `min - 1` bytes (`O(1)`), and a matching run advances `pos = end`
//! without rescanning its interior; every `KeyTail::Split` bounds its
//! exact-width first segment to `first_width + 1` bytes (`O(1)`) and
//! fails its second segment only below `second_min` (`O(1)`); a
//! `KeyTail::GuardedRun` makes at most two linear walks over its maximal
//! run (the run walk plus the guard pass over an in-band candidate), and
//! only from a run start (a position inside the run is `Blocked`, and a
//! `Hyphen` boundary skips its hyphen-denied head, while an escape/CSI
//! carve-out implies a non-tail byte and so opens a fresh run); Slack
//! walks only digit-dash runs disjoint from any later `xox?` head; and
//! `jwt_match_at` plus `github_legacy_match_at` require `Clean` so failed
//! JWT segment walks and 40-hex scans cannot re-anchor on hyphens inside
//! a single run. Every byte is class-walked O(1) times, and no shape
//! composes a quadratic rescan.
//!
//! ## Tokens and the report
//!
//! `scrub_secrets` replaces each span with `<head>~<digest>`: the head
//! is the match's own non-secret prefix verbatim (`AKIA`, `xoxb`,
//! `sk_live_`, `ghp_`, `github_pat_`, `pat`, `whsec_`), or a constant when
//! the grammar has none (`github` for the legacy hex class, `PEM` for the
//! block span), and
//! `<digest>` is the first 12 hex chars of `sha256(salt + match)` over
//! the FULL match, the keys rule's own token construction
//! (`pii_impl::token_digest`). The default salt is this module's own
//! frozen domain-separation tag (`SECRETS_DEFAULT_SALT`), so a secret
//! digest never aliases a `scrub_pii` digest at the default settings.
//! Tokens are fixed points by construction: every prefix's tail check
//! lands on the `~` (never its own alphabet), the digest hex spells no
//! prefix, and the constant heads are not candidate material, so
//! `scrub_secrets` is strictly idempotent.
//!
//! `scrub_secrets_report` returns the same scrub plus the accounting
//! (`text`, per-kind counts, spans in input coordinates): one scan, so
//! the spans ARE input coordinates and no offset mapping exists.
//!
//! The span kinds (`SecretKind`) are finer than the rule selection
//! (`SecretRules`): the `stripe_key` rule reports `stripe_live` and
//! `stripe_test` separately, and the GitHub lanes report the prefixed,
//! fine-grained and legacy classes separately.
//!
//! False-positive posture, per grammar (prefix + length classes are
//! intentionally recall-biased; the docs say so, docs/api.md carries the
//! same table):
//!
//! * `aws_access_key`: FP only on `[0-9A-Z]` strings of at least 20 chars
//!   with an `AKIA`/`ASIA` head at a clean or hyphen boundary; no checksum
//!   exists to check.
//! * `slack_token`: FP on any `xox?-digit-dash-alnum` shape; the
//!   digit-section structure is Slack-specific enough that FP shows up
//!   almost only in token-shaped test fixtures.
//! * `stripe_key`: FP on 32+-char alnum strings behind a stripe prefix;
//!   `pk_` keys are not secrets and scrub anyway.
//! * `github_token` (modern): FP on random 40-char base62 strings with
//!   a `gh?_` head; the vendor checksum is unimplemented (construction
//!   unpublished). `github_pat` shares the posture over its 22+ floor.
//! * `github_legacy_token`: MAXIMAL recall
//!   bias: every clean 40-char hex run matches, SHA-1 digests and git
//!   commit ids included; the class exists because GitHub's own pre-2021
//!   tokens were exactly that shape and are indistinguishable from those
//!   hashes by design. `SECRET_RULES_DEFAULT` therefore excludes it — a
//!   log stream dense with bare SHA-1s selects it (`"all"` or the name)
//!   with its FP cost knowingly.
//! * `airtable_token`, `sendgrid_key`, `webhook_secret`,
//!   `huggingface_token`, `groq_key`, `npm_token`, `pypi_token`: FP on
//!   the vendor head plus the vendor tail class; the alnum-only tails of
//!   `hf_`/`gsk_` deliberately reject identifier-shaped prose
//!   (`hf_model_name`, `gsk_config_var`).
//! * `pem_key` / `pem_key_truncated`: both markers with matching label
//!   words required (the truncated lane relaxes only the missing END), so
//!   the FP rate is negligible.

use std::borrow::Cow;

use crate::limit_impl::{self, LimitPolicy};
use crate::pii_impl::{
    KeyFamily, KeyGrammar, KeyLeftBoundary, PemEndIndex, TOKEN_HEX, grammar_match_at,
    grammars_for_anchor, is_token_hex, jwt_match_at, key_left_boundary, pem_match_at,
    slack_head_len, slack_match_at, token_digest,
};
use crate::redactor_error::RedactorError;

/// The secrets surface's own documented default digest salt: the same
/// frozen-tag discipline as `pii_impl::DEFAULT_SALT`, and a tag of its
/// own so a secret digest never aliases a `scrub_pii` token digest at
/// the default settings. Changing it would silently change every
/// deployment's token values.
pub const SECRETS_DEFAULT_SALT: &str = "tors/scrub_secrets/v1";

impl std::ops::BitOrAssign for SecretRules {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl std::ops::BitOr for SecretRules {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// One redacted span's kind: finer than the rule selection. The
/// `stripe_key` rule reports live and test separately (the report must
/// say which), and the GitHub lanes report the prefixed, fine-grained
/// and legacy classes separately. The order is the canonical order
/// (`ALL`, the counts array's order); the 0.18 kinds keep their exact
/// positions and the new kinds append after them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecretKind {
    AwsAccessKey,
    SlackToken,
    StripeLive,
    StripeTest,
    GitHubToken,
    GitHubLegacyToken,
    PemPrivateKey,
    GitHubPat,
    AirtableToken,
    SendGridKey,
    WebhookSecret,
    HuggingFaceToken,
    GroqKey,
    NpmToken,
    PypiToken,
    OpenAiKey,
    AnthropicKey,
    GoogleApiKey,
    XaiKey,
    GcpOauthToken,
    AzureAccountKey,
    GitLabToken,
    ModalToken,
    FireworksKey,
    MintedToken,
    JwtToken,
}

/// The number of kinds this version knows: the per-kind count array's
/// width (`ALL` order).
pub const SECRET_KIND_COUNT: usize = SecretKind::ALL.len();

impl SecretKind {
    /// Every kind in the canonical order: the counts array's order, the
    /// report's kind-name table's order, one order everywhere.
    pub const ALL: [SecretKind; 26] = [
        SecretKind::AwsAccessKey,
        SecretKind::SlackToken,
        SecretKind::StripeLive,
        SecretKind::StripeTest,
        SecretKind::GitHubToken,
        SecretKind::GitHubLegacyToken,
        SecretKind::PemPrivateKey,
        SecretKind::GitHubPat,
        SecretKind::AirtableToken,
        SecretKind::SendGridKey,
        SecretKind::WebhookSecret,
        SecretKind::HuggingFaceToken,
        SecretKind::GroqKey,
        SecretKind::NpmToken,
        SecretKind::PypiToken,
        SecretKind::OpenAiKey,
        SecretKind::AnthropicKey,
        SecretKind::GoogleApiKey,
        SecretKind::XaiKey,
        SecretKind::GcpOauthToken,
        SecretKind::AzureAccountKey,
        SecretKind::GitLabToken,
        SecretKind::ModalToken,
        SecretKind::FireworksKey,
        SecretKind::MintedToken,
        SecretKind::JwtToken,
    ];

    /// The report's span/`redacted` name: lowercase, snake_case, the
    /// stripe environment split out.
    pub const fn name(&self) -> &'static str {
        match self {
            SecretKind::AwsAccessKey => "aws_access_key",
            SecretKind::SlackToken => "slack_token",
            SecretKind::StripeLive => "stripe_live",
            SecretKind::StripeTest => "stripe_test",
            SecretKind::GitHubToken => "github_token",
            SecretKind::GitHubLegacyToken => "github_legacy_token",
            SecretKind::PemPrivateKey => "pem_private_key",
            SecretKind::GitHubPat => "github_pat",
            SecretKind::AirtableToken => "airtable_token",
            SecretKind::SendGridKey => "sendgrid_key",
            SecretKind::WebhookSecret => "webhook_secret",
            SecretKind::HuggingFaceToken => "huggingface_token",
            SecretKind::GroqKey => "groq_key",
            SecretKind::NpmToken => "npm_token",
            SecretKind::PypiToken => "pypi_token",
            SecretKind::OpenAiKey => "openai_key",
            SecretKind::AnthropicKey => "anthropic_key",
            SecretKind::GoogleApiKey => "google_api_key",
            SecretKind::XaiKey => "xai_key",
            SecretKind::GcpOauthToken => "gcp_oauth_token",
            SecretKind::AzureAccountKey => "azure_account_key",
            SecretKind::GitLabToken => "gitlab_token",
            SecretKind::ModalToken => "modal_token",
            SecretKind::FireworksKey => "fireworks_key",
            SecretKind::MintedToken => "minted_token",
            SecretKind::JwtToken => "jwt_token",
        }
    }
}

/// The selected rules, as a bit set. Construction is the py layer's
/// (name parsing and validation happen under the GIL); the core only
/// consults membership. The same shape as `scrub_impl::RuleSet`: a
/// closed set of names, never a pattern parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretRules(u32);

impl SecretRules {
    /// The empty selection: `rules=[]`, the identity.
    pub const EMPTY: Self = Self(0);
    /// `AKIA`/`ASIA` + at least 16 uppercase-alphanumeric chars, the
    /// tail consumed maximally.
    pub const AWS_ACCESS_KEY: Self = Self(1u32 << 0);
    /// Case-insensitive `xox[abprso]-` + digit sections + alnum tail.
    pub const SLACK_TOKEN: Self = Self(1u32 << 1);
    /// The six `(?:sk|rk|pk)_(?:live|test)_` prefixes + 24+ alnum.
    pub const STRIPE_KEY: Self = Self(1u32 << 2);
    /// The five `gh?_` prefixes + at least 36 base62 (maximal tail): the
    /// prefixed lane only. The bare 40-hex class lives exclusively in
    /// [`Self::GITHUB_LEGACY_TOKEN`].
    pub const GITHUB_TOKEN: Self = Self(1u32 << 3);
    /// The PEM private-key block span (both markers required).
    pub const PEM_KEY: Self = Self(1u32 << 4);
    /// The fine-grained `github_pat_` head alone.
    pub const GITHUB_PAT: Self = Self(1u32 << 5);
    /// The bare 40-hex class alone (opt-in: indistinguishable from a
    /// git SHA).
    pub const GITHUB_LEGACY_TOKEN: Self = Self(1u32 << 6);
    /// The fused truncated-PEM lane: a superset of `pem_key`.
    pub const PEM_KEY_TRUNCATED: Self = Self(1u32 << 7);
    /// `pat` + 14 alnum + `.` + 64+ hex.
    pub const AIRTABLE_TOKEN: Self = Self(1u32 << 8);
    /// `SG.` + 22 + `.` + 43+.
    pub const SENDGRID_KEY: Self = Self(1u32 << 9);
    /// `whsec_`/`whsk_` + 24+.
    pub const WEBHOOK_SECRET: Self = Self(1u32 << 10);
    /// `hf_` + 20+ alnum.
    pub const HUGGINGFACE_TOKEN: Self = Self(1u32 << 11);
    /// `gsk_` + 20+ alnum.
    pub const GROQ_KEY: Self = Self(1u32 << 12);
    /// `npm_` + 36+ alnum.
    pub const NPM_TOKEN: Self = Self(1u32 << 13);
    /// `pypi-AgE` + 50+ base64url.
    pub const PYPI_TOKEN: Self = Self(1u32 << 14);
    /// `sk-`/`sk-proj-`/`sk-svcacct-` + 20+ key chars.
    pub const OPENAI_KEY: Self = Self(1u32 << 15);
    /// `sk-ant-` + 20+ key chars.
    pub const ANTHROPIC_KEY: Self = Self(1u32 << 16);
    /// `AIza` + 35+ key chars.
    pub const GOOGLE_API_KEY: Self = Self(1u32 << 17);
    /// `xai-` + 20+ key chars.
    pub const XAI_KEY: Self = Self(1u32 << 18);
    /// `ya29.` + 20+ key chars.
    pub const GCP_OAUTH_TOKEN: Self = Self(1u32 << 19);
    /// `AccountKey=` + 40+ base64 chars.
    pub const AZURE_ACCOUNT_KEY: Self = Self(1u32 << 20);
    /// GitLab prefixed tokens (`glpat-`, `glagent-`, …) and `_gitlab_session=`.
    pub const GITLAB_TOKEN: Self = Self(1u32 << 21);
    /// `ak-`/`wk-` + 20+ key chars.
    pub const MODAL_TOKEN: Self = Self(1u32 << 22);
    /// `fw-`/`fw_` + 20+ key chars.
    pub const FIREWORKS_KEY: Self = Self(1u32 << 23);
    /// `azxdev_`/`wd-`/`w-`/`wa-`/`cn-` vendor token grammars.
    pub const MINTED_TOKEN: Self = Self(1u32 << 24);
    /// Marker-scoped `Bearer <jwt>` (case-insensitive scheme + whitespace + `eyJ` triple).
    pub const JWT_TOKEN: Self = Self(1u32 << 25);

    /// The high-precision preset (`rules=None` and `"default"`): every
    /// prefixed/marker vendor grammar plus the complete PEM block, with
    /// no bare 40-hex (git SHAs) and no truncated-PEM lane.
    pub const DEFAULT: Self = Self(
        Self::AWS_ACCESS_KEY.0
            | Self::SLACK_TOKEN.0
            | Self::STRIPE_KEY.0
            | Self::GITHUB_TOKEN.0
            | Self::PEM_KEY.0
            | Self::GITHUB_PAT.0
            | Self::AIRTABLE_TOKEN.0
            | Self::SENDGRID_KEY.0
            | Self::WEBHOOK_SECRET.0
            | Self::HUGGINGFACE_TOKEN.0
            | Self::GROQ_KEY.0
            | Self::NPM_TOKEN.0
            | Self::PYPI_TOKEN.0
            | Self::OPENAI_KEY.0
            | Self::ANTHROPIC_KEY.0
            | Self::GOOGLE_API_KEY.0
            | Self::XAI_KEY.0
            | Self::GCP_OAUTH_TOKEN.0
            | Self::AZURE_ACCOUNT_KEY.0
            | Self::GITLAB_TOKEN.0
            | Self::MODAL_TOKEN.0
            | Self::FIREWORKS_KEY.0
            | Self::MINTED_TOKEN.0
            | Self::JWT_TOKEN.0,
    );
    /// Every grammar this version knows (`"all"`): the default plus the
    /// bare 40-hex class and the truncated-PEM lane.
    pub const ALL: Self =
        Self(Self::DEFAULT.0 | Self::GITHUB_LEGACY_TOKEN.0 | Self::PEM_KEY_TRUNCATED.0);

    pub fn aws_access_key(self) -> bool {
        self.0 & Self::AWS_ACCESS_KEY.0 != 0
    }

    pub fn slack_token(self) -> bool {
        self.0 & Self::SLACK_TOKEN.0 != 0
    }

    pub fn stripe_key(self) -> bool {
        self.0 & Self::STRIPE_KEY.0 != 0
    }

    pub fn github_token(self) -> bool {
        self.0 & Self::GITHUB_TOKEN.0 != 0
    }

    pub fn pem_key(self) -> bool {
        self.0 & Self::PEM_KEY.0 != 0
    }

    pub fn github_pat(self) -> bool {
        self.0 & Self::GITHUB_PAT.0 != 0
    }

    pub fn github_legacy_token(self) -> bool {
        self.0 & Self::GITHUB_LEGACY_TOKEN.0 != 0
    }

    pub fn pem_key_truncated(self) -> bool {
        self.0 & Self::PEM_KEY_TRUNCATED.0 != 0
    }

    pub fn airtable_token(self) -> bool {
        self.0 & Self::AIRTABLE_TOKEN.0 != 0
    }

    pub fn sendgrid_key(self) -> bool {
        self.0 & Self::SENDGRID_KEY.0 != 0
    }

    pub fn webhook_secret(self) -> bool {
        self.0 & Self::WEBHOOK_SECRET.0 != 0
    }

    pub fn huggingface_token(self) -> bool {
        self.0 & Self::HUGGINGFACE_TOKEN.0 != 0
    }

    pub fn groq_key(self) -> bool {
        self.0 & Self::GROQ_KEY.0 != 0
    }

    pub fn npm_token(self) -> bool {
        self.0 & Self::NPM_TOKEN.0 != 0
    }

    pub fn pypi_token(self) -> bool {
        self.0 & Self::PYPI_TOKEN.0 != 0
    }

    pub fn openai_key(self) -> bool {
        self.0 & Self::OPENAI_KEY.0 != 0
    }

    pub fn anthropic_key(self) -> bool {
        self.0 & Self::ANTHROPIC_KEY.0 != 0
    }

    pub fn google_api_key(self) -> bool {
        self.0 & Self::GOOGLE_API_KEY.0 != 0
    }

    pub fn xai_key(self) -> bool {
        self.0 & Self::XAI_KEY.0 != 0
    }

    pub fn gcp_oauth_token(self) -> bool {
        self.0 & Self::GCP_OAUTH_TOKEN.0 != 0
    }

    pub fn azure_account_key(self) -> bool {
        self.0 & Self::AZURE_ACCOUNT_KEY.0 != 0
    }

    pub fn gitlab_token(self) -> bool {
        self.0 & Self::GITLAB_TOKEN.0 != 0
    }

    pub fn modal_token(self) -> bool {
        self.0 & Self::MODAL_TOKEN.0 != 0
    }

    pub fn fireworks_key(self) -> bool {
        self.0 & Self::FIREWORKS_KEY.0 != 0
    }

    pub fn minted_token(self) -> bool {
        self.0 & Self::MINTED_TOKEN.0 != 0
    }

    pub fn jwt_token(self) -> bool {
        self.0 & Self::JWT_TOKEN.0 != 0
    }

    /// The single rule one [`SECRET_RULE_NAMES`] name stands for.
    pub fn from_name(name: &str) -> Option<Self> {
        SECRET_RULE_NAMES
            .iter()
            .position(|known| *known == name)
            .map(|index| Self(1u32 << index))
    }

    /// The preset one of the namespace-preset names (`"default"`, `"all"`)
    /// this namespace publishes, `None` for an unknown spelling: the
    /// `secret:` builtin preset string's closed set.
    /// [`BuiltinRule::PRESET_SPECS`](crate::redactor_impl::BuiltinRule::PRESET_SPECS)
    /// is the namespaced list the bindings' refusal messages read.
    pub fn from_preset(name: &str) -> Option<Self> {
        match name {
            "default" => Some(Self::DEFAULT),
            "all" => Some(Self::ALL),
            _ => None,
        }
    }
}

/// The canonical rule-name tuple, in `SecretRules` bit order: the single
/// source the binding's `rules=` spelling and its unknown-name error
/// both read.
pub const SECRET_RULE_NAMES: [&str; 26] = [
    "aws_access_key",
    "slack_token",
    "stripe_key",
    "github_token",
    "pem_key",
    "github_pat",
    "github_legacy_token",
    "pem_key_truncated",
    "airtable_token",
    "sendgrid_key",
    "webhook_secret",
    "huggingface_token",
    "groq_key",
    "npm_token",
    "pypi_token",
    "openai_key",
    "anthropic_key",
    "google_api_key",
    "xai_key",
    "gcp_oauth_token",
    "azure_account_key",
    "gitlab_token",
    "modal_token",
    "fireworks_key",
    "minted_token",
    "jwt_token",
];

/// The `rules="default"` preset's names, in canonical rule order — the
/// exported `tors.SECRET_RULES_DEFAULT` tuple.
pub const SECRET_RULES_DEFAULT_NAMES: [&str; 24] = [
    "aws_access_key",
    "slack_token",
    "stripe_key",
    "github_token",
    "pem_key",
    "github_pat",
    "airtable_token",
    "sendgrid_key",
    "webhook_secret",
    "huggingface_token",
    "groq_key",
    "npm_token",
    "pypi_token",
    "openai_key",
    "anthropic_key",
    "google_api_key",
    "xai_key",
    "gcp_oauth_token",
    "azure_account_key",
    "gitlab_token",
    "modal_token",
    "fireworks_key",
    "minted_token",
    "jwt_token",
];

/// The `rules="all"` preset's names, in canonical rule order — the
/// exported `tors.SECRET_RULES_ALL` tuple.
pub const SECRET_RULES_ALL_NAMES: [&str; 26] = SECRET_RULE_NAMES;

/// `rules="default"`'s bit set (what `rules=None` means).
///
/// `None` and the two preset names resolve under the GIL in the binding;
/// the core only ever sees the folded bit set.
pub const SECRET_RULES_DEFAULT: SecretRules = SecretRules::DEFAULT;
/// `rules="all"`'s bit set.
pub const SECRET_RULES_ALL: SecretRules = SecretRules::ALL;

/// One scanned span: input byte coordinates, the kind that fired, and
/// the head its token keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretSpan {
    pub start: usize,
    pub end: usize,
    pub kind: SecretKind,
    pub head: SpanHead,
}

/// The token head a span keeps: the match's own non-secret prefix (the
/// bytes that say WHICH credential to rotate), or one of the grammars'
/// constant labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanHead {
    /// The first `len` bytes of the matched span, verbatim.
    Verbatim(usize),
    /// A constant label (`github` for the prefixless legacy class, `PEM`
    /// for the block span).
    Constant(&'static str),
}

impl SpanHead {
    /// Render the head for a span starting at `start`.
    fn render(self, text: &str, start: usize) -> &str {
        match self {
            SpanHead::Verbatim(len) => &text[start..start + len],
            SpanHead::Constant(label) => label,
        }
    }
}

/// The `scrub_secrets_report` accounting: the scrubbed text, the
/// per-kind redacted counts (`ALL` order), and the redaction spans in
/// input byte coordinates, ordered by start (one scan emits them in
/// order; no offset mapping exists).
#[derive(Debug)]
pub struct SecretReport {
    pub text: String,
    pub kind_counts: [usize; SECRET_KIND_COUNT],
    pub spans: Vec<SecretSpan>,
}

// The AWS tail alphabet: `[0-9A-Z]`, uppercase letters and digits.
// Amazon's own example access key ID carries both `I` and `O`; no
// I/O-exclusion or base32 narrowing is documented and none is applied.
// The predicate lives in `pii_impl` (the keys rule's AWS row scans the
// same alphabet); this module reuses it — one canonical class.

/// The base62 class GitHub's token bodies use (`a-z A-Z 0-9`), also the
/// Stripe tail class.
#[inline]
fn is_b62_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

/// The ASCII hex class, case-insensitive: the legacy GitHub token
/// alphabet GitHub's post describes as "hex-encoded 40 character
/// strings".
#[inline]
fn is_hex_byte(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

/// The legacy class's extension class: a word char (`[A-Za-z0-9_]`). A
/// 40-hex candidate glued to a word char on either side is a fragment
/// of a longer word (a longer hash, an identifier), never a token.
#[inline]
fn is_legacy_glue_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The secret-surface rule one canonical grammar row reports, gated on
/// the lane's selection: `None` when the row is a keys-rule-only AWS
/// resource-ID prefix or the rule selecting it is off. Matching exhaustively
/// on [`KeyFamily`] prevents any future table family from silently drifting
/// out of `scrub_secrets`. The two GitHub heads answer to their own bits —
/// the five prefixed heads to `github_token`, the fine-grained `github_pat_`
/// head to `github_pat` — so neither lane can be widened by the other.
fn secret_grammar_for(grammar: &KeyGrammar, rules: SecretRules) -> Option<SecretKind> {
    let (kind, selected) = match grammar.family {
        KeyFamily::Aws => match grammar.head {
            b"AKIA" | b"ASIA" => (SecretKind::AwsAccessKey, rules.aws_access_key()),
            _ => return None,
        },
        KeyFamily::GitHub => match grammar.head {
            b"github_pat_" => (SecretKind::GitHubPat, rules.github_pat()),
            _ => (SecretKind::GitHubToken, rules.github_token()),
        },
        KeyFamily::Stripe => match grammar.head {
            b"sk_live_" | b"rk_live_" | b"pk_live_" => (SecretKind::StripeLive, rules.stripe_key()),
            _ => (SecretKind::StripeTest, rules.stripe_key()),
        },
        KeyFamily::Airtable => (SecretKind::AirtableToken, rules.airtable_token()),
        KeyFamily::SendGrid => (SecretKind::SendGridKey, rules.sendgrid_key()),
        KeyFamily::WebhookSecret => (SecretKind::WebhookSecret, rules.webhook_secret()),
        KeyFamily::HuggingFace => (SecretKind::HuggingFaceToken, rules.huggingface_token()),
        KeyFamily::Groq => (SecretKind::GroqKey, rules.groq_key()),
        KeyFamily::Npm => (SecretKind::NpmToken, rules.npm_token()),
        KeyFamily::Pypi => (SecretKind::PypiToken, rules.pypi_token()),
        KeyFamily::OpenAi => (SecretKind::OpenAiKey, rules.openai_key()),
        KeyFamily::Anthropic => (SecretKind::AnthropicKey, rules.anthropic_key()),
        KeyFamily::Google => (SecretKind::GoogleApiKey, rules.google_api_key()),
        KeyFamily::Xai => (SecretKind::XaiKey, rules.xai_key()),
        KeyFamily::GcpOauth => (SecretKind::GcpOauthToken, rules.gcp_oauth_token()),
        KeyFamily::Azure => (SecretKind::AzureAccountKey, rules.azure_account_key()),
        KeyFamily::GitLab => (SecretKind::GitLabToken, rules.gitlab_token()),
        KeyFamily::Modal => (SecretKind::ModalToken, rules.modal_token()),
        KeyFamily::Fireworks => (SecretKind::FireworksKey, rules.fireworks_key()),
        KeyFamily::Minted => (SecretKind::MintedToken, rules.minted_token()),
        // Marker grammars live outside `KEY_GRAMMARS` and run directly in `scan_secrets`.
        KeyFamily::Jwt | KeyFamily::Slack | KeyFamily::Pem => return None,
    };
    selected.then_some(kind)
}

/// Whether `head` is one of the five `gh?_` heads: the secret surface
/// keeps its own base62 tail class for them (the 0.18 rule's pinned
/// divergence from the keys rule's wider shared charset), so the shared
/// table's rows for those heads are skipped and
/// [`github_modern_match_at`] owns them.
#[inline]
fn is_github_prefix_head(head: &[u8]) -> bool {
    matches!(head, b"ghp_" | b"gho_" | b"ghu_" | b"ghs_" | b"ghr_")
}

/// The modern GitHub grammar at `pos`: one of the five documented
/// `gh?_` prefixes + at least 36 chars of base62 (the token-format
/// post's own length pin: 30 random base62 chars plus the 6-char
/// checksum tail, whose exact CRC32/base62 construction GitHub does not
/// publish, so no checksum is validated here), the tail consumed
/// MAXIMALLY (the aws grammar's doctrine — one long key, idempotent);
/// a shorter run is a near-miss non-match. Deliberately NOT the shared
/// table's row: the table scans the wider key charset
/// (`[A-Za-z0-9_-]`), while this 0.18 rule's pinned tail class is
/// base62, so a `_suffix` glued to a token stays visible here and the
/// two scanners cannot share one row without changing released output.
fn github_modern_match_at(bytes: &[u8], pos: usize) -> Option<usize> {
    const PREFIXES: [&[u8]; 5] = [b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"];
    for prefix in PREFIXES {
        if !bytes[pos..].starts_with(prefix) {
            continue;
        }
        let tail_start = pos + prefix.len();
        let mut end = tail_start;
        while end < bytes.len() && is_b62_byte(bytes[end]) {
            end += 1;
        }
        return (end - tail_start >= 36).then_some(end);
    }
    None
}

/// The legacy GitHub class at `pos`: a maximal hex run of exactly 40
/// chars whose before/after chars are not word chars
/// (`[A-Za-z0-9_]`; the prefixless class extends by any word char, the
/// word-boundary form). The caller's shared gate already refused a
/// dash/underscore-glued head; the after check here is the class's own.
/// The exact-width refusal is deliberate and UNCHANGED by the glued
/// posture: the class has no fixed prefix to anchor a minimum on, and
/// a 41-plus hex run is a longer word (a SHA-256, an identifier) — the
/// near-miss guard the prefixed grammars get from their own maximal
/// tail.
fn github_legacy_match_at(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut end = pos;
    while end < bytes.len() && is_hex_byte(bytes[end]) {
        end += 1;
    }
    if end - pos != 40 {
        return None;
    }
    if bytes.get(end).is_some_and(|&b| is_legacy_glue_byte(b)) {
        return None;
    }
    Some(end)
}

// The PEM grammar at `pos` is `pii_impl::pem_match_at` itself — the
// keys rule's own machinery, shared not duplicated (both markers,
// matching label words, the PGP close accepted): the whole block is
// the span.

/// One left-to-right scan, every grammar, selected rules only: the
/// spans in input byte coordinates, ordered by start, non-overlapping
/// (a match's span is consumed whole; the scan resumes at its end).
/// Linear in the input, the linearity invariant in the module doc.
pub fn scan_secrets(text: &str, rules: SecretRules) -> Vec<SecretSpan> {
    scan_secrets_filtered(text, rules, None)
}

/// [`scan_secrets`] with a compiled redactor's exemption predicate. An exempt
/// candidate is omitted without consuming its span, so a nested, non-exempt
/// candidate stays visible. Returned spans remain non-overlapping.
pub(crate) fn scan_secrets_with_allowlist(
    text: &str,
    rules: SecretRules,
    mut allow: impl FnMut(usize, usize) -> bool,
) -> Vec<SecretSpan> {
    scan_secrets_filtered(text, rules, Some(&mut allow))
}

/// Cheap first-byte gate for [`scan_secrets_filtered`]: only positions where
/// an enabled grammar's head can begin pay the left-boundary classification.
/// `pii_impl::is_key_anchor` alone misses the `github_legacy_token` hex class,
/// so its ASCII hex bytes are explicit when that lane is enabled.
#[inline]
fn secret_anchor_byte(b: u8, legacy_hex_enabled: bool) -> bool {
    !grammars_for_anchor(b).is_empty()
        || matches!(b, b'g' | b'x' | b'X' | b'B' | b'b' | b'-')
        || (legacy_hex_enabled && is_hex_byte(b))
}

fn scan_secrets_filtered(
    text: &str,
    rules: SecretRules,
    mut allow: Option<&mut dyn FnMut(usize, usize) -> bool>,
) -> Vec<SecretSpan> {
    let bytes = text.as_bytes();
    let mut spans: Vec<SecretSpan> = Vec::new();
    let mut pem_ends: Option<PemEndIndex> = None;
    // The two PEM selectors are ONE fused lane: the truncated spelling is
    // a superset of the plain one, so whatever combination is selected
    // runs a single scan and the flag only decides whether an
    // unterminated BEGIN redacts through EOF.
    let truncate = rules.pem_key_truncated();
    let pem_enabled = rules.pem_key() || truncate;
    let legacy_hex_enabled = rules.github_legacy_token();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let b = bytes[pos];
        if !secret_anchor_byte(b, legacy_hex_enabled) {
            pos += 1;
            continue;
        }
        // The shared boundary gate:
        // - `Clean`: every grammar may fire.
        // - `Hyphen`: only unambiguous vendor prefixes (`allows_hyphen_left`),
        //   modern `gh?_` heads, and Slack may fire.
        // - `Blocked`: mid-token word byte without carve-out, skipped for all.
        let boundary = key_left_boundary(bytes, pos);
        let mut hit: Option<(usize, SecretKind, SpanHead)> = None;
        if boundary != KeyLeftBoundary::Blocked {
            // The canonical head-plus-tail grammars, in the shared
            // table's deterministic longest-prefix-first order: the
            // first HOLDING ENABLED grammar wins the position (a
            // too-short tail falls through to the shorter heads this
            // boundary permits). An unselected or keys-rule-only grammar is
            // skipped BEFORE its tail walk: some tail classes admit a later
            // clean anchor,
            // so matching and then discarding it would rescan the suffix
            // at every marker instead of preserving the linear-pass
            // invariant.
            for grammar in grammars_for_anchor(b) {
                if !boundary.permits_table_grammar(grammar) {
                    continue;
                }
                if is_github_prefix_head(grammar.head) {
                    continue;
                }
                let Some(kind) = secret_grammar_for(grammar, rules) else {
                    continue;
                };
                if let Some(end) = grammar_match_at(bytes, pos, grammar) {
                    hit = Some((end, kind, SpanHead::Verbatim(grammar.head.len())));
                    break;
                }
            }
            // The `gh?_` heads keep this module's own base62 tail class
            // (see `github_modern_match_at`); their table rows are skipped
            // above, so this is still longest-prefix-first. All five
            // prefixes are unambiguous vendor heads (`Clean | Hyphen`).
            if hit.is_none() && b == b'g' && rules.github_token() {
                hit = github_modern_match_at(bytes, pos)
                    .map(|end| (end, SecretKind::GitHubToken, SpanHead::Verbatim(4)));
            }
            if hit.is_none()
                && boundary == KeyLeftBoundary::Clean
                && matches!(b, b'B' | b'b')
                && rules.jwt_token()
            {
                hit = jwt_match_at(bytes, pos).map(|end| {
                    (
                        end,
                        SecretKind::JwtToken,
                        SpanHead::Verbatim(b"Bearer".len()),
                    )
                });
            }
            if hit.is_none() && matches!(b, b'x' | b'X') && rules.slack_token() {
                hit = slack_match_at(text, pos).map(|(head_len, end)| {
                    (end, SecretKind::SlackToken, SpanHead::Verbatim(head_len))
                });
            }
            // The bare 40-hex class is tried ONLY when no prefixed or
            // marker grammar matched at this position and the left
            // boundary is `Clean` (hyphens stay blocked so `-<commit-sha>`
            // never fires).
            if hit.is_none()
                && boundary == KeyLeftBoundary::Clean
                && legacy_hex_enabled
                && is_hex_byte(b)
                // The legacy class's own boundary: a hex run behind a
                // word char is a fragment of a longer word. This check
                // runs AFTER the shared gate's escape carve-outs and
                // dominates them on the head side: an escape tail can
                // itself be a word char (`%4D`, a CSI final letter), and
                // the carve-outs do not start this class's head fresh —
                // the word-glue refusal holds (pinned by
                // test_legacy_hex_after_a_json_escape_stays_glued).
                && (pos == 0 || !is_legacy_glue_byte(bytes[pos - 1]))
            {
                hit = github_legacy_match_at(bytes, pos).map(|end| {
                    (
                        end,
                        SecretKind::GitHubLegacyToken,
                        SpanHead::Constant("github"),
                    )
                });
            }
            if hit.is_none() && boundary == KeyLeftBoundary::Clean && pem_enabled && b == b'-' {
                hit = pem_match_at(bytes, pos, &mut pem_ends, truncate)
                    .map(|end| (end, SecretKind::PemPrivateKey, SpanHead::Constant("PEM")));
            }
        }
        let Some((end, kind, head)) = hit else {
            pos += 1;
            continue;
        };
        // An exemption decides not to apply this candidate's substitution; it
        // does not declare nested candidates safe. Leave those enumerable for
        // the redactor's per-candidate filter. Every match starts with ASCII,
        // so one byte is a valid, strictly advancing step.
        if allow.as_deref_mut().is_some_and(|allow| allow(pos, end)) {
            pos += 1;
            continue;
        }
        spans.push(SecretSpan {
            start: pos,
            end,
            kind,
            head,
        });
        pos = end;
    }
    spans
}

/// The token head a span's replacement keeps: the match's own non-secret
/// prefix (which credential to rotate), or the grammar's constant label
/// (`github` for the prefixless legacy class, `PEM` for the block span,
/// the keys rule's own PEM precedent).
fn span_head<'a>(text: &'a str, span: &SecretSpan) -> &'a str {
    span.head.render(text, span.start)
}

/// The widest head [`scrub_secrets`] can emit, in bytes: the shared table's
/// `_gitlab_session=` row. A correlation-token parse reads at most this many
/// head bytes, so the `~` search never looks further than one token's worth.
const MAX_CORRELATION_HEAD: usize = 16;

/// The narrowest head [`scrub_secrets`] can emit: the table's `w-` row.
const MIN_CORRELATION_HEAD: usize = 2;

/// The head and end offset of a `scrub_secrets` correlation token opening at
/// `start`, or `None`: exactly `<head>~<12 lowercase hex>`. O(1) in the input
/// and allocation-free: the parse reads at most [`MAX_CORRELATION_HEAD`] bytes
/// plus the digest.
///
/// The head set is the exact bijective image of [`scrub_secrets`]'s emitted
/// form, derived from the scanners that produce it rather than listed a
/// second time (`KEY_GRAMMARS` filtered by [`secret_grammar_for`], the two
/// constant labels, the JWT lane's verbatim scheme, and the Slack family
/// head). A caller can therefore read a match as "already redacted, leave it
/// alone" and any non-match as ordinary text that still needs masking.
pub(crate) fn secret_correlation_token_at(text: &str, start: usize) -> Option<(&str, usize)> {
    // `get` rather than indexing: a start offset inside a multi-byte char is
    // not a value start, so it cannot open a token.
    let tail = text.get(start..)?;
    let window = &tail.as_bytes()[..tail.len().min(MAX_CORRELATION_HEAD + 1)];
    let tilde = memchr::memchr(b'~', window)?;
    if !(MIN_CORRELATION_HEAD..=MAX_CORRELATION_HEAD).contains(&tilde) {
        return None;
    }
    let head = &tail[..tilde];
    if !is_correlation_head(head) {
        return None;
    }
    let digest_start = start + tilde + 1;
    let digest = text
        .as_bytes()
        .get(digest_start..digest_start + TOKEN_HEX)?;
    digest
        .iter()
        .all(|&b| is_token_hex(b))
        .then_some((head, digest_start + TOKEN_HEX))
}

/// The end offset of a `scrub_secrets` correlation token opening at `start`,
/// or `None`.
pub(crate) fn secret_correlation_token_end_at(text: &str, start: usize) -> Option<usize> {
    secret_correlation_token_at(text, start).map(|(_, end)| end)
}

/// Whether `value` is exactly one composed [`scrub_secrets`] correlation
/// token (`<head>~<12 lowercase hex>`), i.e. already redacted.
pub(crate) fn is_secret_correlation_token(value: &str) -> bool {
    secret_correlation_token_end_at(value, 0) == Some(value.len())
}

/// Whether `head` is one of the heads [`scrub_secrets`] emits verbatim.
fn is_correlation_head(head: &str) -> bool {
    // The two constant labels: the prefixless 40-hex GitHub class and the
    // whole PEM block carry no vendor prefix of their own.
    if matches!(head, "github" | "PEM") {
        return true;
    }
    // The JWT family's head is the `Bearer` scheme it matched, verbatim, so
    // every ASCII case spelling of the scheme is an emitted head.
    if head.len() == b"Bearer".len() && head.as_bytes().eq_ignore_ascii_case(b"Bearer") {
        return true;
    }
    // The Slack family head: `xox` plus the IGNORECASE family letter.
    if slack_head_len(head, 0) == Some(head.len()) {
        return true;
    }
    // Every table row the secret surface selects. `secret_grammar_for` is the
    // scanner's own selector, so the keys-rule-only AWS resource-ID heads and
    // the marker families that live outside the table are excluded here
    // exactly as they are excluded from `scan_secrets`.
    let Some(&first) = head.as_bytes().first() else {
        return false;
    };
    grammars_for_anchor(first).iter().any(|grammar| {
        grammar.head == head.as_bytes() && secret_grammar_for(grammar, SecretRules::ALL).is_some()
    })
}

/// How one [`SecretSpan`] is replaced by [`splice_secret_spans`].
enum SecretReplacement<'a> {
    /// The redaction token `<head>~<digest>` salted with `salt`.
    Token { salt: &'a str },
    /// A fixed literal mask.
    Mask(&'static str),
}

/// Splice every span's replacement into `text` in one pass, keeping the
/// token format (`head~digest`) and capacity policy in a single place.
fn splice_secret_spans(
    text: &str,
    spans: &[SecretSpan],
    replacement: SecretReplacement<'_>,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut emitted = 0usize;
    for span in spans {
        out.push_str(&text[emitted..span.start]);
        match replacement {
            SecretReplacement::Token { salt } => {
                let head = span_head(text, span);
                let digest = token_digest(salt, &text[span.start..span.end]);
                out.push_str(head);
                out.push('~');
                out.push_str(&digest);
            }
            SecretReplacement::Mask(mask) => out.push_str(mask),
        }
        emitted = span.end;
    }
    out.push_str(&text[emitted..]);
    out
}

/// Scrub `text` of the selected secret-token grammars: each span
/// becomes `<head>~<digest>` (the head verbatim, the digest the first
/// 12 hex chars of `sha256(salt + match)` over the full span).
/// `Cow::Borrowed` (the identity lane) exactly when no grammar matched.
pub fn scrub_secrets<'a>(text: &'a str, rules: SecretRules, salt: &str) -> Cow<'a, str> {
    let spans = scan_secrets(text, rules);
    if spans.is_empty() {
        return Cow::Borrowed(text);
    }
    Cow::Owned(splice_secret_spans(
        text,
        &spans,
        SecretReplacement::Token { salt },
    ))
}

/// Scrub `text` under an input cap and a fail-closed overflow policy, the
/// additive sibling of [`scrub_secrets`] for callers that bound the text they
/// accept.
///
/// The cap is enforced before the grammars run, so `rules=[]` (the identity
/// lane) still refuses an oversized text. Past the cap under
/// [`LimitPolicy::Redact`] the answer is the policy's own replacement, owned
/// and never borrowed from the argument.
pub fn scrub_secrets_with_limit<'a>(
    text: &'a str,
    rules: SecretRules,
    salt: &str,
    max_input_chars: Option<usize>,
    limit_policy: &LimitPolicy,
) -> Result<Cow<'a, str>, RedactorError> {
    limit_impl::scrub_with_limit(text, max_input_chars, limit_policy, |text| {
        scrub_secrets(text, rules, salt)
    })
}

/// The log-scrub spelling: the same scan over `rules`, each span spliced
/// to `***` (the `scrub_log_text` family's own mask convention), one
/// pass, no token digests. `Cow::Borrowed` exactly when no grammar
/// matched. `scrub_log_text` passes `SECRET_RULES_DEFAULT` (high
/// precision: no bare 40-hex) plus `pem_key_truncated` when selected.
pub fn mask_secret_tokens(text: &str, rules: SecretRules) -> Cow<'_, str> {
    let spans = scan_secrets(text, rules);
    if spans.is_empty() {
        return Cow::Borrowed(text);
    }
    Cow::Owned(splice_secret_spans(
        text,
        &spans,
        SecretReplacement::Mask("***"),
    ))
}

/// Scrub `text` exactly as `scrub_secrets` would for the same
/// arguments, and account for every redaction: the per-kind counts and
/// the spans (input byte coordinates, ordered by start).
pub fn scrub_secrets_report(text: &str, rules: SecretRules, salt: &str) -> SecretReport {
    let spans = scan_secrets(text, rules);
    let mut kind_counts = [0usize; SECRET_KIND_COUNT];
    let scrubbed = if spans.is_empty() {
        None
    } else {
        Some(splice_secret_spans(
            text,
            &spans,
            SecretReplacement::Token { salt },
        ))
    };
    for span in &spans {
        kind_counts[span.kind as usize] += 1;
    }
    SecretReport {
        text: scrubbed.unwrap_or_else(|| text.to_owned()),
        kind_counts,
        spans,
    }
}

/// Scrub `text` exactly as [`scrub_secrets`] would for the same arguments,
/// refusing a text past `max_input_chars`.
///
/// The cap is enforced before the grammars run, and it always refuses: an
/// accounting assembled from text no grammar examined would describe
/// redactions that never happened.
pub fn scrub_secrets_report_with_limit(
    text: &str,
    rules: SecretRules,
    salt: &str,
    max_input_chars: Option<usize>,
) -> Result<SecretReport, RedactorError> {
    limit_impl::refuse_input_over_limit(text, max_input_chars)?;
    Ok(scrub_secrets_report(text, rules, salt))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrub(text: &str, rules: SecretRules) -> String {
        scrub_secrets(text, rules, "").into_owned()
    }

    fn digest(matched: &str) -> String {
        token_digest("", matched)
    }

    #[test]
    fn the_input_limit_sibling_bounds_the_identity_lane_and_the_report_always_refuses() {
        let text = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let policy = LimitPolicy::Redact("***".to_owned());
        assert_eq!(
            scrub_secrets_with_limit(text, SecretRules::DEFAULT, "", None, &LimitPolicy::Throw)
                .expect("unbounded"),
            scrub_secrets(text, SecretRules::DEFAULT, "")
        );
        let error =
            scrub_secrets_with_limit(text, SecretRules::EMPTY, "", Some(4), &LimitPolicy::Throw)
                .expect_err("over the cap");
        assert_eq!(
            error.kind(),
            crate::redactor_error::RedactorErrorKind::InputLimitExceeded
        );
        let answer = scrub_secrets_with_limit(text, SecretRules::EMPTY, "", Some(4), &policy)
            .expect("the policy answers");
        assert!(
            matches!(answer, Cow::Owned(_)),
            "an unread input is never borrowed"
        );
        assert_eq!(answer, "***");
        // A report has no overflow policy: the cap always refuses, so an
        // accounting can never describe a scan that did not happen.
        assert_eq!(
            scrub_secrets_report_with_limit(text, SecretRules::DEFAULT, "", None)
                .expect("unbounded")
                .text,
            scrub_secrets_report(text, SecretRules::DEFAULT, "").text
        );
        let error = scrub_secrets_report_with_limit(text, SecretRules::DEFAULT, "", Some(4))
            .expect_err("over the cap");
        assert_eq!(
            error.kind(),
            crate::redactor_error::RedactorErrorKind::InputLimitExceeded
        );
    }

    /// A synthesized uppercase-alphanumeric run (never a real
    /// credential; the alphabet is [0-9A-Z] so the tail stays in the
    /// AWS class).
    fn aws_tail() -> &'static str {
        "B2C4E6G8H1J3K5M9"
    }

    #[test]
    fn glued_width_cuts_redact_the_pinned_width() {
        // POSTURE CHANGE (the glued-credential fix): a maximal run
        // matching a prefixed grammar's prefix structure at more than
        // the pinned width refused WHOLE — and the refusal leaked the
        // credential. The tail is now consumed MAXIMALLY (the keys
        // rule's own doctrine: one long key, over-redaction in the
        // safe direction — and what keeps the pass strictly
        // idempotent, a width-cut residue glued behind the token's own
        // digest composing the legacy class's 40-hex shape was
        // fuzz-proven); a SHORTER run still refuses.
        let glued_aws = concat!("AKIA", "IOSFODNN7EXAMPLE", "X");
        assert_eq!(
            scrub(glued_aws, SecretRules::AWS_ACCESS_KEY),
            format!("AKIA~{}", digest(glued_aws))
        );
        let glued_gh = concat!("ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij", "x");
        assert_eq!(
            scrub(glued_gh, SecretRules::GITHUB_TOKEN),
            format!("ghp_~{}", digest(glued_gh))
        );
        for near_miss in [
            concat!("AKIA", "IOSFODNN7EXAMPL"), // 15 tail chars
            concat!("ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefgh"), // 35
        ] {
            assert_eq!(scrub(near_miss, SecretRules::ALL), near_miss);
        }
    }

    #[test]
    fn the_width_cut_residue_never_composes_the_legacy_class() {
        // The fuzz-found shape this posture closes: a width-cut residue
        // of all-hex tail chars glued behind the token's own 12-hex
        // digest spelled the prefixless legacy class's exactly-40 hex
        // run on the SECOND pass — the pass was not a fixed point. The
        // maximal tail consumes the residue into the span; the second
        // pass is the identity.
        let s = "k-\\E-\\U45EEXG ghp_ABCdeAMU45EEXG ghp_ABCdeAMaaaaaaaaaaaaaaaaaaaaaaaaa267aaaaaaaaaaaaaaaaaaaaaaaaa2671\u{65c}Xll";
        let once = scrub(s, SecretRules::ALL);
        assert_eq!(scrub(&once, SecretRules::ALL), once);
    }

    #[test]
    fn clean_input_is_identity() {
        let text = "plain prose, café, emoji \u{1f600}, numbers 4096 and 1200, \
                    refs deadbeef and 0123456789abcdef";
        assert!(matches!(
            scrub_secrets(text, SecretRules::ALL, ""),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            mask_secret_tokens(text, SecretRules::DEFAULT),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn empty_rules_is_identity() {
        // Split across the concatenation: the joined shape trips push
        // protection (a synthetic vector, not a secret).
        let text = concat!("AKIA", "B2C4E6G8H1J3K5L7M9 xoxb-123-456-abcdefabcdef");
        assert!(matches!(
            scrub_secrets(text, SecretRules::EMPTY, ""),
            Cow::Borrowed(_)
        ));
    }

    // --- aws_access_key ------------------------------------------------

    #[test]
    fn aws_access_keys_scrub_with_the_prefix_kept() {
        // Amazon's documented example spelling (the `AKIA` +
        // `IOSFODNN7EXAMPLE` example, IAM's "Manage access keys" page)
        // plus a synthesized ASIA key.
        let asia = format!("ASIA{}", aws_tail());
        for key in [concat!("AKIA", "IOSFODNN7EXAMPLE"), asia.as_str()] {
            assert_eq!(
                scrub(key, SecretRules::AWS_ACCESS_KEY),
                format!("{}~{}", &key[..4], digest(key))
            );
        }
    }

    #[test]
    fn aws_near_misses_are_anchored() {
        let key = format!("AKIA{}", aws_tail());
        // POSTURE CHANGE (the glued-credential fix): a tail extension of
        // the tail class no longer refuses the whole candidate — the old
        // exact-width refusal leaked a real key glued to one more class
        // char. The tail consumes the extension maximally (one long
        // key, the keys rule's own doctrine).
        assert_eq!(
            scrub(&format!("{key}X"), SecretRules::AWS_ACCESS_KEY),
            format!("AKIA~{}", digest(&format!("{key}X")))
        );
        assert_eq!(
            scrub(&format!("{key}9"), SecretRules::AWS_ACCESS_KEY),
            format!("AKIA~{}", digest(&format!("{key}9")))
        );
        // Glued to a preceding word char: mid-token, never a match.
        assert_eq!(
            scrub(&format!("X{key}"), SecretRules::AWS_ACCESS_KEY),
            format!("X{key}")
        );
        assert_eq!(
            scrub(&format!("x{key}"), SecretRules::AWS_ACCESS_KEY),
            format!("x{key}")
        );
        assert_eq!(
            scrub(&format!("_{key}"), SecretRules::AWS_ACCESS_KEY),
            format!("_{key}")
        );
        // Lowercase variants: not the AWS alphabet, never a match.
        assert_eq!(
            scrub("akiaB2C4E6G8H1J3K5M9", SecretRules::AWS_ACCESS_KEY),
            "akiaB2C4E6G8H1J3K5M9"
        );
        // Short tails: not the shape.
        assert_eq!(scrub(&key[..19], SecretRules::AWS_ACCESS_KEY), key[..19]);
        // A clean boundary before the key still scrubs: punctuation and
        // text start are boundaries.
        assert_eq!(
            scrub(&format!("key={key}"), SecretRules::AWS_ACCESS_KEY),
            format!("key=AKIA~{}", digest(&key))
        );
        assert_eq!(
            scrub(&format!("-{key}"), SecretRules::AWS_ACCESS_KEY),
            // Unambiguous vendor prefixes accept a literal hyphen on the left.
            format!("-AKIA~{}", digest(&key))
        );
    }

    // --- slack_token ---------------------------------------------------

    #[test]
    fn slack_tokens_scrub_with_the_prefix_kept() {
        for token in [
            concat!("xox", "b-123456789012-1234567890123-abcdefghijklmnop"),
            // Synthesized.
            "xoxp-111-222-d6bc768406e5c2e6958cfc399b438004",
            "xoxa-1-2-abc123xyz",
            "xoxr-1-2-abc123xyz",
            "xoxs-1-2-abc123xyz",
            "xoxo-1-2-abc123xyz",
            // Digit-led final sections: the cited grammar's final
            // `[a-z0-9]+` class consumes digits. The third is the modern
            // bot-token layout with a digit-led 32-char secret.
            "xoxb-1-23",
            "xoxb-123-456-789012",
            concat!("xox", "b-123456789012-1234567890123-9f8e7d6c5b4a3211f00d"),
        ] {
            assert_eq!(
                scrub(token, SecretRules::SLACK_TOKEN),
                format!("{}~{}", &token[..4], digest(token)),
                "{token}"
            );
        }
        // Case-insensitive: the cited IGNORECASE grammar.
        let token = "XOXB-123-456-ABCDEFABCDEF";
        assert_eq!(
            scrub(token, SecretRules::SLACK_TOKEN),
            format!("XOXB~{}", digest(token))
        );
    }

    #[test]
    fn slack_near_misses_are_anchored() {
        // No digit section: never a match.
        assert_eq!(scrub("xoxb-abc", SecretRules::SLACK_TOKEN), "xoxb-abc");
        assert_eq!(
            scrub("xoxb-abc-123", SecretRules::SLACK_TOKEN),
            "xoxb-abc-123"
        );
        // A digit run with no dash-terminated section before it: not
        // the shape (the grammar needs one full digit-run+dash first).
        assert_eq!(scrub("xoxb-123", SecretRules::SLACK_TOKEN), "xoxb-123");
        // Unicode digits: the class is ASCII-only (the Python `\d`
        // oracle would match these; the scanner's refusal is the
        // documented divergence, docs/api.md).
        assert_eq!(
            scrub(
                "xoxb-\u{0661}\u{0662}\u{0663}-abc",
                SecretRules::SLACK_TOKEN
            ),
            "xoxb-\u{0661}\u{0662}\u{0663}-abc"
        );
        // A trailing dash-run with no final alnum: not the shape.
        assert_eq!(
            scrub("xoxb-1-2-3-", SecretRules::SLACK_TOKEN),
            "xoxb-1-2-3-"
        );
        // Glued to a preceding word char: mid-token.
        assert_eq!(
            scrub("Xxoxb-1-2-abc123xyz", SecretRules::SLACK_TOKEN),
            "Xxoxb-1-2-abc123xyz"
        );
        // Not the prefix family: xapp- stays out (Slack's app-level
        // prefix is a different head).
        assert_eq!(
            scrub("xapp-1-2-3-abc", SecretRules::SLACK_TOKEN),
            "xapp-1-2-3-abc"
        );
        // The final alnum run is maximal: trailing class chars ride along.
        assert_eq!(
            scrub("xoxb-1-2-abcdef0123456789", SecretRules::SLACK_TOKEN),
            format!("xoxb~{}", digest("xoxb-1-2-abcdef0123456789"))
        );
    }

    // --- stripe_key ----------------------------------------------------

    #[test]
    fn stripe_keys_scrub_and_the_report_says_live_or_test() {
        let live = concat!("sk_live_", "4eC39HqLyjWDarjtT1zdp7dc");
        let test = concat!("sk_test_", "51AbCdEfGhIjKlMnOpQrStUvw");
        for (key, kind, count_idx) in [
            (live, SecretKind::StripeLive, 2),
            (test, SecretKind::StripeTest, 3),
        ] {
            assert_eq!(
                scrub(key, SecretRules::STRIPE_KEY),
                format!("{}~{}", &key[..8], digest(key))
            );
            let rep = scrub_secrets_report(key, SecretRules::STRIPE_KEY, "");
            assert_eq!(rep.kind_counts[count_idx], 1);
            assert_eq!(rep.kind_counts.iter().sum::<usize>(), 1);
            assert_eq!(rep.spans[0].kind, kind);
        }
        // Restricted and publishable prefixes, both environments.
        for prefix in ["rk_live_", "pk_live_", "rk_test_", "pk_test_"] {
            let key = format!("{prefix}AbCdEfGhIjKlMnOpQrStUvWx");
            assert_eq!(
                scrub(&key, SecretRules::STRIPE_KEY),
                format!("{prefix}~{}", digest(&key))
            );
        }
    }

    #[test]
    fn stripe_near_misses_are_anchored() {
        let tail = "4eC39HqLyjWDarjtT1zdp7dc"; // 24 chars
        // 23 tail chars: not the shape.
        assert_eq!(
            scrub(&format!("sk_live_{}", &tail[..23]), SecretRules::STRIPE_KEY),
            format!("sk_live_{}", &tail[..23])
        );
        // Uppercase prefix spellings: Stripe's prefixes are lowercase.
        assert_eq!(
            scrub(&format!("SK_LIVE_{tail}"), SecretRules::STRIPE_KEY),
            format!("SK_LIVE_{tail}")
        );
        // Mid-token glue.
        assert_eq!(
            scrub(&format!("xsk_live_{tail}"), SecretRules::STRIPE_KEY),
            format!("xsk_live_{tail}")
        );
        // The tail run is maximal: trailing class chars ride along.
        let key = format!("sk_live_{tail}9extra");
        assert_eq!(
            scrub(&key, SecretRules::STRIPE_KEY),
            format!("sk_live_~{}", digest(&key))
        );
        // A shorter tail glued to the prefix falls to no match (no
        // shorter stripe prefix exists to fall through to).
        assert_eq!(scrub("sk_live_abc", SecretRules::STRIPE_KEY), "sk_live_abc");
    }

    // --- github_token --------------------------------------------------

    #[test]
    fn github_modern_tokens_scrub_with_the_prefix_kept() {
        // Synthesized 36-char base62 bodies (the format post's
        // composition: 30 random base62 + 6 checksum chars; the exact
        // checksum construction is unpublished, so vectors are
        // shape-only and synthesized).
        for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
            let token = format!("{prefix}aB3xY9kL2mN5pQ7rS4tU8vW1xY6zA0bC3dEF");
            assert_eq!(
                scrub(&token, SecretRules::GITHUB_TOKEN),
                format!("{prefix}~{}", digest(&token)),
                "{prefix}"
            );
        }
    }

    #[test]
    fn github_modern_near_misses_are_anchored() {
        let body36 = "aB3xY9kL2mN5pQ7rS4tU8vW1xY6zA0bC3dEF";
        assert_eq!(body36.len(), 36);
        let token = format!("ghp_{body36}");
        // POSTURE CHANGE (the glued-credential fix), the aws grammar's
        // own: a longer base62 run consumes the extension maximally
        // (one long key) instead of refusing whole and leaking the
        // token.
        assert_eq!(
            scrub(&format!("{token}x"), SecretRules::GITHUB_TOKEN),
            format!("ghp_~{}", digest(&format!("{token}x")))
        );
        assert_eq!(
            scrub(&format!("{token}_suffix"), SecretRules::GITHUB_TOKEN),
            // `_` is not base62: the token matches, the suffix survives.
            format!("ghp_~{}_suffix", digest(&token))
        );
        // Glued head.
        assert_eq!(
            scrub(&format!("x{token}"), SecretRules::GITHUB_TOKEN),
            format!("x{token}")
        );
        // 35 chars: not the shape.
        assert_eq!(
            scrub(&format!("ghp_{}", &body36[..35]), SecretRules::GITHUB_TOKEN),
            format!("ghp_{}", &body36[..35])
        );
    }

    #[test]
    fn github_legacy_hex_class_scrubs() {
        // Synthesized 40-char hex body (never a real token; every
        // 40-char hex string matches by design, SHA-1s included).
        let token = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(token.len(), 40);
        assert_eq!(
            scrub(token, SecretRules::GITHUB_LEGACY_TOKEN),
            format!("github~{}", digest(token))
        );
        // Uppercase hex: the class is case-insensitive hex.
        let upper = "0123456789ABCDEF0123456789ABCDEF01234567";
        assert_eq!(
            scrub(upper, SecretRules::GITHUB_LEGACY_TOKEN),
            format!("github~{}", digest(upper))
        );
        // Punctuation boundaries are clean.
        let text = format!("commit {token} ok");
        assert_eq!(
            scrub(&text, SecretRules::GITHUB_LEGACY_TOKEN),
            format!("commit github~{} ok", digest(token))
        );
    }

    #[test]
    fn github_legacy_near_misses_are_anchored() {
        let token = "0123456789abcdef0123456789abcdef01234567";
        // 39 and 41: not the shape.
        assert_eq!(
            scrub(&token[1..], SecretRules::GITHUB_LEGACY_TOKEN),
            token[1..]
        );
        assert_eq!(
            scrub(&format!("{token}a"), SecretRules::GITHUB_LEGACY_TOKEN),
            format!("{token}a")
        );
        // Word-glued on either side: a fragment of a longer word.
        assert_eq!(
            scrub(&format!("x{token}"), SecretRules::GITHUB_LEGACY_TOKEN),
            format!("x{token}")
        );
        assert_eq!(
            scrub(&format!("{token}x"), SecretRules::GITHUB_LEGACY_TOKEN),
            format!("{token}x")
        );
        assert_eq!(
            scrub(&format!("_{token}"), SecretRules::GITHUB_LEGACY_TOKEN),
            format!("_{token}")
        );
        // The legacy hex class is Clean-only, so a dash-glued head stays out.
        assert_eq!(
            scrub(&format!("-{token}"), SecretRules::GITHUB_LEGACY_TOKEN),
            format!("-{token}")
        );
    }

    // --- pem_key -------------------------------------------------------

    #[test]
    fn pem_blocks_scrub_whole() {
        let block = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\nxyz\n-----END RSA PRIVATE KEY-----\n";
        let expected_tail = format!("PEM~{}\n", digest(block.trim_end_matches('\n')));
        assert_eq!(scrub(block, SecretRules::PEM_KEY), expected_tail);
        // EC and PKCS#8-with-words spellings both scrub; RFC 7468 §4's
        // bare PKCS#8 label (`PRIVATE KEY`, no algorithm words) does
        // too: the label grammar accepts zero words, so an
        // `-----BEGIN PRIVATE KEY-----` block redacts whole.
        let ec = "-----BEGIN EC PRIVATE KEY-----\naaa\n-----END EC PRIVATE KEY-----";
        assert_eq!(
            scrub(ec, SecretRules::PEM_KEY),
            format!("PEM~{}", digest(ec))
        );
        let bare = "-----BEGIN PRIVATE KEY-----\naaa\n-----END PRIVATE KEY-----";
        assert_eq!(
            scrub(bare, SecretRules::PEM_KEY),
            format!("PEM~{}", digest(bare))
        );
        // Unterminated BEGIN: a documented non-match.
        let open = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\nxyz\n";
        assert_eq!(scrub(open, SecretRules::PEM_KEY), open);
        // Mismatched END words: the first verifying END wins, a
        // mismatched one is skipped.
        let mismatched = "-----BEGIN RSA PRIVATE KEY-----\naaa\n-----END EC PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----";
        assert_eq!(
            scrub(mismatched, SecretRules::PEM_KEY),
            format!("PEM~{}", digest(mismatched))
        );
    }

    // --- cross-grammar composition, tokens, report ---------------------

    #[test]
    fn one_pass_reports_every_grammar_and_spans_stay_ordered() {
        let aws = format!("AKIA{}", aws_tail());
        let slack = concat!("xox", "b-123456789012-1234567890123-abcdefghijklmnop");
        let stripe_live = concat!("sk_live_", "4eC39HqLyjWDarjtT1zdp7dc");
        let stripe_test = concat!("sk_test_", "51AbCdEfGhIjKlMnOpQrStUvw");
        let gh = format!("ghp_{}", "aB3xY9kL2mN5pQ7rS4tU8vW1xY6zA0bC3dEF");
        let legacy = "0123456789abcdef0123456789abcdef01234567";
        let pem = "-----BEGIN RSA PRIVATE KEY-----\naaa\n-----END RSA PRIVATE KEY-----";
        let text = [
            aws.as_str(),
            slack,
            stripe_live,
            stripe_test,
            gh.as_str(),
            legacy,
            pem,
        ]
        .join(" | ");
        let rep = scrub_secrets_report(&text, SecretRules::ALL, "");
        assert_eq!(
            rep.kind_counts[..7],
            [1, 1, 1, 1, 1, 1, 1],
            "one of each legacy kind: {rep:?}"
        );
        assert_eq!(rep.kind_counts[7..], [0; 19], "no new kinds: {rep:?}");
        assert!(rep.spans.windows(2).all(|w| w[0].end <= w[1].start));
        for span in &rep.spans {
            assert!(!&text[span.start..span.end].is_empty());
        }
        let scrubbed = scrub_secrets(&text, SecretRules::ALL, "");
        assert_eq!(scrubbed, rep.text);
        // Every span re-derives from the input by offset round-trip.
        for span in &rep.spans {
            assert!(!&text[span.start..span.end].is_empty());
        }
    }

    #[test]
    fn tokens_are_fixed_points() {
        let aws = format!("AKIA{}", aws_tail());
        let slack = concat!("xox", "b-123456789012-1234567890123-abcdefghijklmnop");
        let stripe = concat!("sk_live_", "4eC39HqLyjWDarjtT1zdp7dc");
        let gh = format!("ghp_{}", "aB3xY9kL2mN5pQ7rS4tU8vW1xY6zA0bC3dEF");
        let legacy = "0123456789abcdef0123456789abcdef01234567";
        let pem = "-----BEGIN RSA PRIVATE KEY-----\naaa\n-----END RSA PRIVATE KEY-----";
        for token in [
            format!("AKIA~{}", digest(&aws)),
            format!("xoxb~{}", digest(slack)),
            format!("sk_live_~{}", digest(stripe)),
            format!("ghp_~{}", digest(&gh)),
            format!("github~{}", digest(legacy)),
            format!("PEM~{}", digest(pem)),
        ] {
            assert!(
                matches!(
                    scrub_secrets(&token, SecretRules::ALL, ""),
                    Cow::Borrowed(_)
                ),
                "{token}"
            );
        }
    }

    #[test]
    fn the_default_salt_is_not_the_unsalted_digest() {
        let aws = format!("AKIA{}", aws_tail());
        let unsalted = scrub(&aws, SecretRules::ALL);
        let default = scrub_secrets(&aws, SecretRules::ALL, SECRETS_DEFAULT_SALT);
        assert_ne!(unsalted, default);
        assert_eq!(
            default,
            format!("AKIA~{}", token_digest(SECRETS_DEFAULT_SALT, &aws))
        );
    }

    #[test]
    fn the_log_rule_masks_with_stars() {
        let aws = format!("AKIA{}", aws_tail());
        let text = format!("upstream auth failed key={aws} retrying");
        assert_eq!(
            mask_secret_tokens(&text, SecretRules::DEFAULT),
            "upstream auth failed key=*** retrying".to_string()
        );
        assert!(matches!(
            mask_secret_tokens("no secrets here", SecretRules::DEFAULT),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn the_linearity_invariant_survives_a_dense_run() {
        // Every alphabet a failed candidate walks is a subset of the
        // glue class, so failed walks never host a later anchor: one
        // pass, no rescan. A dense adversarial shape (repeated heads
        // inside one long class run) stays linear-shaped, and its
        // output is stable under a second scrub.
        let text = "AKIA".repeat(20_000) + "B2C4E6G8H1J3K5L7M9";
        let once = scrub(&text, SecretRules::ALL);
        let twice = scrub(&once, SecretRules::ALL);
        assert_eq!(once, twice);
    }

    // --- the major-service vendor grammars ------------------------------

    /// A deterministic alphanumeric run (no separator, no digit block
    /// long enough to look like anything else).
    fn alnum(n: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        (0..n)
            .map(|i| ALPHABET[i % ALPHABET.len()] as char)
            .collect()
    }

    fn hex(n: usize) -> String {
        const ALPHABET: &[u8] = b"abcdef";
        (0..n)
            .map(|i| ALPHABET[i % ALPHABET.len()] as char)
            .collect()
    }

    /// One synthesized vector per new vendor grammar: `(rule, token,
    /// head)`.
    fn vendor_vectors() -> Vec<(SecretRules, String, &'static str)> {
        vec![
            (
                SecretRules::GITHUB_PAT,
                format!("github_pat_{}", alnum(22)),
                "github_pat_",
            ),
            (
                SecretRules::AIRTABLE_TOKEN,
                format!("pat{}.{}", alnum(14), hex(64)),
                "pat",
            ),
            (
                SecretRules::SENDGRID_KEY,
                format!("SG.{}.{}", alnum(22), alnum(43)),
                "SG.",
            ),
            (
                SecretRules::WEBHOOK_SECRET,
                format!("whsec_{}", alnum(24)),
                "whsec_",
            ),
            (
                SecretRules::WEBHOOK_SECRET,
                format!("whsk_{}", alnum(24)),
                "whsk_",
            ),
            (
                SecretRules::HUGGINGFACE_TOKEN,
                format!("hf_{}", alnum(20)),
                "hf_",
            ),
            (SecretRules::GROQ_KEY, format!("gsk_{}", alnum(20)), "gsk_"),
            (SecretRules::NPM_TOKEN, format!("npm_{}", alnum(36)), "npm_"),
            (
                SecretRules::PYPI_TOKEN,
                format!("pypi-AgE{}", alnum(50)),
                "pypi-AgE",
            ),
            (SecretRules::OPENAI_KEY, format!("sk-{}", alnum(20)), "sk-"),
            (
                SecretRules::OPENAI_KEY,
                format!("sk-proj-{}", alnum(20)),
                "sk-proj-",
            ),
            (
                SecretRules::OPENAI_KEY,
                format!("sk-svcacct-{}", alnum(20)),
                "sk-svcacct-",
            ),
            (
                SecretRules::ANTHROPIC_KEY,
                format!("sk-ant-{}", alnum(20)),
                "sk-ant-",
            ),
            (
                SecretRules::GOOGLE_API_KEY,
                format!("AIza{}", alnum(35)),
                "AIza",
            ),
            (SecretRules::XAI_KEY, format!("xai-{}", alnum(20)), "xai-"),
            (
                SecretRules::GCP_OAUTH_TOKEN,
                format!("ya29.{}", alnum(20)),
                "ya29.",
            ),
            (
                SecretRules::AZURE_ACCOUNT_KEY,
                format!("AccountKey={}", alnum(40)),
                "AccountKey=",
            ),
            (
                SecretRules::GITLAB_TOKEN,
                format!("glpat-{}", alnum(20)),
                "glpat-",
            ),
            (
                SecretRules::GITLAB_TOKEN,
                format!("glagent-{}", alnum(20)),
                "glagent-",
            ),
            (
                SecretRules::GITLAB_TOKEN,
                format!("_gitlab_session={}", alnum(40)),
                "_gitlab_session=",
            ),
            (SecretRules::MODAL_TOKEN, format!("ak-{}", alnum(20)), "ak-"),
            (SecretRules::MODAL_TOKEN, format!("wk-{}", alnum(20)), "wk-"),
            (
                SecretRules::FIREWORKS_KEY,
                format!("fw-{}", alnum(20)),
                "fw-",
            ),
            (
                SecretRules::FIREWORKS_KEY,
                format!("fw_{}", alnum(20)),
                "fw_",
            ),
            (
                SecretRules::MINTED_TOKEN,
                format!("azxdev_{}", alnum(20)),
                "azxdev_",
            ),
            (
                SecretRules::MINTED_TOKEN,
                format!("wd-{}", alnum(43)),
                "wd-",
            ),
            (SecretRules::MINTED_TOKEN, format!("w-{}", alnum(43)), "w-"),
            (SecretRules::MINTED_TOKEN, format!("w-{}", alnum(32)), "w-"),
            (
                SecretRules::MINTED_TOKEN,
                format!("wa-{}", alnum(32)),
                "wa-",
            ),
            (
                SecretRules::MINTED_TOKEN,
                format!("wa-{}", alnum(43)),
                "wa-",
            ),
            (
                SecretRules::MINTED_TOKEN,
                format!("cn-{}.{}", alnum(12), alnum(43)),
                "cn-",
            ),
            (
                SecretRules::JWT_TOKEN,
                "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc".to_owned(),
                "Bearer",
            ),
            (
                SecretRules::JWT_TOKEN,
                "bearer\teyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc".to_owned(),
                "bearer",
            ),
        ]
    }

    #[test]
    fn every_vendor_grammar_scrubs_with_its_verbatim_head() {
        for (rule, token, head) in vendor_vectors() {
            assert_eq!(
                scrub_secrets(&token, rule, "").as_ref(),
                format!("{head}~{}", digest(&token)),
                "{token}"
            );
            // The report names the kind and spars the input coordinates.
            let rep = scrub_secrets_report(&token, rule, "");
            assert_eq!(rep.spans.len(), 1, "{token}");
            assert_eq!(rep.spans[0].start, 0, "{token}");
            assert_eq!(rep.spans[0].end, token.len(), "{token}");
            assert_eq!(rep.kind_counts.iter().sum::<usize>(), 1, "{token}");
            // Tokens are fixed points.
            let scrubbed = scrub_secrets(&token, rule, "").into_owned();
            assert!(matches!(
                scrub_secrets(&scrubbed, SecretRules::ALL, ""),
                Cow::Borrowed(_)
            ));
        }
    }

    #[test]
    fn vendor_near_misses_and_benign_prose_stay_identical() {
        let one_under = [
            format!("github_pat_{}", alnum(21)),
            format!("pat{}.{}", alnum(13), hex(64)),
            format!("pat{}.{}", alnum(14), hex(63)),
            format!("SG.{}.{}", alnum(21), alnum(43)),
            format!("SG.{}.{}", alnum(22), alnum(42)),
            format!("whsec_{}", alnum(23)),
            format!("whsk_{}", alnum(23)),
            format!("hf_{}", alnum(19)),
            format!("gsk_{}", alnum(19)),
            format!("npm_{}", alnum(35)),
            format!("pypi-AgE{}", alnum(49)),
            // Benign prose the recall-broadened floors must not eat: the
            // identifier shapes the alnum-only tails reject and an
            // airtable-shaped id without the secret half.
            "hf_model_checkpoint_dir".to_string(),
            "gsk_config_var".to_string(),
            format!("npm_{}", alnum(20)),
            format!("pat{}.not-hex-at-all{}", alnum(14), alnum(52)),
        ];
        for text in one_under {
            assert!(
                matches!(scrub_secrets(&text, SecretRules::ALL, ""), Cow::Borrowed(_)),
                "{text}"
            );
        }
        // The same prose under the high-precision preset: no git-SHA
        // false positive.
        let sha = "commit 0123456789abcdef0123456789abcdef01234567";
        assert!(matches!(
            scrub_secrets(sha, SecretRules::DEFAULT, ""),
            Cow::Borrowed(_)
        ));
        // ... while `"all"` (or explicit `github_legacy_token`) redacts it.
        assert_eq!(
            scrub_secrets(sha, SecretRules::ALL, "").as_ref(),
            format!(
                "commit github~{}",
                digest("0123456789abcdef0123456789abcdef01234567")
            )
        );
    }

    #[test]
    fn the_github_lanes_split_the_prefixes_from_the_legacy_hex_class() {
        let pat = format!("github_pat_{}", alnum(22));
        let ghp = format!("ghp_{}", alnum(36));
        let legacy = "0123456789abcdef0123456789abcdef01234567";
        // `github_pat` alone: the fine-grained head only.
        assert_eq!(
            scrub_secrets(&pat, SecretRules::GITHUB_PAT, "").as_ref(),
            format!("github_pat_~{}", digest(&pat))
        );
        assert!(matches!(
            scrub_secrets(&ghp, SecretRules::GITHUB_PAT, ""),
            Cow::Borrowed(_)
        ));
        // `github_token` is the prefixed lane: the five `gh?_` heads,
        // never the bare hex run and never the fine-grained head.
        assert!(matches!(
            scrub_secrets(&ghp, SecretRules::GITHUB_TOKEN, ""),
            Cow::Owned(_)
        ));
        assert!(matches!(
            scrub_secrets(&pat, SecretRules::GITHUB_TOKEN, ""),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            scrub_secrets(legacy, SecretRules::GITHUB_TOKEN, ""),
            Cow::Borrowed(_)
        ));
        // `github_legacy_token` alone: the bare hex class only.
        assert!(matches!(
            scrub_secrets(&ghp, SecretRules::GITHUB_LEGACY_TOKEN, ""),
            Cow::Borrowed(_)
        ));
        assert_eq!(
            scrub_secrets(legacy, SecretRules::GITHUB_LEGACY_TOKEN, "").as_ref(),
            format!("github~{}", digest(legacy))
        );
        // The kinds the report names for each lane.
        for (rules, token, kind) in [
            (SecretRules::GITHUB_PAT, &pat, SecretKind::GitHubPat),
            (SecretRules::GITHUB_TOKEN, &ghp, SecretKind::GitHubToken),
        ] {
            let rep = scrub_secrets_report(token, rules, "");
            assert_eq!(rep.spans[0].kind, kind);
        }
    }

    #[test]
    fn the_presets_select_the_documented_sets() {
        // Default: every prefixed/marker vendor lane plus pem_key;
        // no bare 40-hex, no truncated PEM.
        for rule in [
            SecretRules::AWS_ACCESS_KEY,
            SecretRules::SLACK_TOKEN,
            SecretRules::STRIPE_KEY,
            SecretRules::GITHUB_TOKEN,
            SecretRules::GITHUB_PAT,
            SecretRules::PEM_KEY,
            SecretRules::AIRTABLE_TOKEN,
            SecretRules::SENDGRID_KEY,
            SecretRules::WEBHOOK_SECRET,
            SecretRules::HUGGINGFACE_TOKEN,
            SecretRules::GROQ_KEY,
            SecretRules::NPM_TOKEN,
            SecretRules::PYPI_TOKEN,
            SecretRules::OPENAI_KEY,
            SecretRules::ANTHROPIC_KEY,
            SecretRules::GOOGLE_API_KEY,
            SecretRules::XAI_KEY,
            SecretRules::GCP_OAUTH_TOKEN,
            SecretRules::AZURE_ACCOUNT_KEY,
            SecretRules::GITLAB_TOKEN,
            SecretRules::MODAL_TOKEN,
            SecretRules::FIREWORKS_KEY,
            SecretRules::MINTED_TOKEN,
            SecretRules::JWT_TOKEN,
        ] {
            assert_eq!(SecretRules::DEFAULT.0 & rule.0, rule.0);
        }
        assert_eq!(
            SecretRules::DEFAULT.0 & SecretRules::GITHUB_LEGACY_TOKEN.0,
            0
        );
        assert_eq!(SecretRules::DEFAULT.0 & SecretRules::PEM_KEY_TRUNCATED.0, 0);
        // All: default plus the legacy-hex and truncated-PEM lanes.
        assert_eq!(
            SecretRules::ALL.0 & SecretRules::DEFAULT.0,
            SecretRules::DEFAULT.0
        );
        assert_ne!(SecretRules::ALL.0 & SecretRules::GITHUB_LEGACY_TOKEN.0, 0);
        assert_ne!(SecretRules::ALL.0 & SecretRules::PEM_KEY_TRUNCATED.0, 0);
        // The name tuples agree with the bit sets they spell.
        assert_eq!(SECRET_RULES_ALL_NAMES, SECRET_RULE_NAMES);
        assert_eq!(SECRET_RULES_DEFAULT_NAMES.len(), 24);
        // Every preset name is a known rule name.
        for names in [&SECRET_RULES_DEFAULT_NAMES[..], &SECRET_RULES_ALL_NAMES[..]] {
            for name in names {
                assert!(SECRET_RULE_NAMES.contains(name), "{name}");
            }
        }
    }

    #[test]
    fn pem_key_truncated_redacts_through_eof_and_complete_blocks_keep_their_span() {
        let complete = "-----BEGIN RSA PRIVATE KEY-----\naaa\n-----END RSA PRIVATE KEY----- tail";
        let expected = format!(
            "PEM~{} tail",
            digest("-----BEGIN RSA PRIVATE KEY-----\naaa\n-----END RSA PRIVATE KEY-----")
        );
        // The lane is a superset: a complete block keeps its normal span
        // (the trailing ` tail` survives).
        assert_eq!(
            scrub_secrets(complete, SecretRules::PEM_KEY_TRUNCATED, "").as_ref(),
            expected
        );
        // Untruncated `pem_key` refuses the unterminated block; the
        // truncated lane redacts through EOF.
        let open = "key=-----BEGIN RSA PRIVATE KEY-----\nMIIB\nxyz";
        assert!(matches!(
            scrub_secrets(open, SecretRules::PEM_KEY, ""),
            Cow::Borrowed(_)
        ));
        assert_eq!(
            scrub_secrets(open, SecretRules::PEM_KEY_TRUNCATED, "").as_ref(),
            "key=PEM~xyz_digest_placeholder".replace(
                "xyz_digest_placeholder",
                &digest("-----BEGIN RSA PRIVATE KEY-----\nMIIB\nxyz")
            )
        );
        // Selecting BOTH is one fused scan: same output as the truncated
        // lane alone, for the complete and the unterminated shape.
        let both = SecretRules::PEM_KEY | SecretRules::PEM_KEY_TRUNCATED;
        for text in [complete, open] {
            assert_eq!(
                scrub_secrets(text, both, "").as_ref(),
                scrub_secrets(text, SecretRules::PEM_KEY_TRUNCATED, "").as_ref()
            );
        }
        // A truncated block followed by another complete block never
        // leaves raw key bytes: the whole suffix redacts.
        let dense = format!("{open}\n{complete}");
        let out = scrub_secrets(&dense, both, "").into_owned();
        assert!(!out.contains("MIIB"), "{out}");
        assert!(!out.contains("BEGIN RSA"), "{out}");
        // The kind both lanes report is the same one.
        assert_eq!(
            scrub_secrets_report(open, SecretRules::PEM_KEY_TRUNCATED, "").spans[0].kind,
            SecretKind::PemPrivateKey
        );
    }

    #[test]
    fn the_shared_table_and_the_keys_rule_agree_on_a_grammar() {
        // One source of truth: for every new vendor vector, the secret
        // scanner's span is exactly the keys rule's span for the same
        // family. A drift on either side fails here.
        for (rule, token, _) in vendor_vectors() {
            let family = match rule {
                SecretRules::GITHUB_PAT => crate::pii_impl::KeyFamily::GitHub,
                SecretRules::AIRTABLE_TOKEN => crate::pii_impl::KeyFamily::Airtable,
                SecretRules::SENDGRID_KEY => crate::pii_impl::KeyFamily::SendGrid,
                SecretRules::WEBHOOK_SECRET => crate::pii_impl::KeyFamily::WebhookSecret,
                SecretRules::HUGGINGFACE_TOKEN => crate::pii_impl::KeyFamily::HuggingFace,
                SecretRules::GROQ_KEY => crate::pii_impl::KeyFamily::Groq,
                SecretRules::NPM_TOKEN => crate::pii_impl::KeyFamily::Npm,
                SecretRules::PYPI_TOKEN => crate::pii_impl::KeyFamily::Pypi,
                SecretRules::OPENAI_KEY => crate::pii_impl::KeyFamily::OpenAi,
                SecretRules::ANTHROPIC_KEY => crate::pii_impl::KeyFamily::Anthropic,
                SecretRules::GOOGLE_API_KEY => crate::pii_impl::KeyFamily::Google,
                SecretRules::XAI_KEY => crate::pii_impl::KeyFamily::Xai,
                SecretRules::GCP_OAUTH_TOKEN => crate::pii_impl::KeyFamily::GcpOauth,
                SecretRules::AZURE_ACCOUNT_KEY => crate::pii_impl::KeyFamily::Azure,
                SecretRules::GITLAB_TOKEN => crate::pii_impl::KeyFamily::GitLab,
                SecretRules::MODAL_TOKEN => crate::pii_impl::KeyFamily::Modal,
                SecretRules::FIREWORKS_KEY => crate::pii_impl::KeyFamily::Fireworks,
                SecretRules::MINTED_TOKEN => crate::pii_impl::KeyFamily::Minted,
                SecretRules::JWT_TOKEN => crate::pii_impl::KeyFamily::Jwt,
                other => panic!("unmapped rule {other:?}"),
            };
            let secret = scan_secrets(&token, rule);
            let pii = crate::pii_impl::scrub_pii_report(
                &token,
                crate::pii_impl::PiiRules {
                    email: false,
                    phone: false,
                    keys: true,
                    key_families: family.bit(),
                    structured: crate::pii_impl::StructuredRules::NONE,
                },
                "",
            );
            assert_eq!(secret.len(), 1, "{token}");
            assert_eq!(pii.spans.len(), 1, "{token}");
            assert_eq!(secret[0].start, pii.spans[0].start, "{token}");
            assert_eq!(secret[0].end, pii.spans[0].end, "{token}");
        }
    }

    #[test]
    fn overlapping_selectors_fold_into_one_scan() {
        // `[github_pat, github_token, github_legacy_token]` is one
        // left-to-right scan: each token redacts once, in input order,
        // with the fine-grained head reporting its own kind.
        let pat = format!("github_pat_{}", alnum(22));
        let ghp = format!("ghp_{}", alnum(36));
        let legacy = "0123456789abcdef0123456789abcdef01234567";
        let text = format!("{pat} {ghp} {legacy}");
        let rules =
            SecretRules::GITHUB_PAT | SecretRules::GITHUB_TOKEN | SecretRules::GITHUB_LEGACY_TOKEN;
        let rep = scrub_secrets_report(&text, rules, "");
        assert_eq!(rep.spans.len(), 3);
        assert_eq!(
            rep.spans.iter().map(|s| s.kind).collect::<Vec<_>>(),
            vec![
                SecretKind::GitHubPat,
                SecretKind::GitHubToken,
                SecretKind::GitHubLegacyToken
            ]
        );
        assert_eq!(
            rep.text,
            format!(
                "github_pat_~{} ghp_~{} github~{}",
                digest(&pat),
                digest(&ghp),
                digest(legacy)
            )
        );
    }

    #[test]
    fn hyphen_left_boundary_allows_unambiguous_prefixes_and_blocks_short_kebab_heads() {
        let aws = format!("AKIA{}", aws_tail());
        let hf = format!("hf_{}", alnum(20));
        let gsk = format!("gsk_{}", alnum(20));
        let ghp = format!("ghp_{}", alnum(36));
        let sk_proj = format!("sk-proj-{}", alnum(20));
        let sk_ant = format!("sk-ant-{}", alnum(20));
        let stripe = concat!("sk_live_", "4eC39HqLyjWDarjtT1zdp7dc");
        let slack = concat!("xox", "b-123456789012-1234567890123-abcdefghijklmnop");

        // Unambiguous prefixes and Slack fire immediately after a literal hyphen,
        // with spans starting at the prefix head (never including the hyphen).
        for (lead, token, head) in [
            ("-", aws.as_str(), "AKIA"),
            ("build-", hf.as_str(), "hf_"),
            ("build-", gsk.as_str(), "gsk_"),
            ("-", ghp.as_str(), "ghp_"),
            ("-", sk_proj.as_str(), "sk-proj-"),
            ("-", sk_ant.as_str(), "sk-ant-"),
            ("my-app-", stripe, "sk_live_"),
            ("prefix-", slack, "xoxb"),
        ] {
            let input = format!("{lead}{token}");
            let expected = format!("{lead}{head}~{}", digest(token));
            let rep = scrub_secrets_report(&input, SecretRules::ALL, "");
            assert_eq!(rep.text, expected, "{input}");
            assert_eq!(rep.spans.len(), 1, "{input}");
            assert_eq!(rep.spans[0].start, lead.len(), "{input}");
            assert_eq!(rep.spans[0].end, input.len(), "{input}");
            // 1-round idempotence on every hyphen-preceded token.
            assert!(
                matches!(
                    scrub_secrets(&rep.text, SecretRules::ALL, ""),
                    Cow::Borrowed(_)
                ),
                "not idempotent on {}",
                rep.text
            );
        }

        // Hyphen-joined pair of non-hyphen-tail tokens: both redact, hyphen preserved.
        let pair = format!("{aws}-{aws}");
        let expected_pair = format!("AKIA~{}-AKIA~{}", digest(&aws), digest(&aws));
        let pair_rep = scrub_secrets_report(&pair, SecretRules::ALL, "");
        assert_eq!(pair_rep.text, expected_pair);
        assert_eq!(pair_rep.spans.len(), 2);
        assert_eq!(
            (pair_rep.spans[0].start, pair_rep.spans[0].end),
            (0, aws.len())
        );
        assert_eq!(
            (pair_rep.spans[1].start, pair_rep.spans[1].end),
            (aws.len() + 1, pair.len())
        );
        assert!(matches!(
            scrub_secrets(&pair_rep.text, SecretRules::ALL, ""),
            Cow::Borrowed(_)
        ));

        // Direct underscore and word-byte prefixes remain blocked for every grammar.
        for blocked in [
            format!("my_{aws}"),
            format!("env_{hf}"),
            format!("my_{gsk}"),
            format!("my_{ghp}"),
            format!("my_{sk_proj}"),
            format!("my_{sk_ant}"),
            format!("my_{stripe}"),
            format!("my_{slack}"),
        ] {
            assert!(
                matches!(
                    scrub_secrets(&blocked, SecretRules::ALL, ""),
                    Cow::Borrowed(_)
                ),
                "{blocked}"
            );
        }

        // Kebab-case identifiers carrying short 1–3 lowercase hyphenated heads,
        // hyphen-preceded Bearer JWTs, and hyphen-preceded 40-hex SHAs stay unchanged.
        let legacy40 = "0123456789abcdef0123456789abcdef01234567";
        for benign in [
            "deploy-cn-north-1-production-service-v2".to_owned(),
            "project-xai-explainability-pipeline".to_owned(),
            "region-ak-anchorage-production-cluster".to_owned(),
            "report-wk-2026-12-weekly-summary-final".to_owned(),
            "edge-fw-production-ingress-policy-v3".to_owned(),
            "locale-sk-slovakia-translations-bundle".to_owned(),
            format!("prefix-wd-{}", alnum(43)),
            format!("prefix-w-{}", alnum(43)),
            format!("prefix-wa-{}", alnum(43)),
            // The urlsafe guard's negatives through the secret surface: the
            // same kebab slug is invisible at the 32..=42 `w-` band and at
            // every `wa-` width.
            "wa-north-west-energy-rfp-2026-annual".to_owned(),
            "w-2026-annual-report".to_owned(),
            "wa-State-Department-Of-Ecology-2026".to_owned(),
            "wa-WashingtonStateDeptOfEcologyWaAb".to_owned(),
            "wa-north-west-energy-rfp-2026-annual-report-final".to_owned(),
            "wa-550E8400-e29B-41D4-A716-446655440000".to_owned(),
            format!("w-{}", alnum(31)),
            format!("wa-{}", alnum(31)),
            format!("prefix-cn-{}.{}", alnum(12), alnum(43)),
            "-Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc".to_owned(),
            format!("-{legacy40}"),
            format!("sha1-{legacy40}"),
        ] {
            assert!(
                matches!(
                    scrub_secrets(&benign, SecretRules::ALL, ""),
                    Cow::Borrowed(_)
                ),
                "{benign}"
            );
        }

        // Composition cases across hyphen boundaries.
        let slack_with_aws = format!("xoxb-123-{aws}");
        let out_slack_aws = scrub_secrets(&slack_with_aws, SecretRules::ALL, "");
        assert_eq!(out_slack_aws, format!("xoxb~{}", digest(&slack_with_aws)));
        assert!(matches!(
            scrub_secrets(&out_slack_aws, SecretRules::ALL, ""),
            Cow::Borrowed(_)
        ));

        let slack_then_aws = format!("xoxb-123-abc-{aws}");
        let out_two = scrub_secrets_report(&slack_then_aws, SecretRules::ALL, "");
        assert_eq!(
            out_two.text,
            format!("xoxb~{}-AKIA~{}", digest("xoxb-123-abc"), digest(&aws))
        );
        assert_eq!(out_two.spans.len(), 2);
        assert!(matches!(
            scrub_secrets(&out_two.text, SecretRules::ALL, ""),
            Cow::Borrowed(_)
        ));

        let gh_pat_hf = format!("github_pat_abc-{hf}");
        let out_pat_hf = scrub_secrets(&gh_pat_hf, SecretRules::ALL, "");
        assert_eq!(out_pat_hf, format!("github_pat_~{}", digest(&gh_pat_hf)));
        assert!(matches!(
            scrub_secrets(&out_pat_hf, SecretRules::ALL, ""),
            Cow::Borrowed(_)
        ));
        let out_hf_only = scrub_secrets(&gh_pat_hf, SecretRules::HUGGINGFACE_TOKEN, "");
        assert_eq!(out_hf_only, format!("github_pat_abc-hf_~{}", digest(&hf)));
        assert!(matches!(
            scrub_secrets(&out_hf_only, SecretRules::HUGGINGFACE_TOKEN, ""),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn every_secret_table_row_gates_the_hyphen_left_boundary_independently() {
        // The secret surface's own exhaustive pin: every `KEY_GRAMMARS` row
        // this scanner carries, one minimal token each, through the public
        // `scrub_secrets_report` at all four left boundaries against the keys
        // rule's independent `HYPHEN_DENIED_HEADS` — so a mistyped flag or a
        // lost gate fails in BOTH scanners, and neither can drift from the
        // other's boundary contract.
        let mut scanned = 0usize;
        for grammar in crate::pii_impl::KEY_GRAMMARS {
            let Some(kind) = secret_grammar_for(grammar, SecretRules::ALL) else {
                continue;
            };
            scanned += 1;
            let head = std::str::from_utf8(grammar.head).expect("table heads are ASCII");
            let token = crate::pii_impl::minimal_key_token(grammar);
            let token_digest = digest(&token);
            let denied = crate::pii_impl::HYPHEN_DENIED_HEADS.contains(&grammar.head);

            for (lead, fires) in [("", true), ("-", !denied), ("_", false), ("x", false)] {
                let input = format!("{lead}{token}");
                let rep = scrub_secrets_report(&input, SecretRules::ALL, "");
                if !fires {
                    // The row's own head is mid-token at this boundary. A
                    // later lane may legitimately anchor after the token's
                    // own punctuation (`AccountKey=` / `_gitlab_session=`
                    // leave a bare 40-hex run the opt-in legacy lane reads),
                    // so the invariant is that nothing starts AT the head.
                    assert!(
                        rep.spans.iter().all(|span| span.start != lead.len()),
                        "{lead:?} lead fired at head {head:?}"
                    );
                    continue;
                }
                assert_eq!(
                    rep.text,
                    format!("{lead}{head}~{token_digest}"),
                    "{lead:?} lead for head {head:?}"
                );
                assert_eq!(rep.spans.len(), 1, "{lead:?} lead for head {head:?}");
                assert_eq!(rep.spans[0].start, lead.len(), "{head:?}");
                assert_eq!(rep.spans[0].end, input.len(), "{head:?}");
                assert_eq!(rep.spans[0].kind, kind, "{head:?}");
                // 1-round idempotence on the tokens that fired.
                assert!(
                    matches!(
                        scrub_secrets(&rep.text, SecretRules::ALL, ""),
                        Cow::Borrowed(_)
                    ),
                    "not idempotent after {head:?}: {:?}",
                    rep.text
                );
            }
        }
        // The seven keys-rule-only AWS resource-ID rows (`AGPA`, `AIDA`,
        // `AIPA`, `ANPA`, `ANVA`, `AROA`, `A3T`) are the only table rows
        // `secret_grammar_for` rejects; every other row must have been driven
        // above (the five `gh?_` rows included, though they match through
        // `github_modern_match_at` rather than the table loop).
        assert_eq!(
            scanned,
            crate::pii_impl::KEY_GRAMMARS.len() - 7,
            "secret-surface row count"
        );
    }

    #[test]
    fn every_selected_table_head_is_a_correlation_head_and_a_secret_fixed_point() {
        // The composed-token head set is the bijective image of this scanner's
        // output, so it is derived from the same selector the scan uses. The
        // unselected rows are the keys-rule-only AWS resource IDs: a
        // `scrub_pii` token for them is not a `scrub_secrets` token, and the
        // log chain must not preserve it as one. A selected head's composed
        // form must also be a fixed point of this scanner, which is what makes
        // preserving it safe: no grammar's tail class admits `~`, so the
        // shape a caller composes can neither be re-redacted here nor share
        // its bytes with a plaintext credential.
        for grammar in crate::pii_impl::KEY_GRAMMARS {
            let head = std::str::from_utf8(grammar.head).expect("table heads are ASCII");
            let token = format!("{head}~0123456789ab");
            let selected = secret_grammar_for(grammar, SecretRules::ALL).is_some();
            assert_eq!(
                is_secret_correlation_token(&token),
                selected,
                "head {head:?} (family {:?})",
                grammar.family
            );
            assert_eq!(
                secret_correlation_token_at(&token, 0),
                selected.then_some((head, token.len())),
                "head {head:?} (family {:?})",
                grammar.family
            );
            if selected {
                assert!(
                    matches!(
                        scrub_secrets(&token, SecretRules::ALL, ""),
                        Cow::Borrowed(_)
                    ),
                    "the composed form of {head:?} is not a scanner fixed point"
                );
            }
        }
    }

    #[test]
    fn the_constant_and_case_folded_heads_are_correlation_heads() {
        // The two constant labels, every ASCII case spelling of the JWT
        // scheme, and the Slack family head (whose IGNORECASE fold widens it).
        for head in [
            "github",
            "PEM",
            "Bearer",
            "BEARER",
            "bearer",
            "bEaReR",
            "xoxb",
            "xoxp",
            "xoxr",
            "xoxs",
            "xoxa",
            "xoxo",
            "xox\u{17f}",
            "XOXB",
            "_gitlab_session=",
            "w-",
        ] {
            let token = format!("{head}~0123456789ab");
            assert!(is_secret_correlation_token(&token), "head {head:?}");
            assert_eq!(
                secret_correlation_token_at(&token, 0),
                Some((head, token.len())),
                "head {head:?}"
            );
        }
    }

    #[test]
    fn a_token_is_exactly_an_emitted_head_and_twelve_lowercase_hex() {
        for value in [
            "AKI~0123456789ab",
            "AKIAX~0123456789ab",
            "AGPA~0123456789ab",
            "AIDA~0123456789ab",
            "AKIA~0123456789AB",
            "AKIA~0123456789a",
            "AKIA~0123456789abc",
            "AKIA~0123456789ag",
            "AKIA0123456789ab",
            "xoxq~0123456789ab",
            "GITHUB~0123456789ab",
            "AKIA~0123456789ab secret",
            "AKIA~0123456789absecret",
            "",
            "~0123456789ab",
        ] {
            assert!(!is_secret_correlation_token(value), "{value:?}");
        }
        // The end-offset probe stops at the token; a caller decides whether the
        // text after it is a clean boundary.
        assert_eq!(
            secret_correlation_token_end_at("AKIA~0123456789ab secret", 0),
            Some(17)
        );
        assert_eq!(
            secret_correlation_token_end_at("AKIA~0123456789ab", 1),
            None
        );
        assert_eq!(
            secret_correlation_token_at("AKIA~0123456789ab secret", 0),
            Some(("AKIA", 17))
        );
        assert_eq!(secret_correlation_token_at("AKIA~0123456789ab", 1), None);
        assert_eq!(secret_correlation_token_at("AKIA0123456789ab", 0), None);
        // A start offset inside a multi-byte character is not a value start.
        assert_eq!(
            secret_correlation_token_end_at("\u{17f}xoxb~0123456789ab", 1),
            None
        );
        assert_eq!(
            secret_correlation_token_at("\u{17f}xoxb~0123456789ab", 1),
            None
        );
    }
}
