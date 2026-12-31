//! Contact- and credential-material scrub, the pure-Rust core of
//! `tors.scrub_pii`.
//!
//! Replaces email addresses, phone numbers (the `+`-led international
//! grammar plus the domestic NANP extension), provider/platform
//! API-key material, and — opt-in — checksum/structurally validated
//! identifiers (payment cards, US SSNs, IBANs, IPv4 addresses) inside
//! free text with correlation tokens: the scrub
//! an error excerpt, rejection message, or response-body excerpt needs
//! before it reaches telemetry, because telemetry is the one store a
//! data purge cannot reach — a candidate scrubbed from the primary store
//! must not leave their address behind in log retention, and a rotated
//! credential must not survive in one. The contact rules are a port of a
//! private consumer's telemetry-safety module, pinned byte-identical to
//! it at `salt=""` (the quoted-pin oracle in `tests/reference.py` is the
//! transcription; `tests/test_scrub_pii_parity.py` is the differential);
//! the keys rule, the domestic phone matcher and the four structured
//! rules are extensions past that contract, the same maintainer-directed
//! posture.
//!
//! The contract, exactly as the source states it:
//!
//! * **Email rule** — the pattern
//!   `[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`: a deliberately
//!   permissive local part (this is a redactor, so over-matching costs a
//!   token where a literal string would have read fine, while
//!   under-matching leaks an address), a domain of ASCII letters, digits,
//!   dots, and hyphens, and a two-plus-letter ASCII tail after the last
//!   dot the greedy backtracking can reach — which is why `a@b.co9`
//!   scrubs `a@b.co` and leaves the `9`, and `a@b.c.d` (a one-letter
//!   tail) never matches at all. Domains are kept verbatim in the token,
//!   leading and doubled dots included (`a@.b.co` → `@.b.co~…`), because
//!   the domain is the coarse, non-identifying half an operator reasons
//!   about. No special treatment for URLs, `mailto:` links, or code
//!   spans: whatever email sits inside them matches.
//! * **Phone rule, two matchers** —
//!   * *international*: the source's `\+\d[\d\-. ()]{6,}\d`, anchored on a
//!     literal `+` (a bare digit run is an order number, byte count, or
//!     timestamp, and redacting those would destroy the diagnostic this
//!     scrubber exists to preserve), a digit directly after the `+`, six
//!     or more middle class characters, and a final digit — the middle
//!     `{6,}` counts separators, so a long spelling matches on seven
//!     digits (`+1 415 555 ` after an email pass eats its tail digits)
//!     while `+1234567` never matches; the digit class is every Unicode
//!     Nd codepoint, one space-bridged run is ONE match, the match ends
//!     at the run's last digit, and a `~` or a second `+` breaks it. A
//!     `+` before a run marks international intent for the whole run:
//!     the grammar matches or the run is a documented non-match, and
//!     the domestic matcher never fires behind a `+` (which is why
//!     `+ (415) 555-2671` stays untouched, exactly as the source leaves
//!     it).
//!   * *domestic* (the extension past the source): un-plussed NANP
//!     shapes, a FULL run of exactly ten digits, or eleven with an ASCII
//!     leading `1`, in any `[\d\-. ()]` spelling — `(XXX) XXX-XXXX`,
//!     `XXX-XXX-XXXX`, `XXX.XXX.XXXX`, `XXX XXX XXXX`, the 1-prefixed
//!     variants — with three discipline rules the international
//!     anchor's rationale demands. First, the match must carry at least
//!     one separator STRICTLY BETWEEN its first and last digit: a BARE
//!     unseparated digit run is an order number or id even at exactly
//!     ten digits, and a leading structural separator absorbed into the
//!     span is part of the spelling, not one between digits — the same
//!     reasoning that anchors the international matcher on `+`, and (the
//!     structural consequence) it is what keeps a token's own digest hex
//!     unmatchable from inside, so phone-only stays strictly idempotent
//!     and scrub-twice convergence cannot be chained adversarially
//!     through chosen digests. Second, the match must start at a CLEAN
//!     boundary — its first char glued to neither `~` nor a lowercase
//!     `a`-`f` (the token-interior alphabet: hex `a`-`f` + `~`, exactly;
//!     `g`/`z`/`A`-`F` are clean and still match) — so a run starting inside
//!     an email token's digest can never flow out through a separator
//!     into following text and compose a fresh "number" out of hex
//!     digits (`…~e292cb255128 4096` stays untouched) — and a token span
//!     itself (``~`` + 12 digest hex) is a breaker: runs never start
//!     inside a digest (the scan resumes after the token instead of
//!     spending a composed digest-plus-number run whole, which would
//!     silently swallow the real number after it), and the byte after a
//!     token is a clean boundary even when the digest ends hex-dirty, so
//!     an adjacent number still scrubs exactly. In real text a
//!     digit run glued to a letter or tilde is an identifier fragment,
//!     the same reasoning as the bare cut. Third, no partial match
//!     inside a longer run: twelve-plus digits is an id, not a phone.
//!     A canonical RFC 4122 / 9562 UUID (`8-4-4-4-12` groups of ASCII
//!     hex) bounded on both sides by a non-ASCII-alphanumeric byte is
//!     opaque domestic material: the scan steps over it whole, so its
//!     head digits are never redacted and its all-digit tail never
//!     swallows the number after it, and a number chained to one by
//!     `-`, `.`, `(`, or `)` stays out (the identifier reading, and
//!     what keeps the match independent of boundaries a later
//!     replacement exposes). A `+`-led run stays international
//!     territory whatever it spells.
//!     Leading spaces are skipped (word separation); other leading
//!     separators are part of the spelling; trailing separators
//!     survive past the last digit, same as international; and eleven
//!     digits not led by ASCII `1` are excluded (the NANP trunk-prefix
//!     shape) — ten-digit runs carry no leading-digit check at all, so a
//!     `0`-led ten-digit shape (`020-794-6095`) scrubs like any other,
//!     only its eleven-digit `0`-led spelling staying out (the `+` form
//!     being the international spelling of those).
//! * **Keys rule** (the credential extension past the source) — the
//!   evidence-backed closed set of provider/platform key families, each
//!   a literal prefix plus a minimal tail consumed maximally (the shared
//!   `[A-Za-z0-9_-]` alphabet except where the family names its own):
//!   OpenAI `sk-`/`sk-proj-`/`sk-svcacct-` (20+), Anthropic `sk-ant-`
//!   (20+), Google `AIza` (35+), Fireworks `fw-`/`fw_` (20+), Modal
//!   `ak-`/`wk-` (20+), GitHub `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` (36+)
//!   and `github_pat_` (22+), GitLab `glpat-` and every sibling prefix
//!   of GitLab's documented token overview plus the `_gitlab_session=`
//!   cookie marker (20+; the cookie on the Azure alphabet), the minted
//!   shapes
//!   `azxdev_` (20+), `wd-` (43+), `w-` (the legacy unconditional 43+
//!   run plus a 32..=42 urlsafe-guarded band), `wa-` (32+, urlsafe-guarded
//!   at every width),
//!   `cn-` (the legacy 20+ run and the first-party Cennan segmented
//!   `cn-<12>.<43+>` grammar; `KeyFamily::Minted` is frozen at that
//!   pair), MARKER-SCOPED JWTs — `Bearer eyJ` plus three maximal
//!   base64url segments, single-dot separated (a bare `eyJ` never
//!   matches: one consumer's API legitimately carries eyJ-shaped
//!   non-secret cursors, and redacting those would destroy the
//!   diagnostic this scrubber exists to preserve) — AWS `AKIA`/`ASIA`
//!   and the access-key-ID regex's `A3T`/`AGPA`/`AIDA`/`AIPA`/`ANPA`/
//!   `ANVA`/`AROA` siblings + `[0-9A-Z]{16,}` (the access-key ID; AWS
//!   SECRET keys carry no
//!   prefix and stay a documented exclusion), xAI `xai-` (20+), GCP
//!   OAuth `ya29.` (20+ — the refresh-token spelling `1//` excluded:
//!   the one head that would end in an Nd digit, letting a phone number
//!   and a refresh token in one space-bridged run compose a phone match
//!   through the token's own head), the PEM
//!   SPAN family (`-----BEGIN <words>
//!   PRIVATE KEY-----` … `-----END <same words> PRIVATE KEY-----`, both
//!   markers required; the PGP label's ` PRIVATE KEY BLOCK-----` close
//!   is accepted the same way, and RFC 7468 §4's PKCS#8 label carries
//!   ZERO algorithm words — `-----BEGIN PRIVATE KEY-----` …
//!   `-----END PRIVATE KEY-----` — so that block redacts whole), and
//!   Azure
//!   `AccountKey=` + `[A-Za-z0-9+/=]{40,}` (Azure client secrets carry
//!   no distinctive prefix and stay a documented exclusion, Mistral
//!   keys with them).
//!   The major-service rows (`github_pat_`, Airtable, SendGrid, Standard
//!   Webhooks `whsec_`/`whsk_`, Hugging Face, Groq, npm, PyPI) and the
//!   Slack/Stripe families carry their own canonical tail shapes; the
//!   provenance table (primary-source citations vs.
//!   observed/recall-broadened consumer grammars) lives on
//!   `KeyGrammar`, the single source both this rule and
//!   `scrub_secrets` consume.
//!   The rule takes a per-family selection (`families=`: `None` is
//!   every family this version knows; a list selects exactly those —
//!   the binding walks the names into a private mask, and an unselected
//!   family whose grammar holds is detected but preserved verbatim).
//!   The leak vector is
//!   the error text itself: provider and platform error strings can
//!   quote the credential back — five private consumers evidenced, the
//!   strongest a platform whose own code comments that a vendor auth
//!   failure "can quote the key" and keeps the full text in an
//!   admin-served ledger. Growing the family set is a new-evidence
//!   decision, never a drive-by. Three discipline rules:
//!   the prefixes are tried LONGEST-FIRST with fall-through (a
//!   too-short `sk-ant-` tail falls through to the bare `sk-` family on
//!   a non-hyphen boundary, the shorter head's own tail swallowing the
//!   `ant-` spelling — still scrubbed, with the generic prefix); a
//!   prefix glued to a preceding word char
//!   (`[A-Za-z0-9_]`) is MID-TOKEN and never fires (`xak-…`, `my_AKIA…` —
//!   the same reasoning as the phone rule's clean-boundary cut, and what
//!   keeps a second key glued to a token's digest hex from firing) UNLESS
//!   that byte ends a complete escape sequence: `%XX`, `\uXXXX`,
//!   `\UHHHHHHHH`, `\xHH`, `\NNN` octal, `\X` (odd-backslash counted), or
//!   an ANSI CSI sequence (`ESC [ params final`), or the position opens a
//!   `-----BEGIN ` PEM head: logs carry keys inside JSON strings, .NET
//!   spellings, URL encodings, C byte-repr and octal spellings, Python's
//!   `backslashreplace` output, and ANSI-colored terminal output, and the
//!   escape's tail letter or digit is formatting material, not the word a
//!   key head would be glued to. A literal ASCII `'-'` immediately before
//!   the head (not ending an escape/CSI or opening PEM) is accepted for
//!   unambiguous vendor prefixes (`allows_hyphen_left: true`) and Slack,
//!   so hyphen-joined labels and flags (`-AKIA…`, `build-hf_…`) scrub
//!   cleanly, while short 1–3 lowercase hyphenated heads (`sk-`, `xai-`,
//!   `ak-`, `wk-`, `fw-`, `cn-`, `wd-`, `w-`, `wa-`) and `Bearer` JWTs
//!   require a non-hyphen clean boundary so ordinary kebab-case
//!   identifiers never false-positive; and the tail run is MAXIMAL, so a
//!   key glued to further charset material is one long key, over-redaction
//!   in the safe direction.
//! * **Pass order** — the keys substitution over the whole string FIRST,
//!   then the email substitution over its result, then the ONE opt-in
//!   structured pass (`iban` → `credit_card` → `us_ssn` → `ipv4`, skip when
//!   the caller selected none), then the phone
//!   substitution over that, each exactly once, no cascade. The keys
//!   pass must run before the contact passes because a key's tail can
//!   spell a dash-separated ten-digit run (a domestic phone match if
//!   the phone pass saw it first) and a whole key can spell an email
//!   local part (`sk-…@x.co` would be one email match); the email rule
//!   must run before the phone rule because an email's local part may
//!   itself contain a `+`-led digit run (`user+14155552671@example.com`
//!   is one email), so the phone rule must see the email tokens, never
//!   the addresses that produced them. The structured pass runs before
//!   the phone pass for ONE direction of overlap, stated exactly: the
//!   domestic matcher's space-bridged group re-cut rewrites ten-digit
//!   windows of a longer run, so with `iban` enabled a spaced IBAN
//!   (`DE89 3704 0044 0532 0130 00`) is one `iban~` token rather than
//!   the two phone tokens the phone pass leaves behind on its own
//!   (pinned). A dash-separated card and a dashed SSN are NOT
//!   phone-shaped — the domestic grammar wants ten or eleven digits —
//!   so for those the order is belt-and-braces, not a repair; and in
//!   the other direction a structured token's `~<12hex>` tail is a
//!   phone breaker, so nothing inside it can be phone-matched after the
//!   fact. Three reachable interactions are
//!   documented rather than fixed: the two below (an email token whose
//!   DOMAIN spells a domestic number has its digit half re-tokenized by
//!   the phone pass, and an email local removal can trim a too-long
//!   digit run into exactly ten (or eleven-with-`1`) digits that then
//!   scrub), plus the keys-before-email corner — the keys pass eats a
//!   key-shaped local part and leaves `<family>~<digest>@domain`, whose
//!   digest hex is itself local-part material, so the email pass tokens
//!   `hex@domain` (the family prefix survives, the domain tokens too) —
//!   all over-redaction in the safe direction, converging on the second
//!   scrub like every other shape.
//! * **Tokens** — `@domain~<digest>` for an email match, `prefix~<digest>`
//!   for a phone match, where `prefix` is a `+`-led match's first three
//!   CODE POINTS (a canonical E.164's dialling prefix: `"+47"` compact,
//!   `"+1 "` for the international spelling of a NANP number, where the
//!   third code point is the space); any other spelling gets the DIGEST
//!   ALONE, because a domestic match's head digits are the area code,
//!   the identifying half of the number, exactly the context a visible
//!   prefix would surface;
//!   and `<family-prefix>~<digest>` for a key match, where the family
//!   prefix is kept VERBATIM (`sk-`, `sk-ant-`, `github_pat_`, `AIza`,
//!   `Bearer`) — the non-secret half that tells the operator WHICH
//!   credential to rotate — and `<rule prefix>~<digest>` for a structured
//!   match (`cc`, `ssn`, `iban`, `ipv4`; nothing verbatim, the prefix IS
//!   the rule's identity). In every rule `<digest>` is the first 12 hex
//!   chars of `sha256(salt + match)`, and for a key the match span is
//!   the FULL key text (prefix + tail). A token is a correlation handle,
//!   not a secret: the E.164 space is small enough to enumerate, so the
//!   digest lets an operator tie two log lines to the same number without the
//!   record holding the number, nothing more.
//!
//! Two behaviors documented rather than hidden:
//!
//! * **Idempotence, as it true is.** Tokens are individually fixed
//!   points, and the output is a fixed point unless an email token is
//!   immediately followed by `@`-shaped text — the one re-fire corner,
//!   reachable in two shapes: two ADJACENT email matches (the first
//!   ends exactly where the second's local part begins, e.g.
//!   `a@b.co9@x.yz`, so the tokens land back-to-back), and a match
//!   immediately followed by an unmatched `@`-run whose own local part
//!   the match consumed (e.g. `x@b.co@w.vu`, where the second `@` never
//!   matched on its own). The corner exists because a token's digest
//!   hex is local-part material, so pass two sees a fresh match there
//!   (the hex plays the local part) and fires once more — and that
//!   second output is a fixed point, always: every `@` in it is
//!   preceded by a non-local character or holds no valid domain (else
//!   pass two would have fired on it), so scrubbing twice always
//!   converges. `tests/test_scrub_pii.py` pins both shapes literally
//!   and the fuzz target asserts convergence over arbitrary input.
//!   Phone-only is strictly idempotent, and the domestic matcher keeps
//!   it so by construction: every phone match, international or
//!   domestic, ENDS at its run's last digit (the run's remainder is
//!   separator-only, holding no new match), no run can span a token
//!   boundary (the `~` is not class, and a `~` + 12-hex span is skipped
//!   whole), and a token's interior can hold no domestic match — the
//!   prefix is at most three codepoints (under ten digits), the digest
//!   hex carries no separator, and a run starting inside a digest
//!   resumes after the token instead of flowing out into following
//!   text. The same rules are what make the default-pipeline email-token
//!   corners converge: the domain that spells a number leaves only
//!   letter-bearing fragments behind, and a digest tail followed by an
//!   adjacent number splits at the token — the tail never composes, and
//!   the number scrubs exactly. Key tokens are fixed points by
//!   construction, every family: the prefix ends in `-`/`_`/`=`/`.`
//!   (or is a bare head — `AIza`, `AKIA`/`ASIA`, `Bearer`, `PEM`), the
//!   byte after it is `~`, never tail charset, so no family can re-fire
//!   at the token's own head — and no family prefix can be spelled
//!   inside 12 lowercase digest hex (the distinctive characters — `z`
//!   in `AIza`/`azxdev_`, `k` in `ak-`, `n` in `cn-`, `w` in `fw-`/`wk-`,
//!   `h` in `ghp_`, `y` in `ya29.`, the uppercase in `AKIA`/`ASIA`/
//!   `PEM`/`AccountKey=`, the space in `Bearer eyJ`, the `-`/`.`/`=`
//!   tails — are all outside `[0-9a-f]`), so the digest half is inert
//!   too. A key token's `~` + 12 hex is a token span for the phone
//!   pass's existing breaker, so a number after it keeps its clean run.
//!   The structured pass is a fixed point over its own output by
//!   construction: it skips the whole matched span, a token's prefix is
//!   lowercase
//!   letters and its digest half carries no `-`, no space, no dot and no
//!   uppercase, and a candidate that starts inside a token's digest half
//!   is a breaker (the phone pass's rule) — so no one of the four
//!   grammars can open there. In the full pipeline the one seam that can
//!   expose a further candidate is the phone pass AFTER it: the domestic
//!   group re-cut can split a long digit run the structured pass declined
//!   (no digit-group end inside its window), and the second scrub then
//!   finds it — the email corner's posture (converging, not strictly
//!   idempotent), pinned by
//!   `a_phone_recut_exposes_a_second_pass_candidate_that_converges`.
//!   `tests/test_scrub_pii.py` and the unit tests below pin the fixed
//!   point per family and per structured rule.
//! * **The salt.** `DEFAULT_SALT` is tors's own constant — the source
//!   chain digests unsalted, and re-publishing that as a default would
//!   re-publish its documented weakness (an enumerated E.164 space
//!   confirms a candidate list against unsalted digests). The default is
//!   a fixed, non-secret, versioned domain-separation tag, frozen
//!   because changing it would silently change every deployment's token
//!   values; `salt=""` is the unsalted spelling (byte-identical tokens
//!   with the source chain, the migration lane), and deployments that
//!   care pass their own secret. A KNOWN salt — the public default
//!   included — still leaves candidate-list confirmation possible: the
//!   tokens are redaction, not pseudonymization crypto. `salt=None`
//!   resolves to `DEFAULT_SALT` for EVERY rule — one unified tag across
//!   contacts, keys and the structured rules (there is deliberately no
//!   second, rule-specific default constant) — and an explicit string
//!   salts every rule alike, the `salt=""` spelling included.
//!
//! No new dependency: hand-rolled `memchr`-anchored scanners over the
//! input bytes (the crate's charter cuts regex engines at runtime; see
//! `docs/design.md`'s scope cuts), one linear pass per rule (the domain
//! split is a single backward sweep with a running letter count, never a
//! quadratic rescan), `sha2` for the digests, and a committed Nd range
//! table (Unicode 16.0.0, the same UCD as tors's own printable/DI tables,
//! and the UCD CPython 3.14's own `re` module matches on). Allocating only
//! when a rule actually fires: `tors.scrub_pii(s, ...) is s` exactly
//! when no active rule matches (the crate's `Cow` identity convention).
//!
//! The failure mode this module exists to prevent is SILENT
//! UNDER-REDACTION: where the source is permissive, this port is
//! permissive; every documented non-match of the source (`+`-less digit
//! runs, one-letter TLDs, non-ASCII domains, a separator right after
//! the `+`) is a pinned non-match here, never tightened.
//!
//! Threat model: diagnostic-preserving, NOT adversarial-robust. The
//! narrow grammars are the parity contract at `salt=""` (widening them
//! silently would break byte-identity), so attacker-controlled
//! formatting bypasses by design — `/ : , ;` split runs, fullwidth
//! U+FF0B and fullwidth spaces bypass, IDN/non-ASCII domains leak whole
//! (idna-to-punycode before scrub for IDN threat). Without the opt-in
//! `ipv4` rule, IP-literal `user@[192.168.1.1]` and dotted-quad
//! `user@192.168.1.1` leak whole; enabling `ipv4` still redacts the
//! address half even though neither spelling is an email match.
//! RFC quoted-string locals (`"user@name"@example.com`) leak whole (the
//! quote before `@` blocks the match — not a fragment-leak),
//! RFC local chars outside `[A-Za-z0-9._%+-]` fragment-leak (`a!`
//! survives), bare 10/11-digit and short `+`-led runs never match,
//! extensions (`x1234`) survive past the last digit, NPA/NXX unvalidated,
//! the digest is 48 bits (~2.5% merge at ~119k, frozen-for-stability) over
//! plain `salt||match` (boundaries can alias). The keys rule adds its
//! own documented cuts: punctuation inside a key splits the tail
//! (`sk-…/…-rest` never matches whole), an unlisted provider's key
//! shape leaks whole (the family set is closed on evidence — the
//! exclusion is deliberate, and a new family is a new-evidence
//! decision; the named exclusions are the prefix-less shapes — AWS secret
//! keys, Azure client secrets and Mistral keys), and the kept
//! family prefix is a coarse provider label, not a credential. For
//! adversarial threat, map Zs/Zl/Zp plus `\t\n\r\f\v` to U+0020 and
//! canonicalize separators/domains before scrub (`tors.nfkc` alone is
//! insufficient); see `docs/api.md`'s scrub_pii section for the full
//! residual-risk list and the canonicalization code block.
//!
//! Performance: one linear pass per rule — `memchr`-anchored for the
//! `@` and phone-class scans, a first-byte-dispatched table walk for the
//! key families (one `matches!` per byte on prose; an anchor hit walks
//! only its own head-byte group of the family table, never the whole
//! table) plus the marker grammars on their
//! disjoint heads (PEM hoists one END sweep per pass, bucketed by
//! parsed words: O(ENDs) to build, one amortized cursor step per BEGIN),
//! and the structured pass's four scanners, each bounded by a constant
//! window (19 digits, 11 SSN bytes, 15 address bytes, 67 IBAN bytes) so
//! a near-miss flood costs constant work per position rather than a run
//! walk —
//! `Cow::Borrowed`
//! identity when nothing matches, `py.detach` around the whole scan on
//! the Python side (the keys pass rides that same single detach; no new
//! GIL class), and `sha2` digests computed only for spans that
//! actually matched (never per candidate). The degenerate-domain
//! bench (`a.` × 50k) pins the linear domain split.

use std::borrow::Cow;
use std::collections::HashMap;

use memchr::{memchr, memchr_iter};
use sha2::{Digest, Sha256};

use crate::limit_impl::{self, LimitPolicy};
use crate::redactor_error::RedactorError;

/// tors's documented default digest salt for EVERY `scrub_pii` rule —
/// the two contact rules, the keys rule and the four opt-in structured
/// rules share this one unified tag, so there is deliberately no
/// second, rule-specific default constant. A fixed, non-secret,
/// versioned domain-separation tag, frozen: changing it would silently
/// change every deployment's token values. Mirrored in
/// `tests/reference.py` (`SCRUB_PII_DEFAULT_SALT`), which the salt=None
/// differential lane pins byte-equal to this constant. Pinned in
/// `tests/test_scrub_pii.py`'s salt lanes.
pub const DEFAULT_SALT: &str = "tors/scrub_pii/v1";

/// One api-key family: the evidence-backed closed set's identity, in the
/// canonical order the `families=` names and the `tors.KEY_FAMILIES`
/// tuple mirror. The discriminant IS the selection-mask bit (bit i is
/// `ALL[i]`): the families fit a `u32`, and the bindings resolve names to
/// that mask through [`KeyFamily::mask_from_name`], never public bit
/// arithmetic. The first fourteen discriminants are the 0.18 surface and
/// stay exactly where they were; new families append after them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyFamily {
    OpenAi,
    Anthropic,
    Google,
    Fireworks,
    Modal,
    GitHub,
    Minted,
    Jwt,
    Aws,
    Xai,
    GcpOauth,
    Pem,
    Azure,
    GitLab,
    Airtable,
    SendGrid,
    WebhookSecret,
    HuggingFace,
    Groq,
    Npm,
    Pypi,
    Slack,
    Stripe,
}

/// The number of families this version knows: the per-family count
/// arrays' width (`ALL` order).
pub const KEY_FAMILY_COUNT: usize = KeyFamily::ALL.len();

impl KeyFamily {
    /// Every family in the canonical order: the scanner table's order,
    /// the `families=` closed set's order, the `KEY_FAMILIES` tuple's
    /// order — one order everywhere, so a new family has exactly one
    /// place to land.
    pub const ALL: [KeyFamily; 23] = [
        KeyFamily::OpenAi,
        KeyFamily::Anthropic,
        KeyFamily::Google,
        KeyFamily::Fireworks,
        KeyFamily::Modal,
        KeyFamily::GitHub,
        KeyFamily::Minted,
        KeyFamily::Jwt,
        KeyFamily::Aws,
        KeyFamily::Xai,
        KeyFamily::GcpOauth,
        KeyFamily::Pem,
        KeyFamily::Azure,
        KeyFamily::GitLab,
        KeyFamily::Airtable,
        KeyFamily::SendGrid,
        KeyFamily::WebhookSecret,
        KeyFamily::HuggingFace,
        KeyFamily::Groq,
        KeyFamily::Npm,
        KeyFamily::Pypi,
        KeyFamily::Slack,
        KeyFamily::Stripe,
    ];

    /// The `families=` name: lowercase, the tuple's spelling.
    pub const fn name(&self) -> &'static str {
        match self {
            KeyFamily::OpenAi => "openai",
            KeyFamily::Anthropic => "anthropic",
            KeyFamily::Google => "google",
            KeyFamily::Fireworks => "fireworks",
            KeyFamily::Modal => "modal",
            KeyFamily::GitHub => "github",
            KeyFamily::Minted => "minted",
            KeyFamily::Jwt => "jwt",
            KeyFamily::Aws => "aws",
            KeyFamily::Xai => "xai",
            KeyFamily::GcpOauth => "gcp_oauth",
            KeyFamily::Pem => "pem",
            KeyFamily::Azure => "azure",
            KeyFamily::GitLab => "gitlab",
            KeyFamily::Airtable => "airtable",
            KeyFamily::SendGrid => "sendgrid",
            KeyFamily::WebhookSecret => "webhook_secret",
            KeyFamily::HuggingFace => "huggingface",
            KeyFamily::Groq => "groq",
            KeyFamily::Npm => "npm",
            KeyFamily::Pypi => "pypi",
            KeyFamily::Slack => "slack",
            KeyFamily::Stripe => "stripe",
        }
    }

    /// The report's span type name for this family: `api_keys:<family>`.
    /// A `&'static str` so the Python report marshalling never allocates an
    /// owned name per span.
    pub const fn report_name(&self) -> &'static str {
        match self {
            KeyFamily::OpenAi => "api_keys:openai",
            KeyFamily::Anthropic => "api_keys:anthropic",
            KeyFamily::Google => "api_keys:google",
            KeyFamily::Fireworks => "api_keys:fireworks",
            KeyFamily::Modal => "api_keys:modal",
            KeyFamily::GitHub => "api_keys:github",
            KeyFamily::Minted => "api_keys:minted",
            KeyFamily::Jwt => "api_keys:jwt",
            KeyFamily::Aws => "api_keys:aws",
            KeyFamily::Xai => "api_keys:xai",
            KeyFamily::GcpOauth => "api_keys:gcp_oauth",
            KeyFamily::Pem => "api_keys:pem",
            KeyFamily::Azure => "api_keys:azure",
            KeyFamily::GitLab => "api_keys:gitlab",
            KeyFamily::Airtable => "api_keys:airtable",
            KeyFamily::SendGrid => "api_keys:sendgrid",
            KeyFamily::WebhookSecret => "api_keys:webhook_secret",
            KeyFamily::HuggingFace => "api_keys:huggingface",
            KeyFamily::Groq => "api_keys:groq",
            KeyFamily::Npm => "api_keys:npm",
            KeyFamily::Pypi => "api_keys:pypi",
            KeyFamily::Slack => "api_keys:slack",
            KeyFamily::Stripe => "api_keys:stripe",
        }
    }

    /// The selection-mask bit for this family.
    pub(crate) const fn bit(&self) -> u32 {
        1u32 << (*self as u32)
    }

    /// The family one of [`KEY_FAMILY_NAMES`] names.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|family| family.name() == name)
    }

    /// The selection-mask bit for the family one of [`KEY_FAMILY_NAMES`] names.
    pub fn mask_from_name(name: &str) -> Option<u32> {
        Self::from_name(name).map(|family| family.bit())
    }
}

/// The canonical family-name tuple in `ALL` order: the single source
/// the binding's `KEY_FAMILIES` export and the unknown-name `ValueError`
/// both spell from, so the message can never drift from the tuple.
pub const KEY_FAMILY_NAMES: [&str; KEY_FAMILY_COUNT] = [
    "openai",
    "anthropic",
    "google",
    "fireworks",
    "modal",
    "github",
    "minted",
    "jwt",
    "aws",
    "xai",
    "gcp_oauth",
    "pem",
    "azure",
    "gitlab",
    "airtable",
    "sendgrid",
    "webhook_secret",
    "huggingface",
    "groq",
    "npm",
    "pypi",
    "slack",
    "stripe",
];

/// Every family this version knows: the `families=None` selection and
/// the `PiiRules::BOTH` default. A new family sets one more bit here —
/// and nowhere else in the selection path.
pub const KEY_FAMILY_MASK_ALL: u32 = (1u32 << KeyFamily::ALL.len()) - 1;

/// The digest half of every token: 12 lowercase hex chars.
pub(crate) const TOKEN_HEX: usize = 12;

/// The Unicode Nd (decimal digit) codepoint ranges, Unicode 16.0.0 —
/// distinct from the normalization crate's Unicode 17.0.0 and segmentation crate's Unicode 18.0.0
/// tables, and the UCD CPython 3.14's own `re` digit class matches on. This is the
/// exact set the source chain's `\d` accepts (a Unicode digit is an Nd
/// codepoint: superscripts and fractions are No, Roman numerals Nl, and
/// neither matches). Nd assignments are append-only across Unicode
/// versions, so this table also covers every older interpreter's digit
/// set. Sorted, and binary-searched below.
const ND_RANGES: [(u32, u32); 71] = [
    (0x0030, 0x0039),
    (0x0660, 0x0669),
    (0x06F0, 0x06F9),
    (0x07C0, 0x07C9),
    (0x0966, 0x096F),
    (0x09E6, 0x09EF),
    (0x0A66, 0x0A6F),
    (0x0AE6, 0x0AEF),
    (0x0B66, 0x0B6F),
    (0x0BE6, 0x0BEF),
    (0x0C66, 0x0C6F),
    (0x0CE6, 0x0CEF),
    (0x0D66, 0x0D6F),
    (0x0DE6, 0x0DEF),
    (0x0E50, 0x0E59),
    (0x0ED0, 0x0ED9),
    (0x0F20, 0x0F29),
    (0x1040, 0x1049),
    (0x1090, 0x1099),
    (0x17E0, 0x17E9),
    (0x1810, 0x1819),
    (0x1946, 0x194F),
    (0x19D0, 0x19D9),
    (0x1A80, 0x1A89),
    (0x1A90, 0x1A99),
    (0x1B50, 0x1B59),
    (0x1BB0, 0x1BB9),
    (0x1C40, 0x1C49),
    (0x1C50, 0x1C59),
    (0xA620, 0xA629),
    (0xA8D0, 0xA8D9),
    (0xA900, 0xA909),
    (0xA9D0, 0xA9D9),
    (0xA9F0, 0xA9F9),
    (0xAA50, 0xAA59),
    (0xABF0, 0xABF9),
    (0xFF10, 0xFF19),
    (0x0104A0, 0x0104A9),
    (0x010D30, 0x010D39),
    (0x010D40, 0x010D49),
    (0x011066, 0x01106F),
    (0x0110F0, 0x0110F9),
    (0x011136, 0x01113F),
    (0x0111D0, 0x0111D9),
    (0x0112F0, 0x0112F9),
    (0x011450, 0x011459),
    (0x0114D0, 0x0114D9),
    (0x011650, 0x011659),
    (0x0116C0, 0x0116C9),
    (0x0116D0, 0x0116E3),
    (0x011730, 0x011739),
    (0x0118E0, 0x0118E9),
    (0x011950, 0x011959),
    (0x011BF0, 0x011BF9),
    (0x011C50, 0x011C59),
    (0x011D50, 0x011D59),
    (0x011DA0, 0x011DA9),
    (0x011F50, 0x011F59),
    (0x016130, 0x016139),
    (0x016A60, 0x016A69),
    (0x016AC0, 0x016AC9),
    (0x016B50, 0x016B59),
    (0x016D70, 0x016D79),
    (0x01CCF0, 0x01CCF9),
    (0x01D7CE, 0x01D7FF),
    (0x01E140, 0x01E149),
    (0x01E2F0, 0x01E2F9),
    (0x01E4F0, 0x01E4F9),
    (0x01E5F1, 0x01E5FA),
    (0x01E950, 0x01E959),
    (0x01FBF0, 0x01FBF9),
];

/// Whether `c` is a Unicode Nd decimal digit (the `re` `\d` class). The
/// ASCII range is the hot path and answered directly; everything else is
/// a binary search over the committed table.
#[inline]
pub fn is_nd(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    let cp = c as u32;
    ND_RANGES
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// The email local-part class: `[A-Za-z0-9._%+\-]`. ASCII only, so the
/// scanner walks raw bytes.
#[inline]
fn is_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

/// The email domain class: `[A-Za-z0-9.\-]`. ASCII only.
#[inline]
fn is_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

#[inline]
fn is_letter_byte(b: u8) -> bool {
    b.is_ascii_alphabetic()
}

/// The phone separator class beyond digits: `[\d\-. ()]` minus the digit
/// half. Non-ASCII digits make this a char-level check, not bytewise.
#[inline]
fn is_phone_separator(c: char) -> bool {
    matches!(c, '-' | '.' | ' ' | '(' | ')')
}

/// Write the digest half of a token directly into `out`: the first
/// `TOKEN_HEX` hex chars of `sha256(salt || match)`, encoded through a
/// stack buffer so the render path allocates no intermediate digest
/// string. `salt=""` is the source chain's unsalted digest exactly, which
/// is why the salt is a plain concatenation (any separator would break
/// that identity).
pub(crate) fn write_token_digest(out: &mut String, salt: &str, matched: &str) {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(matched.as_bytes());
    let digest = hasher.finalize();
    let mut hex = [0u8; TOKEN_HEX];
    const_hex::encode_to_slice(&digest.as_slice()[..TOKEN_HEX / 2], &mut hex)
        .expect("TOKEN_HEX is twice the sliced digest length");
    out.push_str(std::str::from_utf8(&hex).expect("const_hex output is ASCII"));
}

/// The digest half of a token as an owned string: the first `TOKEN_HEX`
/// hex chars of `sha256(salt || match)`.
pub(crate) fn token_digest(salt: &str, matched: &str) -> String {
    let mut out = String::with_capacity(TOKEN_HEX);
    write_token_digest(&mut out, salt, matched);
    out
}

/// One substitution a pass recorded, in the pass's OWN input coordinates:
/// the same provenance the public [`PassEdit`] carries, with the rendered
/// token's byte length instead of a second copy of the token text. The
/// report's back map and the span-only projection need only that length to
/// map coordinates through a substitution.
#[derive(Clone, Copy, Debug)]
struct RecordedEdit {
    start: usize,
    end: usize,
    token_len: usize,
    verbatim_src: usize,
    verbatim_len: usize,
}

/// The internal recorder one pass writes into. [`PassRec`] stays exported for
/// Rust API compatibility; the pipeline records [`RecordedEdit`] here so a
/// match never clones its token.
#[derive(Default)]
struct PassRecord {
    edits: Vec<RecordedEdit>,
    kinds: Vec<SpanKind>,
    skipped: [usize; KEY_FAMILY_COUNT],
}

/// How the shared pass emitter renders each token it emits.
#[derive(Clone, Copy)]
enum TokenRender<'a> {
    /// Render the real token: verbatim head, `~`, and the 12-hex digest.
    Digest { salt: &'a str },
    /// Render the same token shape with a fixed 12-hex placeholder so later
    /// passes see identical breaker geometry without hashing.
    Placeholder,
    /// Span-only rendering with a later `us_ssn`/`ipv4` pass: keep the fixed
    /// placeholder unless the next input byte is an ASCII digit, where the
    /// structured pass's preceding-byte check consults the digest's final hex
    /// character and so needs the real digest for parity.
    PlaceholderUnlessDigit { salt: &'a str },
    /// Span-only rendering for keys tokens when Email is active and a later
    /// structured `us_ssn`/`ipv4` pass needs exact email digests: render the
    /// real digest when the next input byte is an ASCII digit or when the
    /// token's digest can be consumed into an email local part.
    PlaceholderUnlessDigitOrEmailLocalPart { salt: &'a str },
    /// Record the edit without rendering output (the final active pass of a
    /// span-only scan).
    RecordOnly,
}

/// Whether an email local part can reach a token digest ending at `end`: the
/// suffix from `end` is a run of email-local bytes (possibly empty) followed
/// by `@`, so the email pass's backward local-part walk consumes the digest
/// into its hashed match text.
fn email_local_part_follows_token(
    bytes: &[u8],
    end: usize,
    cached: &mut Option<(usize, bool)>,
) -> bool {
    // Token ends arrive in increasing order. Once one probe reaches a
    // non-local byte, every later probe ending at or before that byte has the
    // same answer; probes past it resume from their own end. The scanned
    // ranges therefore cannot overlap, keeping a key run linear.
    if let Some((stop, follows)) = cached
        && end <= *stop
    {
        return *follows;
    }
    let found = bytes[end..].iter().position(|&b| !is_local_byte(b));
    let stop = found.map_or(bytes.len(), |offset| end + offset);
    let follows = found.is_some() && bytes[stop] == b'@';
    *cached = Some((stop, follows));
    follows
}

/// The token geometry one scanner hands the shared emitter.
struct TokenEmission<'a> {
    start: usize,
    end: usize,
    head: &'a str,
    matched: &'a str,
    verbatim_src: usize,
    verbatim_len: usize,
    kind: SpanKind,
}

/// The shared emitter/recorder state machine every PII pass drives: keep the
/// untouched prefix cursor, create the output buffer only when a token is
/// emitted, append the verbatim head and digest directly (never through an
/// intermediate `String`), and record the token length without cloning it.
struct PassEmitter<'r, 'a> {
    emitted: usize,
    out: Option<String>,
    rec: Option<&'r mut PassRecord>,
    render: TokenRender<'a>,
    /// Last non-local suffix probe as `(stop, stopped_at_email_sign)`.
    email_local_suffix: Option<(usize, bool)>,
}

impl<'r, 'a> PassEmitter<'r, 'a> {
    fn new(rec: Option<&'r mut PassRecord>, render: TokenRender<'a>) -> Self {
        Self {
            emitted: 0,
            out: None,
            rec,
            render,
            email_local_suffix: None,
        }
    }

    fn emitted(&self) -> usize {
        self.emitted
    }

    fn skip_key(&mut self, family: KeyFamily) {
        if let Some(rec) = self.rec.as_deref_mut() {
            rec.skipped[family as usize] += 1;
        }
    }

    fn emit(&mut self, text: &str, token: TokenEmission<'_>) {
        let token_len = token.head.len() + 1 + TOKEN_HEX;
        if let Some(rec) = self.rec.as_deref_mut() {
            rec.edits.push(RecordedEdit {
                start: token.start,
                end: token.end,
                token_len,
                verbatim_src: token.verbatim_src,
                verbatim_len: token.verbatim_len,
            });
            rec.kinds.push(token.kind);
        }
        if !matches!(self.render, TokenRender::RecordOnly) {
            let buf = self
                .out
                .get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[self.emitted..token.start]);
            buf.push_str(token.head);
            buf.push('~');
            match self.render {
                TokenRender::Digest { salt } => write_token_digest(buf, salt, token.matched),
                TokenRender::Placeholder => buf.extend(std::iter::repeat_n('0', TOKEN_HEX)),
                TokenRender::PlaceholderUnlessDigit { salt } => {
                    if text
                        .as_bytes()
                        .get(token.end)
                        .is_some_and(u8::is_ascii_digit)
                    {
                        write_token_digest(buf, salt, token.matched);
                    } else {
                        buf.extend(std::iter::repeat_n('0', TOKEN_HEX));
                    }
                }
                TokenRender::PlaceholderUnlessDigitOrEmailLocalPart { salt } => {
                    let bytes = text.as_bytes();
                    if bytes.get(token.end).is_some_and(u8::is_ascii_digit)
                        || email_local_part_follows_token(
                            bytes,
                            token.end,
                            &mut self.email_local_suffix,
                        )
                    {
                        write_token_digest(buf, salt, token.matched);
                    } else {
                        buf.extend(std::iter::repeat_n('0', TOKEN_HEX));
                    }
                }
                TokenRender::RecordOnly => {}
            }
        }
        self.emitted = token.end;
    }

    fn finish<'t>(self, text: &'t str) -> Cow<'t, str> {
        match self.out {
            None => Cow::Borrowed(text),
            Some(mut buf) => {
                buf.push_str(&text[self.emitted..]);
                Cow::Owned(buf)
            }
        }
    }
}

/// The email pass: every leftmost match of the email pattern becomes
/// `@domain~digest`. One linear scan anchored on `@` (memchr), with the
/// local part walked back over class bytes and the domain's greedy
/// split found in a single backward sweep that carries the ASCII-letter
/// run length after each candidate dot — the exact backtracking order
/// of the regex (longest middle first), without its quadratic rescan.
/// `Cow::Borrowed` when nothing matches.
fn email_pass<'a>(
    text: &'a str,
    render: TokenRender<'_>,
    rec: Option<&mut PassRecord>,
    mut allow: Option<&mut dyn FnMut(usize, usize) -> bool>,
) -> Cow<'a, str> {
    let bytes = text.as_bytes();
    let mut pos = 0; // where the search for the next `@` resumes
    let mut emitter = PassEmitter::new(rec, render);
    while let Some(rel) = memchr(b'@', &bytes[pos..]) {
        let at = pos + rel;
        // The local part: the maximal run of class bytes immediately
        // before `@`, clipped at the previous match's end (a new match
        // can never start inside a consumed span). The regex engine
        // would try every start position and fail on the same run; the
        // clip reproduces the leftmost surviving start.
        let mut local_start = at;
        while local_start > emitter.emitted() && is_local_byte(bytes[local_start - 1]) {
            local_start -= 1;
        }
        if local_start == at {
            pos = at + 1;
            continue; // no local part at this `@`
        }
        // The domain: the maximal run of domain-class bytes after `@`.
        // A dot right after the run is impossible (a dot IS a class
        // byte), so every candidate split dot sits inside it.
        let dom_start = at + 1;
        let mut dom_end = dom_start;
        while dom_end < bytes.len() && is_domain_byte(bytes[dom_end]) {
            dom_end += 1;
        }
        let r = &bytes[dom_start..dom_end];
        // The greedy split, longest middle first: the largest `len` in
        // 1..r.len() with `r[len] == '.'` and at least two ASCII letters
        // at `len + 1`. One backward sweep: `letter_run` holds the
        // consecutive-letter count starting at `len + 1` for the `len`
        // being tried, then folds `r[len]` in for the next round.
        let mut match_end = None;
        let mut letter_run = 0; // letters starting at r.len() (off-array)
        for len in (1..r.len()).rev() {
            if r[len] == b'.' && letter_run >= 2 {
                // The match ends after the letter run following the dot.
                match_end = Some(dom_start + len + 1 + letter_run);
                break;
            }
            letter_run = if is_letter_byte(r[len]) {
                letter_run + 1
            } else {
                0
            };
        }
        let Some(end) = match_end else {
            pos = at + 1;
            continue; // no valid split at this `@`: a documented non-match
        };
        if candidate_is_exempt(&mut allow, local_start, end) {
            // Do not advance `emitted`: an exempt match leaves `Cow::Borrowed`
            // intact when nothing else fires, and `@` is not a local-part byte
            // so the next `@` still has a strictly larger `local_start`.
            pos = at + 1;
            continue;
        }
        // Emit: the untouched span up to the match, then the token. The
        // domain field is the match's own domain portion, verbatim.
        let matched = &text[local_start..end];
        emitter.emit(
            text,
            TokenEmission {
                start: local_start,
                end,
                head: &text[at..end],
                matched,
                verbatim_src: at,
                verbatim_len: end - at,
                kind: SpanKind::Email,
            },
        );
        pos = end;
    }
    emitter.finish(text)
}

/// One maximal phone-class run, with the facts both phone grammars
/// classify it by. `run_end` is one past the run's last class char;
/// `last_digit_end` one past its last Nd digit and
/// `last_digit_char_idx` that digit's index within the run (the
/// international grammar's true test: the regex
/// `\+\d[\d\-. ()]{6,}\d` needs a digit at the eighth class character
/// or beyond — the middle `{6,}` counts separators too, so a long
/// spelling matches on seven digits); `first_digit` is the run's first
/// digit and `first_digit_end` one past it (the domestic separator
/// probe's lower bound: only a separator BETWEEN digits counts, never
/// an absorbed leading one); `starts_with_digit` whether the run's
/// first char is one (a digit directly after the `+`); `leading_spaces`
/// the space chars at
/// the head of the run, before the first non-space class char (a
/// domestic match skips them: word separation, not spelling);
/// `stopped_at_uuid` whether the domestic scan CUT the run at a
/// canonical UUID's opening digit instead of walking into it.
struct PhoneRun {
    run_end: usize,
    digits: usize,
    last_digit_end: usize,
    last_digit_char_idx: usize,
    first_digit: Option<char>,
    first_digit_end: usize,
    starts_with_digit: bool,
    leading_spaces: usize,
    stopped_at_uuid: bool,
}

/// The next phone-class char (an Nd digit or a phone separator) at or
/// after `from`, as a byte offset. ASCII answers directly; a non-ASCII
/// byte costs one char decode, and only for the Nd check (every phone
/// separator is ASCII).
fn next_phone_class(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii() {
            if b.is_ascii_digit() || matches!(b, b'-' | b'.' | b' ' | b'(' | b')') {
                return Some(i);
            }
            i += 1;
        } else {
            let Some(c) = text[i..].chars().next() else {
                break;
            };
            if is_nd(c) {
                return Some(i);
            }
            i += c.len_utf8();
        }
    }
    None
}

/// Whether `text` can hold a canonical UUID at all. The spelling's four
/// hyphens sit five bytes apart (offsets 8, 13, 18 and 23 from the
/// opening), so text with no hyphen followed by three more, five bytes
/// apart each, holds no canonical UUID. One `memchr` pass answers that for
/// the whole input, and text whose hyphen rhythm rules out a UUID — ordinary
/// prose, timestamped logs, status codes, latencies — then pays no UUID probe
/// at all. That is what keeps the phone pass at its pre-UUID cost on numeric
/// text, where probing every digit is correct but measurably slower.
fn may_hold_canonical_uuid(bytes: &[u8]) -> bool {
    memchr_iter(b'-', bytes).any(|h| {
        bytes.get(h + 5) == Some(&b'-')
            && bytes.get(h + 10) == Some(&b'-')
            && bytes.get(h + 15) == Some(&b'-')
    })
}

/// The maximal class run starting at `run_start`, walked once: every ASCII
/// digit and phone separator, plus non-ASCII `Nd` digits (the ASCII-only
/// left boundary does not rule one out mid-run, see
/// `domestic_phone_uuid_breaker_blocks_entry_from_a_unicode_digit`).
///
/// A domestic (`!plussed`) run stops short of a canonical UUID: a UUID opens
/// with a phone-class digit, so a run reaching it would redact the UUID's head
/// or let its all-digit tail swallow the phone after it. The probe sits inside
/// the walk, on the characters as they are reached, because that is what keeps
/// the pass linear: each run is walked up to its first UUID once, so a list of
/// space-separated UUID spellings costs one pass (a post-walk cut that re-walked
/// the run's prefix made exactly that input quadratic).
///
/// The probe is not free — without a gate it would run on every digit of every
/// un-plussed run — so it is gated by the pass-wide
/// [`may_hold_canonical_uuid`] answer. When that answer is `false`, the
/// per-character work stops at the `may_hold_uuid` check; text that may hold a
/// UUID retains the bounded probes.
fn scan_phone_run(text: &str, run_start: usize, plussed: bool, may_hold_uuid: bool) -> PhoneRun {
    let mut run = PhoneRun {
        run_end: run_start,
        digits: 0,
        last_digit_end: run_start,
        last_digit_char_idx: 0,
        first_digit: None,
        first_digit_end: run_start,
        starts_with_digit: false,
        leading_spaces: 0,
        stopped_at_uuid: false,
    };
    let mut i = run_start;
    let mut char_idx = 0;
    let mut seen_non_space = false;
    while let Some(c) = text[i..].chars().next() {
        let nd = is_nd(c);
        if !nd && !is_phone_separator(c) {
            break;
        }
        if may_hold_uuid && nd && !plussed && canonical_uuid_end_at(text, i).is_some() {
            run.stopped_at_uuid = true;
            break;
        }
        if char_idx == 0 {
            run.starts_with_digit = nd;
        }
        if !seen_non_space {
            if c == ' ' {
                run.leading_spaces += 1;
            } else {
                seen_non_space = true;
            }
        }
        i += c.len_utf8();
        run.run_end = i;
        if nd {
            run.digits += 1;
            if run.first_digit.is_none() {
                run.first_digit = Some(c);
                run.first_digit_end = i;
            }
            run.last_digit_end = i;
            run.last_digit_char_idx = char_idx;
        }
        char_idx += 1;
    }
    run
}

/// Whether the domestic run ended CHAINED to a canonical UUID: the scan
/// cut it at a UUID opening after the last digit with no intervening
/// space (`415-555-2671-<uuid>`).
///
/// A chained prefix is an identifier spelling, not a number, and redacting
/// it would make the match depend on whether a LATER pass exposes the
/// UUID's boundary: a following phone's token turns `…A415` into
/// `…A~digest`, newly bounding the UUID, so the prefix would scrub on pass
/// two alone — exactly the pass-2-only re-fire strict idempotence forbids.
fn chained_to_canonical_uuid(text: &str, run: &PhoneRun) -> bool {
    run.stopped_at_uuid
        && run.digits > 0
        && !text.as_bytes()[run.last_digit_end..run.run_end].contains(&b' ')
}

/// Whether a phone span carries a separator STRICTLY BETWEEN its first
/// and last digit — the domestic grammar's bare-run cut. `start` is one
/// past the first Nd digit and `end` one past the last, so an absorbed
/// leading structural separator (`-`, `.`, `(`, `)`) is outside the
/// probe: a bare ten- or eleven-digit id behind one stays an id.
/// Walked only for runs whose digit count already qualifies, so the
/// amortized cost stays one pass.
fn has_separator_between_digits(text: &str, start: usize, end: usize) -> bool {
    text[start..end].chars().any(is_phone_separator)
}

/// Parse a two-digit ASCII slice into its decimal value.
#[inline]
fn parse_two_ascii_digits(bytes: &[u8]) -> Option<u8> {
    if bytes.len() == 2 && bytes[0].is_ascii_digit() && bytes[1].is_ascii_digit() {
        Some((bytes[0] - b'0') * 10 + (bytes[1] - b'0'))
    } else {
        None
    }
}

/// Whether `s` spells an ISO/log calendar date + hour prefix (`YYYY-MM-DD HH`
/// or `YYYY.MM.DD HH`, with one or more spaces before the two-digit hour):
/// ten digits with valid month (`01..=12`), day (`01..=31`), and hour
/// (`00..=23`). No NANP phone number groups as 4-2-2-2.
fn is_iso_date_hour(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 13 || !b[0..4].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let sep = b[4];
    if sep != b'-' && sep != b'.' {
        return false;
    }
    let Some(month) = parse_two_ascii_digits(&b[5..7]) else {
        return false;
    };
    if b[7] != sep || !(1..=12).contains(&month) {
        return false;
    }
    let Some(day) = parse_two_ascii_digits(&b[8..10]) else {
        return false;
    };
    if !(1..=31).contains(&day) {
        return false;
    }
    let hour_start = b.len() - 2;
    if hour_start <= 10 || !b[10..hour_start].iter().all(|&c| c == b' ') {
        return false;
    }
    parse_two_ascii_digits(&b[hour_start..]).is_some_and(|hour| hour <= 23)
}

/// Whether `s` is an ASCII TCP/UDP port number (`0..=65535`, 1..=5 digits).
fn is_ascii_port(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 5 || !b.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let mut value = 0u32;
    for &c in b {
        value = value * 10 + u32::from(c - b'0');
    }
    value <= 65_535
}

/// Whether a domestic phone candidate is actually a non-phone technical shape
/// that carries ten (or eleven `1`-led) digits with separators:
/// - an ISO/log timestamp prefix (`YYYY-MM-DD HH`, optionally preceded by a
///   single `1 ` line/count prefix),
/// - a dotted-quad IPv4 address or netmask (`255.255.255.0`), or
/// - a dotted-quad IPv4 address followed by space(s) and a port (`127.0.0.1 8080`).
///
/// Leading absorbed structural separators (`-`, `.`, `(`, `)`) are trimmed
/// before inspection so parenthesised timestamps and netmasks are excluded too.
fn is_non_phone_domestic_shape(candidate: &str) -> bool {
    let core = candidate.trim_start_matches(['-', '.', '(', ')', ' ']);
    if is_iso_date_hour(core) {
        return true;
    }
    if let Some(rest) = core.strip_prefix('1') {
        let trimmed = rest.trim_start_matches(' ');
        if trimmed.len() < rest.len() && is_iso_date_hour(trimmed) {
            return true;
        }
    }
    if ipv4(core) {
        return true;
    }
    if let Some(sp) = core.find(' ') {
        let ip_part = &core[..sp];
        let port_part = core[sp..].trim_start_matches(' ');
        if ipv4(ip_part) && is_ascii_port(port_part) {
            return true;
        }
    }
    false
}

/// The width cut's group re-scan: a maximal un-plussed run wider than
/// the NANP shapes may be several numbers BRIDGED by a space
/// (`415-555-2671 415-555-2672`) — the single-run width test spends
/// such a run whole and every number in it survives, the silent
/// under-redaction this module exists never to make. Walk the run
/// once, cutting the groups the domestic grammar accepts: the digit
/// count reaches exactly 10 (or 11 with an ASCII leading `1`) at a
/// digit whose following separator run — up to the NEXT digit, or the
/// run's end — carries a SPACE, or reaches the run's end. A cut never
/// fires mid-spelling. Both arms are the idempotence contract: the
/// pass must redact exactly what a re-scan of its own output finds.
/// After a cut, the text before the token and the suffix after it are
/// the runs pass 2 walks (the token's `~` breaks the run) — so a
/// group's completing digit followed by `) ` (a survived trailing
/// separator, the single-run span's own tail) must cut in pass 1
/// because pass 2's re-anchored suffix run is EXACTLY that shape and
/// the single-run rule pushes it (the run's-end arm); and a group
/// whose completing digit is followed by `- ` then more digits must
/// cut in pass 1 because pass 2, seeing the LATER group's token break
/// the run there, re-anchors the prefix and finds the same
/// exactly-width suffix (the space arm). A group carries a separator
/// STRICTLY BETWEEN its first and last digit (the bare cut, re-checked
/// on the trimmed span), and the group starts clean (the same
/// clean-boundary rule as the single-run match, so digest composition
/// stays impossible; a run's head is already token-vetted and no `~`
/// can occur inside a run).
///
/// The completing-digit rule is what keeps the near-miss neighbors
/// out: a 4-digit credit-card group's count passes through 10 only
/// inside a digit run (never at a separator), and a dash-chained id
/// (`415-555-2671-555-123-4567`) completes only at digits whose
/// following separator run holds no space before more digits (the
/// count overshoots between the dashes and re-anchors past its
/// residue) — both stay out entirely. Neither does a prefix the scan
/// CUT at a canonical UUID (`415-555-2671-<uuid>`): the run's-end arm
/// requires an unchained run, so an identifier's spelling stays out
/// while a group the run bridged with a space still cuts. A bare
/// 10-digit group idem: no separator, no cut. Overshoot re-anchors at
/// the first space seen after a digit since the group start (discarding
/// the leading residue token without skipping past internal spaces of a
/// following phone), or advances forward past the unspaced token to the
/// next space (or `run.run_end`) when none was seen so dash-chained
/// identifiers never re-anchor mid-token. Every rewind discards at least
/// one digit and every attempt scans at most 12 digits before cutting or
/// overshooting, so the pass stays linear.
///
/// A REJECTED ASCII-`1`-led 10-digit group bridged to more digits stays
/// unspent: the bridged 11th digit can still complete the 11-digit NANP
/// shape, and spending the rejection would leave a residue pass 2
/// re-anchors as a fresh leading-`1` run (breaking idempotence). Of the
/// rejection reasons only the clean start cannot change by growing the
/// group (it reads the byte left of the group), so the separator and
/// non-phone-shape checks are simply re-evaluated at the 11th digit;
/// a rejected 11-digit group spends as before (no wider NANP shape
/// exists). The stale rewind anchor is cleared, and the bridge space
/// past digit 10 — strictly after the rejected group — re-records it,
/// so an overshoot rewinds past that group, never into it.
fn domestic_group_spans(text: &str, run_start: usize, run: &PhoneRun) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    // A run the domestic scan cut at a canonical UUID completes no group
    // at the run's end: that prefix is chained to the UUID, not a number
    // (see `chained_to_canonical_uuid`). A group bridged by a space still
    // cuts, so the numbers before the chained one scrub as before.
    let chained = chained_to_canonical_uuid(text, run);
    // Group 1 starts where the single-run match would (leading spaces
    // are word separation); a later group starts after the previous
    // group's last digit, its own bridge spaces skipped.
    let mut gs = run_start + run.leading_spaces;
    let mut count = 0usize;
    let mut first: Option<char> = None;
    let mut first_digit_end = gs;
    let mut first_space: Option<usize> = None;
    let mut i = gs;
    while i < run.run_end {
        let Some(c) = text[i..run.run_end].chars().next() else {
            break;
        };
        if is_nd(c) {
            i += c.len_utf8();
            count += 1;
            if first.is_none() {
                first = Some(c);
                first_digit_end = i;
            }
            let complete = count == 10 || (count == 11 && first == Some('1'));
            if complete {
                // The separator run after the completing digit, up to the
                // next digit or the run's end.
                let mut e = i;
                while let Some(sc) = text[e..run.run_end].chars().next() {
                    if is_nd(sc) {
                        break;
                    }
                    e += sc.len_utf8();
                }
                let bridged = e < run.run_end && bytes[i..e].contains(&b' ');
                if bridged || (e == run.run_end && !chained) {
                    // Candidate group [gs, i): trim its leading spaces (the
                    // word-separation rule), then the two cuts on the
                    // trimmed span.
                    let mut s = gs;
                    while s < i && text[s..].starts_with(' ') {
                        s += 1;
                    }
                    let clean_start = s == 0
                        || !matches!(bytes[s - 1], b'~' | b'a'..=b'f')
                        || token_ends_at(text, s);
                    if has_separator_between_digits(text, first_digit_end, i)
                        && clean_start
                        && !is_non_phone_domestic_shape(&text[s..i])
                    {
                        spans.push((s, i));
                    } else if count == 10 && first == Some('1') && bridged && clean_start {
                        // Unspent: the bridged 11th digit can still complete
                        // the 11-digit shape (see the doc). The bridge space
                        // re-records the rewind anchor past this group.
                        first_space = None;
                        continue;
                    }
                    // Spent: the next group starts past the bridge spaces.
                    let mut j = i;
                    while j < run.run_end && bytes[j] == b' ' {
                        j += 1;
                    }
                    gs = j;
                    i = j;
                    count = 0;
                    first = None;
                    first_digit_end = j;
                    first_space = None;
                    continue;
                }
            }
            if count == 12 || (count == 11 && first != Some('1')) {
                // Overshot the NANP shapes without a cut: rewind to the
                // first space after a digit (discarding only the leading
                // residue token), or advance forward past an unspaced
                // token so dash-chained identifiers never re-anchor mid-token.
                let mut anchor = match first_space {
                    Some(sp) => sp,
                    None => {
                        let mut k = i;
                        while k < run.run_end && bytes[k] != b' ' {
                            k += 1;
                        }
                        k
                    }
                };
                while anchor < run.run_end && bytes[anchor] == b' ' {
                    anchor += 1;
                }
                gs = anchor;
                i = anchor;
                count = 0;
                first = None;
                first_digit_end = anchor;
                first_space = None;
            }
        } else if is_phone_separator(c) {
            if c == ' ' && count > 0 && first_space.is_none() {
                first_space = Some(i + 1);
            }
            i += 1;
        } else {
            break; // not class material: the run ended (defensive)
        }
    }
    spans
}

/// Whether `b` is a token-digest hex char: lowercase `[0-9a-f]`, exactly
/// the alphabet `const_hex::encode` emits. Uppercase `A`-`F` never opens
/// a token span (tokens are lowercase-only), so natural text holding one
/// keeps the pre-breaker behavior. Also the digest half of the
/// `scrub_secrets` correlation-token grammar (`secret_impl`), which is
/// the same alphabet by construction.
#[inline]
pub(crate) fn is_token_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// The end offset of the token span opening at `tilde` (`~` + 12 digest
/// hex chars), or `None`. Both email and phone tokens end this way, and
/// the digest half never holds a separator — so a span found here is
/// always token interior, never a phone spelling.
fn token_span_end_at(text: &str, tilde: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.get(tilde) != Some(&b'~') {
        return None;
    }
    let end = tilde + 1 + TOKEN_HEX;
    if end > bytes.len() {
        return None;
    }
    if bytes[tilde + 1..end].iter().all(|&b| is_token_hex(b)) {
        Some(end)
    } else {
        None
    }
}

/// The end offset of the token span covering `off`, or `None`: `off`
/// sits strictly inside `~` + 12 hex. A phone-class run starting there
/// is digest tail, not a number's head — the caller resumes after the
/// token instead of spending the composed run whole (which would swallow
/// the real number following it).
fn token_span_containing(text: &str, off: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let lo = off.saturating_sub(TOKEN_HEX);
    let hi = off.min(bytes.len().saturating_sub(1));
    for tilde in lo..=hi {
        if bytes.get(tilde) != Some(&b'~') {
            continue;
        }
        if let Some(end) = token_span_end_at(text, tilde)
            && tilde <= off
            && off < end
        {
            return Some(end);
        }
    }
    None
}

/// Whether a token span ends exactly at `pos`: the byte after a token
/// is a clean boundary (the token is a finished unit, like a word
/// boundary), even when the digest's own last char is `~`-dirty hex.
fn token_ends_at(text: &str, pos: usize) -> bool {
    pos > TOKEN_HEX
        && text.as_bytes().get(pos - 1 - TOKEN_HEX) == Some(&b'~')
        && text.as_bytes()[pos - TOKEN_HEX..pos]
            .iter()
            .all(|&b| is_token_hex(b))
}

/// The canonical UUID spelling's fixed width (`8-4-4-4-12` ASCII-hex
/// groups, ASCII-hyphen separated): 32 hex digits plus 4 hyphens. The
/// backward window in [`canonical_uuid_containing`] and the length bound
/// in [`canonical_uuid_end_at`] both derive from it.
const UUID_LEN: usize = 36;

/// The end offset of the canonical UUID opening at `start`
/// (`8-4-4-4-12` groups of ASCII hex, ASCII-hyphen separated), or
/// `None`.
///
/// "Canonical" is the SHAPE, not an RFC 4122 / 9562 verdict: any ASCII
/// hex digit in either case, with no version or variant nibble check —
/// the phone pass must treat a UUID-shaped identifier as opaque, not
/// validate it. The byte-level parser is local because the `uuid` crate
/// and `uuid_impl::parse_canonical` are gated on `feature = "random"`,
/// while this module compiles in the lean `redaction,utf16` WASM-safe
/// graph (where `uuid_impl` does not exist at all).
///
/// The UUID counts only when both edges are intact — no ASCII
/// alphanumeric byte directly before `start` or at the end — so a
/// spelling glued to a word or a longer hex run is an identifier
/// fragment, not a UUID. The edge test reads raw bytes, so the check
/// needs no UTF-8 decode and cannot panic on an offset that is not a
/// char boundary; a non-ASCII neighbour (a multi-byte letter, or an
/// `Nd` digit from another script such as `١`) is non-ASCII by
/// construction and therefore leaves the UUID bounded.
fn canonical_uuid_end_at(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let end = start.checked_add(UUID_LEN)?;
    if end > bytes.len() {
        return None;
    }
    if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    if bytes.get(end).is_some_and(u8::is_ascii_alphanumeric) {
        return None;
    }
    is_canonical_uuid(&bytes[start..end]).then_some(end)
}

/// Whether `tail` is exactly one canonical UUID spelling: [`UUID_LEN`]
/// bytes, ASCII hyphens at the four fixed group boundaries, ASCII hex
/// everywhere else, in either case. [`canonical_uuid_end_at`] on a bounded
/// window and the urlsafe token guard ([`is_urlsafe_token_tail`]) on a bare
/// tail share [`is_canonical_uuid_byte`], so the two cannot disagree about
/// the shape.
fn is_canonical_uuid(tail: &[u8]) -> bool {
    if tail.len() != UUID_LEN {
        return false;
    }
    // The four fixed hyphen positions reject almost every candidate in
    // 1-4 byte loads, before the 36-byte group walk: when the pass-wide guard
    // finds possible UUID material, this can run on every Nd digit of an
    // un-plussed run, so the ordinary digit-group case must not pay for the
    // full spelling.
    if tail[8] != b'-' || tail[13] != b'-' || tail[18] != b'-' || tail[23] != b'-' {
        return false;
    }
    tail.iter()
        .enumerate()
        .all(|(i, &b)| is_canonical_uuid_byte(i, b))
}

/// Whether byte `b` at `index` belongs in a canonical UUID's fixed shape.
#[inline]
fn is_canonical_uuid_byte(index: usize, b: u8) -> bool {
    if matches!(index, 8 | 13 | 18 | 23) {
        b == b'-'
    } else {
        b.is_ascii_hexdigit()
    }
}

/// The end offset of a canonical UUID covering `off` whose own start is
/// at or after `min_start`, or `None`. Only the 36-byte window that could
/// hold such a start is tried, so the search is bounded and allocation
/// free. `min_start` is the pass's emitted frontier: a UUID whose opening
/// groups an earlier match already consumed is no longer intact, and
/// treating its suffix as one would make the pass re-fire on its own
/// output.
///
/// `phone_pass` calls this once per un-plussed run start, and only
/// once [`may_hold_canonical_uuid`] has found the necessary hyphen rhythm.
/// Its two necessary conditions keep the common miss to a byte load apiece:
/// every byte inside a UUID is ASCII hex or `-`.
fn canonical_uuid_containing(text: &str, off: usize, min_start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let cur = *bytes.get(off)?;
    if !cur.is_ascii_hexdigit() && cur != b'-' {
        return None;
    }
    if off < min_start {
        return None;
    }
    // A UUID opening exactly at `off`. Tried first because `off` sitting
    // on the UUID's own first digit is the one covering case that does
    // not need the backward walk, and because `phone_pass` must
    // step over such a UUID BEFORE `scan_phone_run` cuts the run at its
    // first digit, which would otherwise return an empty run and spin.
    if cur.is_ascii_hexdigit()
        && let Some(end) = canonical_uuid_end_at(text, off)
    {
        return Some(end);
    }
    // A strictly earlier start can only cover `off` if `off - 1` is
    // itself UUID material; word-initial digits (`ticket 4096`, `call
    // 415-555-2671`) and space-led separators stop here. With `off` at the
    // frontier there is no room for such a start at all.
    if off == min_start {
        return None;
    }
    let prev = bytes[off - 1];
    if !prev.is_ascii_hexdigit() && prev != b'-' {
        return None;
    }
    let lo = off.saturating_sub(UUID_LEN - 1).max(min_start);
    for start in (lo..off).rev() {
        let b = bytes[start];
        if !b.is_ascii_hexdigit() && b != b'-' {
            // No earlier UUID can enclose `off` across a non-UUID byte:
            // that byte would have to sit inside the UUID's own spelling.
            break;
        }
        if b.is_ascii_hexdigit()
            && let Some(end) = canonical_uuid_end_at(text, start)
        {
            return Some(end);
        }
    }
    None
}

/// The phone pass: every leftmost match of the two phone grammars
/// becomes `prefix~digest` (`prefix` = a `+`-led match's first three
/// code points, the dialling prefix; a domestic match emits `~digest`
/// alone: its head digits are the area code, the identifying half a
/// visible prefix would surface). One linear scan over the class runs: a run preceded by a
/// `+` is international territory (the `+` plus the run matches when
/// the run starts with a digit and its last digit sits at the eighth
/// class character or beyond — the regex's own `{6,}` middle counting
/// separators, so a long spelling matches on seven digits; anything
/// else is a documented non-match, and the domestic grammar never
/// fires behind a `+`); an un-plussed run of exactly ten digits, or
/// eleven with an ASCII leading `1`, carrying a separator strictly
/// between its first and last digit, is a domestic match — with token
/// spans (`~` + 12 digest hex, either
/// rule's token) acting as breakers: a run starting inside a digest
/// resumes after the token (never a composed digest-plus-number run),
/// and the byte after a token is a clean boundary. A run the width cut
/// refuses is re-scanned at group granularity (`domestic_group_spans`):
/// numbers bridged by spaces each match; the bare/id/dash-chain
/// neighbors stay out. Non-matching runs
/// are spent whole — no partial match inside a longer run.
/// `Cow::Borrowed` when nothing matches.
fn phone_pass<'a>(
    text: &'a str,
    render: TokenRender<'_>,
    rec: Option<&mut PassRecord>,
    mut allow: Option<&mut dyn FnMut(usize, usize) -> bool>,
) -> Cow<'a, str> {
    let bytes = text.as_bytes();
    // The UUID exclusion's one text-wide necessary condition, computed once:
    // every probe below is dead where this is `false`.
    let may_hold_uuid = may_hold_canonical_uuid(bytes);
    let mut pos = 0;
    let mut emitter = PassEmitter::new(rec, render);
    while pos < bytes.len() {
        // A token span (`~` + 12 digest hex) is a breaker: runs never
        // start inside a digest, so step over the whole span. The bytes
        // stay in the `emitted` prefix and pass through verbatim.
        if bytes[pos] == b'~'
            && let Some(end) = token_span_end_at(text, pos)
        {
            pos = end;
            continue;
        }
        let Some(run_start) = next_phone_class(text, pos) else {
            break;
        };
        // A run starting inside a token digest is digest tail, not a
        // number's head: resume after the token so the composed run
        // (digest hex flowing through a separator into following text)
        // never forms and the real number keeps its own clean run.
        if let Some(end) = token_span_containing(text, run_start) {
            pos = end;
            continue;
        }
        let plussed = run_start > 0 && bytes[run_start - 1] == b'+';
        // A run opening inside a canonical UUID is UUID material, not a
        // number's head: step over the whole UUID so the domestic grammar
        // never redacts its head (a `+`-led run stays international
        // territory, `+12345678-…` included). `emitted` bounds the search
        // to UUIDs this pass has not already rewritten the head of — a
        // `+`-led match can consume a UUID's opening groups — which is what
        // keeps phone-only strictly idempotent.
        if may_hold_uuid
            && !plussed
            && let Some(end) = canonical_uuid_containing(text, run_start, emitter.emitted())
        {
            pos = end;
            continue;
        }
        // The in-run probe covers the run's own opening character too, so a
        // UUID opening at `run_start` must already have been stepped over by
        // the direct arm above — otherwise the walk would return an empty run
        // and the pass would never advance. `pos` never sits before `emitted`,
        // which is what makes that arm run.
        debug_assert!(run_start >= emitter.emitted());
        let run = scan_phone_run(text, run_start, plussed, may_hold_uuid);
        let span = if plussed {
            if run.starts_with_digit && run.last_digit_char_idx >= 7 {
                Some((run_start - 1, run.last_digit_end))
            } else {
                None
            }
        } else {
            // Domestic: a full un-plussed run of exactly ten digits, or
            // eleven with an ASCII leading `1`, carrying a separator
            // strictly between its first and last digit (a bare digit
            // run is an id, not a phone — an absorbed leading separator
            // does not count), and starting at a
            // CLEAN boundary: the match's first char glued to neither `~`
            // or a lowercase `a`-`f` (hex `a`-`f` + `~`, exactly) — so
            // no run starting inside a token's digest can flow out
            // through a separator into following text and compose a
            // fresh "number" out of hex digits — unless the match starts
            // exactly where a token span ends (the token is a finished
            // unit, so the number after it is a new word, not an
            // identifier fragment). In real text a digit
            // run glued to hex/tilde is an identifier fragment,
            // the same reasoning as the bare cut.
            let nanp_shape = run.digits == 10 || (run.digits == 11 && run.first_digit == Some('1'));
            let match_start = run_start + run.leading_spaces;
            let clean_start = match_start == 0
                || !matches!(bytes[match_start - 1], b'~' | b'a'..=b'f')
                || token_ends_at(text, match_start);
            if nanp_shape
                && clean_start
                && !chained_to_canonical_uuid(text, &run)
                && has_separator_between_digits(text, run.first_digit_end, run.last_digit_end)
                && !is_non_phone_domestic_shape(&text[match_start..run.last_digit_end])
            {
                Some((match_start, run.last_digit_end))
            } else {
                None
            }
        };
        let Some((start, end)) = span else {
            // The width cut spent this run whole: if it is several
            // numbers bridged by spaces, re-scan at group granularity
            // and emit each group's token — never a silent skip (the
            // domestic branch's declared failure mode). Empty groups
            // (the bare/id/dash-chain neighbors) spend the run as
            // before.
            if !plussed && run.digits > 10 {
                for (gs, ge) in domestic_group_spans(text, run_start, &run) {
                    if allow.as_deref_mut().is_some_and(|allow| allow(gs, ge)) {
                        continue;
                    }
                    emitter.emit(
                        text,
                        TokenEmission {
                            start: gs,
                            end: ge,
                            head: "",
                            matched: &text[gs..ge],
                            verbatim_src: gs,
                            verbatim_len: 0,
                            kind: SpanKind::Phone,
                        },
                    );
                }
            }
            pos = run.run_end;
            continue;
        };
        if allow.as_deref_mut().is_some_and(|allow| allow(start, end)) {
            // Step past the run's first digit as well as any `+`, so the
            // same plussed candidate cannot be emitted again on the next
            // iteration. A domestic match's leading spaces are likewise
            // skipped by starting after its actual first digit. Nd digits
            // can be multi-byte, so advance by the scalar's actual width.
            let first = if plussed { run_start } else { start };
            pos = first
                + text[first..]
                    .chars()
                    .next()
                    .expect("a phone match starts with a character")
                    .len_utf8();
            continue;
        }
        let matched = &text[start..end];
        // The token prefix: a `+`-led match keeps its first three code
        // points: the dialling prefix, coarse and non-identifying
        // (every international match holds at least nine: a `+`, a
        // digit, six more class chars, a final digit). A domestic match
        // keeps NOTHING before the `~`: its head digits are the area
        // code, the identifying half of the number, and echoing three of
        // them in the clear is exactly the leak the token exists to
        // prevent. The oracle's own rule (tests/reference.py
        // `_scrub_phone_token`): the prefix only when the match starts
        // with `+`.
        let head = if plussed {
            let mut prefix_end = start;
            for _ in 0..3 {
                prefix_end += text[prefix_end..]
                    .chars()
                    .next()
                    .expect("plussed phone match holds at least nine chars")
                    .len_utf8();
            }
            &text[start..prefix_end]
        } else {
            ""
        };
        // The verbatim head is the dialling prefix the token kept: the
        // `+`-led match's first three code points; a domestic token keeps
        // nothing (`verbatim_len` 0, PEM's shape).
        let verbatim_len = head.len();
        emitter.emit(
            text,
            TokenEmission {
                start,
                end,
                head,
                matched,
                verbatim_src: start,
                verbatim_len,
                kind: SpanKind::Phone,
            },
        );
        pos = end;
    }
    emitter.finish(text)
}

// --- The keys rule: the credential scanner (the extension past the
// source's contact contract) -------------------------------------------

/// The boundary check's per-byte facts, one table load each: bit 0 is
/// the key-tail charset (`[A-Za-z0-9_-]`, [`is_key_tail_byte`]), bit 1
/// the ASCII hex-digit class the escape grammar's `%XX`/`\uXXXX` tails
/// need ([`is_hex_tail_byte`]). A table, not the two compare chains
/// those predicates used to spell, because the boundary check runs on
/// every anchor byte of every input and the chains compile to a
/// five-instruction compare/setcc sequence apiece; the one-load lookup
/// answers both facts at once (the escape gate reads bit 1 of the same
/// load the boundary check read bit 0 of). The
/// `tail_class_table_agrees_with_the_predicates` test pins the table
/// against the spelled-out classes byte for byte.
const TAIL_CLASS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut c = b'0';
    while c <= b'9' {
        t[c as usize] = 0b11; // tail + hex digit
        c += 1;
    }
    c = b'a';
    while c <= b'f' {
        t[c as usize] = 0b11; // tail + hex digit
        c += 1;
    }
    c = b'g';
    while c <= b'z' {
        t[c as usize] = 0b01; // tail only
        c += 1;
    }
    c = b'A';
    while c <= b'F' {
        t[c as usize] = 0b11; // tail + hex digit
        c += 1;
    }
    c = b'G';
    while c <= b'Z' {
        t[c as usize] = 0b01; // tail only
        c += 1;
    }
    t[b'_' as usize] = 0b01; // tail only
    t[b'-' as usize] = 0b01; // tail only
    t
};

/// The key-tail charset every family shares (and the JWT segments'
/// base64url): `[A-Za-z0-9_-]`. ASCII only, so the scanner walks raw
/// bytes.
#[inline]
pub(crate) fn is_key_tail_byte(b: u8) -> bool {
    TAIL_CLASS[b as usize] & 0b01 != 0
}

/// The ASCII hex-digit class, the tail every `%XX` and `\uXXXX` escape
/// ends in (the escape gate's cheap division of the three shapes: only
/// the lone-backslash shape can end in any other tail byte).
#[inline]
fn is_hex_tail_byte(b: u8) -> bool {
    TAIL_CLASS[b as usize] & 0b10 != 0
}

/// The run of backslashes ending just before `at` (never crossing the
/// string start): `bytes[at - 1]`, `bytes[at - 2]`, ... while `\\`. The
/// odd-backslash discipline reads this run: an ODD run leaves the last
/// backslash unescaped (it escapes what follows), an EVEN run escapes
/// itself and what follows is literal.
#[inline]
fn backslash_run_before(bytes: &[u8], at: usize) -> usize {
    let mut run = 0usize;
    while run < at && bytes[at - 1 - run] == b'\\' {
        run += 1;
    }
    run
}

/// Whether the key-charset byte at `pos - 1` is the LAST byte of a
/// complete escape sequence. This is the scanner's whole escape grammar,
/// one spelling per arm — the contract any new spelling joins as a row:
///
/// | spelling | shape | boundary when |
/// |---|---|---|
/// | `%XX` | `%` + two hex digits | always (the `%` cannot be escaped) |
/// | `\uXXXX` | `\` `u` + four hex digits | the `u` is position-pinned; see the wart below |
/// | `\UHHHHHHHH` | `\` `U` + eight hex digits | the `U` is position-pinned, same discipline as `\uXXXX` |
/// | `\xHH` | `\` `x` + two hex digits | the backslash run before the `x` is ODD |
/// | `\NNN` | `\` + 1-3 OCTAL digits, maximal munch | the digit run ends exactly here and the backslash run before it is ODD |
/// | `\X` | any byte after an ODD backslash run | the run directly before the final byte is ODD |
/// | ANSI CSI | `ESC` `[` params final | see `ansi_csi_ends_before` — the raw-ESC arm |
///
/// Escaped text is a CLEAN boundary for the family scan: logs carry keys
/// inside JSON strings (`\n`), .NET spellings (`\u0027`), URL encodings
/// (`%3D`), C byte-repr spellings (`\x1f`), octal spellings (git's
/// quoted-path `\346…` output), Python's `ascii()`/`backslashreplace`
/// non-BMP spelling (`\U0001F600`), ANSI-colored terminal output
/// (`\x1b[31m…`), and escaped one-off characters, and the escape's tail
/// letter or digit is formatting material, not the word a key head would
/// be glued to; the head after it starts fresh. Control-char spellings
/// without log-tooling evidence (`\cX`, the shell/Perl control form)
/// stay a documented non-match — the grammar is closed on evidence like
/// the family set. Token
/// digests can never alias this (hex carries no `\` or `%`), so the
/// token-adjacency cut is untouched, and a PARTIAL escape (`%3` + a key
/// head, `%3g`, `\x4` + a key head) is not a boundary: the grammar needs
/// the complete sequence.
///
/// The odd-backslash discipline: a backslash that is itself escaped is
/// a literal, so every backslash-led arm requires the pinned backslash
/// unescaped — the run of backslashes immediately before the spelling's
/// first letter/digit must be ODD (`\\x41` is an escaped backslash +
/// the literal `x41`; its trailing digit is a literal mid-token byte,
/// never a boundary, and the same holds for `\\101`). The `\uXXXX` arm
/// is the one arm WITHOUT that recount: it pins the backslash at a fixed
/// offset and does not check what precedes it, so an escaped backslash
/// directly before a literal `\uXXXX` spelling (`\\u0027`) reads as an
/// escape — an over-trigger, the safe direction (over-redaction only;
/// the head it admits is behind literal text), pinned as the released
/// behavior rather than silently "fixed" into a grammar change. Maximal
/// munch for `\NNN`: the escape consumes up to three octal digits, so a
/// fourth (`\1234`) leaves the last digit a literal continuation and
/// mid-token.
#[inline]
pub(crate) fn escape_ends_before(bytes: &[u8], pos: usize) -> bool {
    // The tail byte's class gates the whole analysis before any
    // backward walk: the percent and \u shapes END in a hex digit, so
    // a tail outside the hex class can only complete the lone-backslash
    // shape, whose run opens at `pos - 2`. Prose pays one load and one
    // compare for the common non-hex, non-backslash tail; the hex-class
    // tail (a-f and digits, common inside key material) alone walks
    // further.
    let tail = bytes[pos - 1];
    if !is_hex_tail_byte(tail) {
        return pos >= 2 && backslash_run_before(bytes, pos - 1) % 2 == 1;
    }
    // %XX: the percent sign plus two hex digits, the second being the
    // tail itself.
    if pos >= 3 && bytes[pos - 3] == b'%' && bytes[pos - 2].is_ascii_hexdigit() {
        return true;
    }
    // \uXXXX: the backslash, the `u`, and four hex digits (the tail is
    // the fourth, already proven hex by the gate). No odd-backslash
    // recount — the documented over-trigger above.
    if pos >= 6
        && bytes[pos - 6] == b'\\'
        && bytes[pos - 5] == b'u'
        && bytes[pos - 4].is_ascii_hexdigit()
        && bytes[pos - 3].is_ascii_hexdigit()
        && bytes[pos - 2].is_ascii_hexdigit()
    {
        return true;
    }
    // \UHHHHHHHH: the \u arm's eight-hex-digit sibling — Python's
    // ascii()/repr and backslashreplace spelling of a non-BMP char, the
    // same log-tooling class (ASCII-only sinks escape astral chars this
    // way). The same position-pinned no-recount discipline as \uXXXX.
    if pos >= 10
        && bytes[pos - 10] == b'\\'
        && bytes[pos - 9] == b'U'
        && bytes[pos - 8..pos].iter().all(|&b| b.is_ascii_hexdigit())
    {
        return true;
    }
    // \xHH: the backslash, the `x`, and two hex digits — the pinned
    // backslash itself unescaped (an ODD run of backslashes directly
    // before the `x`; `\\x41` is a literal `x41` after an escaped
    // backslash).
    if pos >= 4
        && bytes[pos - 4] == b'\\'
        && bytes[pos - 3] == b'x'
        && bytes[pos - 2].is_ascii_hexdigit()
        && bytes[pos - 1].is_ascii_hexdigit()
        && backslash_run_before(bytes, pos - 3) % 2 == 1
    {
        return true;
    }
    // \NNN: the backslash plus one to three octal digits, maximal
    // munch — the digit run ending at `pos` must be wholly inside the
    // escape (a fourth digit is a literal continuation: `\1234` is
    // escape `\123` + literal `4`, the `4` mid-token), and the pinned
    // backslash itself unescaped (`\\101` is a literal `101`). The
    // octal digits sit inside the hex tail class, so the gate lets the
    // arm run.
    let mut digits = 0usize;
    // Four octal digits already prove the maximal-munch refusal; looking
    // farther back would re-walk a long digit run at every hex position.
    while digits < pos && digits <= 3 && matches!(bytes[pos - 1 - digits], b'0'..=b'7') {
        digits += 1;
    }
    if (1..=3).contains(&digits)
        && digits < pos
        && bytes[pos - 1 - digits] == b'\\'
        && backslash_run_before(bytes, pos - digits) % 2 == 1
    {
        return true;
    }
    // \X: any tail class can follow a backslash, so the hex tail falls
    // through to the run count here — an ODD run of backslashes
    // directly before the final byte (an even run escapes itself,
    // leaving the neighbor a literal).
    backslash_run_before(bytes, pos - 1) % 2 == 1
}

/// Whether the key-charset byte at `pos - 1` ends an ANSI CSI escape
/// sequence (`ESC [ params final`) — the raw-ESC arm of the boundary
/// rule's escape grammar, one row past the backslash/percent spellings:
/// colored terminal output carries keys the same way JSON strings do
/// (`\x1b[31msk-…`), and the sequence's final byte is a LETTER —
/// mid-token material by the plain rule, formatting material in fact.
/// The lookback: the final byte is `0x40..=0x7E`, the walk runs back
/// over the parameter/intermediate class (`0x20..=0x3F`), and the
/// `ESC [` head must sit directly before the walked run (a `[` in prose
/// without the ESC byte — `[31msk-…` — never carves; the sequence needs
/// its anchor). Linear-cheap like every lookback here: the walk is
/// charged to the param run, and a param run can precede at most one
/// final byte before a non-param byte breaks the pair.
#[inline]
pub(crate) fn ansi_csi_ends_before(bytes: &[u8], pos: usize) -> bool {
    if !(0x40..=0x7e).contains(&bytes[pos - 1]) {
        return false;
    }
    let mut j = pos - 1;
    while j > 0 && (0x20..=0x3f).contains(&bytes[j - 1]) {
        j -= 1;
    }
    j >= 2 && bytes[j - 1] == b'[' && bytes[j - 2] == 0x1b
}

/// The tail alphabet a family consumes maximally. Most families share
/// the key-tail charset; the marker families carry their own — the
/// access-key ID alphabet (`[0-9A-Z]`, no lowercase anywhere in it), the
/// connection-string secret alphabet (`[A-Za-z0-9+/=]`), the plain
/// alphanumeric vendor tail (`[A-Za-z0-9]`, no separator, so identifiers
/// like `hf_model_name` and `gsk_api_key` never match), the ASCII hex
/// tail (Airtable's 64+-char secret), and the loose Standard Webhooks
/// `whsec_` spelling (base64 plus the padding, separator and `_`/`-`
/// characters Stripe's non-base64 secrets carry; `whsk_` is strict
/// base64, the Azure class).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum KeyTailClass {
    Shared,
    Aws,
    Azure,
    Alnum,
    Hex,
    WebhookWhsec,
}

/// One tail-class predicate per class, ASCII-only like the shared one.
/// The AWS predicate is the one canonical spelling — the secret-token
/// scanner's `aws_access_key` grammar reuses it verbatim (shared not
/// duplicated, the `pem_match_at` discipline).
#[inline]
pub(crate) fn is_aws_tail_byte(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

#[inline]
fn is_azure_tail_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

#[inline]
fn is_alnum_tail_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

#[inline]
fn is_whsec_tail_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-')
}

#[inline]
fn tail_predicate(class: KeyTailClass) -> fn(u8) -> bool {
    match class {
        KeyTailClass::Shared => is_key_tail_byte,
        KeyTailClass::Aws => is_aws_tail_byte,
        KeyTailClass::Azure => is_azure_tail_byte,
        KeyTailClass::Alnum => is_alnum_tail_byte,
        KeyTailClass::Hex => is_hex_tail_byte,
        KeyTailClass::WebhookWhsec => is_whsec_tail_byte,
    }
}

/// The tail shape one grammar scans after its literal head. Every vendor
/// grammar is one of these shapes; nothing else is expressible, so a
/// new family cannot smuggle in a backtracking pattern.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum KeyTail {
    /// One maximal run over `class`, at least `min` bytes wide (a shorter
    /// run is the near-miss refusal).
    Run { class: KeyTailClass, min: usize },
    /// One maximal run over `class`, at least `min` bytes wide, accepted
    /// only when [`is_urlsafe_token_tail`] admits it — except at
    /// `unconditional_min` bytes and wider, where the run is trusted
    /// outright. That exception is the legacy `w-` band: a 43+-byte run
    /// matched before the guard existed and must keep matching whatever
    /// it spells. `None` guards every width (the `wa-` band).
    GuardedRun {
        class: KeyTailClass,
        min: usize,
        unconditional_min: Option<usize>,
    },
    /// Two maximal runs joined by exactly one `delim` byte: the first is
    /// EXACTLY `first_width` wide (the vendor pins that segment's width),
    /// the second at least `second_min`.
    Split {
        first: KeyTailClass,
        first_width: usize,
        delim: u8,
        second: KeyTailClass,
        second_min: usize,
    },
}

/// The PEM BEGIN marker head's literal: the one position no other
/// grammar's tail may consume THROUGH. `-` is a key-tail byte and PEM is
/// the only family anchoring on one, so without this cut a tail whose
/// class holds dashes (the shared `[A-Za-z0-9_-]`, the webhook base64
/// class, a JWT segment) swallows the head's five dashes and `BEGIN`,
/// the scan resumes at the space INSIDE the header, no position ever
/// carries the `-----BEGIN ` literal the PEM lane anchors on, and the
/// block's body is emitted verbatim — exactly when a vendor token is
/// also present. Cutting the run instead ends the vendor span before
/// the armor and leaves the head where `pem_begin_head_at`'s carve-out
/// admits it, so the block redacts whole. Linear: the compare is gated
/// on a `-` byte, and `starts_with` fails inside the first five bytes of
/// any dash run.
///
/// The cut can leave exactly one thing behind that a maximal run would
/// have swallowed: the ten literal bytes `-----BEGIN` themselves, and
/// only when no valid private-key label follows (a real header is
/// consumed by the PEM lane whole, and a label the grammar refuses —
/// `-----BEGIN RSA CERTIFICATE-----` — keeps its own dashes visible the
/// same way a lone header does). Those ten bytes are a fixed constant
/// with no secret content in them, and the alternative is the leak this
/// cut exists to close: a body emitted verbatim.
const PEM_BEGIN_HEAD: &[u8] = b"-----BEGIN ";

/// The maximal run of `class` bytes starting at `at`, capped at `max_len`
/// bytes and cut at a PEM BEGIN head ([`PEM_BEGIN_HEAD`]) so no non-PEM
/// tail can consume one.
#[inline]
fn tail_run_bounded(bytes: &[u8], at: usize, class: KeyTailClass, max_len: usize) -> usize {
    let class_ok = tail_predicate(class);
    let limit = bytes.len().min(at.saturating_add(max_len));
    let mut end = at;
    while end < limit && class_ok(bytes[end]) {
        if bytes[end] == b'-' && bytes[end..].starts_with(PEM_BEGIN_HEAD) {
            break;
        }
        end += 1;
    }
    end
}

/// The maximal run of `class` bytes starting at `at`, cut at a PEM BEGIN
/// head ([`PEM_BEGIN_HEAD`]) so no non-PEM tail can consume one.
#[inline]
fn tail_run(bytes: &[u8], at: usize, class: KeyTailClass) -> usize {
    tail_run_bounded(bytes, at, class, usize::MAX)
}

/// Whether a maximal key-charset tail is a random-bearing urlsafe
/// credential rather than a human-authored identifier. The guard keeps a
/// 32..=42-byte `w-` tail and every `wa-` tail from eating kebab-case
/// slugs, hex digests, UUIDs, Title-Case headings, and CamelCase names.
/// One pass, no allocation, O(tail.len()), and all four conditions read
/// the same walk:
///
/// 1. not all ASCII hex (an MD5/SHA digest);
/// 2. not a canonical `8-4-4-4-12` UUID ([`is_canonical_uuid`]);
/// 3. splitting the tail on `-`/`_` into segments (including the whole
///    tail as one segment when neither separator appears), some segment
///    carries BOTH a lowercase letter (at any position in that segment)
///    and an uppercase letter past index zero within that segment (every
///    lowercase, uppercase, and Title-Case kebab slug lacks one, and so
///    does an ISO timestamp);
/// 4. some ASCII digit anywhere, or an adjacent uppercase pair (a pure
///    CamelCase identifier has neither).
///
/// The `> 0` reading of condition 3 is what separates a random token's
/// interior capitals from a Title-Case word's leading one.
#[inline]
fn is_urlsafe_token_tail(tail: &[u8]) -> bool {
    let mut all_hex = true;
    let mut has_digit = false;
    let mut has_upper_pair = false;
    let mut prev_upper = false;
    // The segment in progress: a lowercase letter, an uppercase letter
    // past the segment's first byte, and whether the next byte opens it.
    let mut seg_lower = false;
    let mut seg_inner_upper = false;
    let mut seg_first = true;
    let mut mixed_segment = false;
    // Track condition 2 in the same walk. Once length or a byte rules out
    // the UUID shape, the short-circuit removes its per-byte work too.
    let mut canonical_uuid = tail.len() == UUID_LEN;
    for (i, &b) in tail.iter().enumerate() {
        canonical_uuid = canonical_uuid && is_canonical_uuid_byte(i, b);
        if matches!(b, b'-' | b'_') {
            mixed_segment |= seg_lower && seg_inner_upper;
            seg_lower = false;
            seg_inner_upper = false;
            seg_first = true;
            prev_upper = false;
            all_hex = false;
            continue;
        }
        all_hex &= b.is_ascii_hexdigit();
        has_digit |= b.is_ascii_digit();
        let upper = b.is_ascii_uppercase();
        has_upper_pair |= prev_upper && upper;
        prev_upper = upper;
        if b.is_ascii_lowercase() {
            seg_lower = true;
        } else if upper && !seg_first {
            seg_inner_upper = true;
        }
        seg_first = false;
    }
    mixed_segment |= seg_lower && seg_inner_upper;
    !all_hex && !canonical_uuid && mixed_segment && (has_digit || has_upper_pair)
}

/// The end offset of the tail this grammar pins at `at`, or `None` when
/// the candidate is not the shape.
#[inline]
fn tail_end(bytes: &[u8], at: usize, tail: KeyTail) -> Option<usize> {
    match tail {
        KeyTail::Run { class, min } => {
            let end = tail_run(bytes, at, class);
            (end - at >= min).then_some(end)
        }
        KeyTail::GuardedRun {
            class,
            min,
            unconditional_min,
        } => {
            // The maximal run is resolved before the band decision: a
            // candidate's length is its run's. `w-` pays for the guard walk
            // only at 32..=42 bytes; `wa-` has no unconditional floor.
            let end = tail_run(bytes, at, class);
            let width = end - at;
            if width < min {
                return None;
            }
            if unconditional_min.is_some_and(|floor| width >= floor) {
                return Some(end);
            }
            is_urlsafe_token_tail(&bytes[at..end]).then_some(end)
        }
        KeyTail::Split {
            first,
            first_width,
            delim,
            second,
            second_min,
        } => {
            // Bound the exact-width first segment to `first_width + 1` bytes
            // (preserving the PEM BEGIN cut) so a failed first-segment width
            // check is unconditionally O(1) even when `first` admits hyphens.
            let first_end = tail_run_bounded(bytes, at, first, first_width.saturating_add(1));
            if first_end - at != first_width || bytes.get(first_end) != Some(&delim) {
                return None;
            }
            let second_start = first_end + 1;
            let second_end = tail_run(bytes, second_start, second);
            (second_end - second_start >= second_min).then_some(second_end)
        }
    }
}

/// One canonical vendor-key grammar: the literal head (kept verbatim in
/// the token — the non-secret half that says WHICH credential to rotate)
/// and the tail shape after it. The single source both the keys rule
/// (`scrub_pii`) and the secret-token scanner (`scrub_secrets`) consume:
/// a grammar can never drift between the two scanners.
///
/// Provenance, one grammar each (verified locators are primary-source;
/// the rest are honestly observed/consumer grammars — never dressed as a
/// published spec). The PEM entry is a label change on the marker
/// grammar [`pem_marker_end`], not a row of this table:
///
/// * PKCS#8 PEM (`PRIVATE KEY`) — RFC 7468 §4,
///   <https://www.rfc-editor.org/rfc/rfc7468#section-4>: the exact
///   `PRIVATE KEY` label, zero algorithm words.
/// * `github_pat` (`github_pat_[A-Za-z0-9_]{22,}` documented) — GitHub's
///   "Managing your personal access tokens" docs,
///   <https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens>,
///   plus community observation (`github_pat_<22>_<59>`; the vendor
///   publishes no fixed length). OBSERVED/CONSUMER grammar, deliberately
///   recall-broadened: the same 22+ floor the keys rule already carried,
///   on the shared key charset rather than the documented `[A-Za-z0-9_]`,
///   so one canonical grammar serves both scanners.
/// * `airtable_token` (`pat[A-Za-z0-9]{14}\.[0-9a-fA-F]{64,}`) —
///   Airtable's Help Center, "a 17-character ID, a period, then a
///   64-character secret",
///   <https://support.airtable.com/docs/creating-and-using-api-keys-and-access-tokens>,
///   and its PAT guide (length may grow),
///   <https://airtable.com/developers/web/guides/personal-access-tokens.md>;
///   the 64+ tail is a deliberate maximal-tail recall broadening of the
///   documented width.
/// * `sendgrid_key` (`SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43,}`) —
///   SendGrid support's fixed 69-character total,
///   <https://support.sendgrid.com/hc/en-us/articles/44146758703387-Can-I-Use-a-Reduced-Shorter-API-Key-Size-in-SendGrid>,
///   plus industry scanner corroboration; the 43+ tail is the
///   maximal-tail broadening.
/// * `webhook_secret` (`whsec_[A-Za-z0-9+/=_-]{24,}` /
///   `whsk_[A-Za-z0-9+/=]{24,}`) — the Standard Webhooks spec (`whsec_`
///   base64 of 24–64 random bytes, `whsk_` the asymmetric secret key),
///   <https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md>.
///   Stripe's `whsec_` is an OBSERVED/CONSUMER shape (random alnum, not
///   always padded base64, no published length); the 24+ floor and the
///   non-strict base64 tail on `whsec_` are deliberate recall broadening
///   so both vendors are caught without false misses.
/// * `huggingface_token` (`hf_[A-Za-z0-9]{20,}`) — OBSERVED/CONSUMER
///   grammar: the vendor publishes the prefix, no length spec; 20+ is a
///   recall-broadened floor and the alnum-only tail keeps identifiers
///   like `hf_model_name` out.
/// * `groq_key` (`gsk_[A-Za-z0-9]{20,}`) — OBSERVED/CONSUMER grammar
///   (vendor publishes the prefix only); alnum-only so
///   `gsk_api_key_value` never matches.
/// * `npm_token` (`npm_[A-Za-z0-9]{36,}`) — OBSERVED/CONSUMER grammar
///   (`npm_` + 36 base62), maximal tail.
/// * `pypi_token` (`pypi-AgE[A-Za-z0-9_-]{50,}`) — OBSERVED/CONSUMER
///   grammar over the PyPI macaroon shape; the shared `pypi-AgE` head
///   catches both `pypi.org` and `test.pypi.org` macaroons.
/// * `cn-` (`cn-[A-Za-z0-9_-]{12}\.[A-Za-z0-9_-]{43,}`, appended to the
///   legacy `cn-[A-Za-z0-9_-]{20,}`) — the first-party Cennan PAT
///   grammar (`cennan/src/cennan/redaction.py:820`). `KeyFamily::Minted`
///   is FROZEN at this pair: no further phrase joins it.
/// * `slack_token`, `stripe_key` — the secret-token scanner's cited
///   grammars (Slack's documented prefixes and digit-section structure,
///   Stripe's six live/test prefixes), shared here so the keys rule
///   carries the same shapes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct KeyGrammar {
    pub head: &'static [u8],
    pub family: KeyFamily,
    pub tail: KeyTail,
    /// Whether this grammar may fire when preceded by a literal ASCII `'-'`
    /// ([`KeyLeftBoundary::Hyphen`]). True for unambiguous vendor prefixes;
    /// false for short 1–3 lowercase hyphenated heads (`sk-`, `xai-`, `ak-`,
    /// `wk-`, `fw-`, `cn-`, `wd-`, `w-`, `wa-`) that collide with kebab-case
    /// prose.
    pub allows_hyphen_left: bool,
}

/// The grammar table: literal head, family, tail shape. Ordered
/// LONGEST-PREFIX-FIRST within each HEAD-BYTE GROUP (at one scan position
/// only the heads that byte can begin are reachable, so the head is the
/// only cross-entry order that can matter, and the table is grouped by
/// it: the group is contiguous, and [`grammars_for_anchor`] slices it
/// out). Within a group the entries are tried in order and the first
/// whose own grammar holds wins, so `sk-ant-` outranks bare `sk-`, and a
/// too-short `sk-ant-` tail FALLS THROUGH on a non-hyphen boundary to the
/// `sk-` family, whose tail swallows the `ant-` spelling (still scrubbed,
/// the generic prefix — after a literal `'-'` bare `sk-` does not admit
/// the boundary, so the short `sk-ant-` tail stays visible);
/// entries that do not prefix one another (`github_pat_` vs `ghp_`) can
/// never both match at one position regardless. This is the
/// evidence-backed closed set, the leaked-credential shapes the consumers
/// evidenced; growing the set is a new-evidence decision, never a
/// drive-by. Three evidence passes
/// are rows here, taken whole: the GitLab token-prefix set of GitLab's
/// documented token overview (docs.gitlab.com/security/tokens) —
/// `glpat-` plus every sibling prefix that page lists, the workspace
/// and feature-flag-client rows included and the `_gitlab_session=`
/// cookie marker on the Azure alphabet — one row per prefix over the
/// same conservative 20-char shared tail; the AWS access-key-ID regex's
/// prefix set (`AKIA` long-term, `ASIA` temporary, the `A3T` legacy and
/// `AGPA`/`AIDA`/`AIPA`/`ANPA`/`ANVA`/`AROA` resource-ID siblings the
/// same regex carries, `A3T` on the 17-char tail that keeps every row's
/// total width 20). Google's OAuth refresh-token spelling `1//` stays a
/// documented EXCLUSION, and not for evidence: its verbatim head would
/// be the one family head ending in an Nd digit, and a phone number and
/// a refresh token in one space-bridged class run (`+14155552671
/// 1//…`) compose a longer international phone match that eats the
/// token's own head digit — the phone pass runs after keys and cannot
/// tell a token head from run material, so the report's overlap
/// contract breaks. A head that ends outside the digit class is the
/// condition for the row.
/// A
/// sibling prefix lands as a table row, never a reopened ticket. The
/// JWT, Slack and PEM families live outside this table (their grammars
/// are marker/span/section shapes, not head-plus-tail), tried after it;
/// no table head prefixes a marker head or vice versa, so that order
/// cannot change a match.
pub(crate) const KEY_GRAMMARS: &[KeyGrammar] = &[
    // `g`: the GitHub, GitLab and Groq families, longest literal first
    // (github_pat_ has no shorter head inside the group; gho_/ghu_/ghs_/
    // ghr_ and the gl* rows are mutually exclusive literals at the same
    // length; gsk_ shares no prefix with any of them).
    KeyGrammar {
        head: b"github_pat_",
        family: KeyFamily::GitHub,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 22,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"glagent-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"glsoat-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"glffct-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"glpat-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"glrtr-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"glcbt-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"glptt-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"glimt-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"gloas-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"glft-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"gldt-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"glrt-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"glwt-",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"ghp_",
        family: KeyFamily::GitHub,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 36,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"gho_",
        family: KeyFamily::GitHub,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 36,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"ghu_",
        family: KeyFamily::GitHub,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 36,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"ghs_",
        family: KeyFamily::GitHub,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 36,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"ghr_",
        family: KeyFamily::GitHub,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 36,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"gsk_",
        family: KeyFamily::Groq,
        tail: KeyTail::Run {
            class: KeyTailClass::Alnum,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    // `s`: the sk- chain, longest first, bare sk- last (its tail swallows
    // a too-short longer head's spelling); the Stripe heads sit between
    // them (`sk_live_`/`sk_test_` never prefix-collide with the `sk-`
    // chain).
    KeyGrammar {
        head: b"sk-svcacct-",
        family: KeyFamily::OpenAi,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"sk-proj-",
        family: KeyFamily::OpenAi,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"sk_live_",
        family: KeyFamily::Stripe,
        tail: KeyTail::Run {
            class: KeyTailClass::Alnum,
            min: 24,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"sk_test_",
        family: KeyFamily::Stripe,
        tail: KeyTail::Run {
            class: KeyTailClass::Alnum,
            min: 24,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"sk-ant-",
        family: KeyFamily::Anthropic,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"sk-",
        family: KeyFamily::OpenAi,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: false,
    },
    // `p`: the PyPI, Stripe and Airtable families.
    KeyGrammar {
        head: b"pypi-AgE",
        family: KeyFamily::Pypi,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 50,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"pk_live_",
        family: KeyFamily::Stripe,
        tail: KeyTail::Run {
            class: KeyTailClass::Alnum,
            min: 24,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"pk_test_",
        family: KeyFamily::Stripe,
        tail: KeyTail::Run {
            class: KeyTailClass::Alnum,
            min: 24,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"pat",
        family: KeyFamily::Airtable,
        tail: KeyTail::Split {
            first: KeyTailClass::Alnum,
            first_width: 14,
            delim: b'.',
            second: KeyTailClass::Hex,
            second_min: 64,
        },
        allows_hyphen_left: true,
    },
    // `A`: the uppercase heads, longest first.
    KeyGrammar {
        head: b"AccountKey=",
        family: KeyFamily::Azure,
        tail: KeyTail::Run {
            class: KeyTailClass::Azure,
            min: 40,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"AIza",
        family: KeyFamily::Google,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 35,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"AKIA",
        family: KeyFamily::Aws,
        tail: KeyTail::Run {
            class: KeyTailClass::Aws,
            min: 16,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"ASIA",
        family: KeyFamily::Aws,
        tail: KeyTail::Run {
            class: KeyTailClass::Aws,
            min: 16,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"AGPA",
        family: KeyFamily::Aws,
        tail: KeyTail::Run {
            class: KeyTailClass::Aws,
            min: 16,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"AIDA",
        family: KeyFamily::Aws,
        tail: KeyTail::Run {
            class: KeyTailClass::Aws,
            min: 16,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"AIPA",
        family: KeyFamily::Aws,
        tail: KeyTail::Run {
            class: KeyTailClass::Aws,
            min: 16,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"ANPA",
        family: KeyFamily::Aws,
        tail: KeyTail::Run {
            class: KeyTailClass::Aws,
            min: 16,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"ANVA",
        family: KeyFamily::Aws,
        tail: KeyTail::Run {
            class: KeyTailClass::Aws,
            min: 16,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"AROA",
        family: KeyFamily::Aws,
        tail: KeyTail::Run {
            class: KeyTailClass::Aws,
            min: 16,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"A3T",
        family: KeyFamily::Aws,
        tail: KeyTail::Run {
            class: KeyTailClass::Aws,
            min: 17,
        },
        allows_hyphen_left: true,
    },
    // `a`, `f`, `w`, `c`, `x`, `y`, `n`, `h`, `S`, `r`, `_`: the single-
    // and few-entry groups.
    KeyGrammar {
        head: b"azxdev_",
        family: KeyFamily::Minted,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"ak-",
        family: KeyFamily::Modal,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: false,
    },
    KeyGrammar {
        head: b"fw-",
        family: KeyFamily::Fireworks,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: false,
    },
    KeyGrammar {
        head: b"fw_",
        family: KeyFamily::Fireworks,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"whsec_",
        family: KeyFamily::WebhookSecret,
        tail: KeyTail::Run {
            class: KeyTailClass::WebhookWhsec,
            min: 24,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"whsk_",
        family: KeyFamily::WebhookSecret,
        tail: KeyTail::Run {
            class: KeyTailClass::Azure,
            min: 24,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"wk-",
        family: KeyFamily::Modal,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: false,
    },
    KeyGrammar {
        head: b"wd-",
        family: KeyFamily::Minted,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 43,
        },
        allows_hyphen_left: false,
    },
    // `w`/`wa`: the minted gateway tokens. `w-` keeps its legacy
    // unconditional 43+ run and additionally admits the guarded
    // 32..=42 band; `wa-` is guarded at every width from 32 up, so a
    // 43+ Washington State kebab slug stays visible. Both deny a hyphen
    // on the left (their heads collide with kebab-case prose), which is
    // also what keeps the guard walk off every position inside a run:
    // only a clean run start ever reaches it.
    KeyGrammar {
        head: b"w-",
        family: KeyFamily::Minted,
        tail: KeyTail::GuardedRun {
            class: KeyTailClass::Shared,
            min: 32,
            unconditional_min: Some(43),
        },
        allows_hyphen_left: false,
    },
    KeyGrammar {
        head: b"wa-",
        family: KeyFamily::Minted,
        tail: KeyTail::GuardedRun {
            class: KeyTailClass::Shared,
            min: 32,
            unconditional_min: None,
        },
        allows_hyphen_left: false,
    },
    // `cn-`: the Cennan PAT's segmented grammar FIRST (the more specific
    // row), the legacy 20+ run second (a too-short or unsegmented
    // candidate falls through to it). `KeyFamily::Minted` is frozen here.
    KeyGrammar {
        head: b"cn-",
        family: KeyFamily::Minted,
        tail: KeyTail::Split {
            first: KeyTailClass::Shared,
            first_width: 12,
            delim: b'.',
            second: KeyTailClass::Shared,
            second_min: 43,
        },
        allows_hyphen_left: false,
    },
    KeyGrammar {
        head: b"cn-",
        family: KeyFamily::Minted,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: false,
    },
    KeyGrammar {
        head: b"xai-",
        family: KeyFamily::Xai,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: false,
    },
    KeyGrammar {
        head: b"ya29.",
        family: KeyFamily::GcpOauth,
        tail: KeyTail::Run {
            class: KeyTailClass::Shared,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"npm_",
        family: KeyFamily::Npm,
        tail: KeyTail::Run {
            class: KeyTailClass::Alnum,
            min: 36,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"hf_",
        family: KeyFamily::HuggingFace,
        tail: KeyTail::Run {
            class: KeyTailClass::Alnum,
            min: 20,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"SG.",
        family: KeyFamily::SendGrid,
        tail: KeyTail::Split {
            first: KeyTailClass::Shared,
            first_width: 22,
            delim: b'.',
            second: KeyTailClass::Shared,
            second_min: 43,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"rk_live_",
        family: KeyFamily::Stripe,
        tail: KeyTail::Run {
            class: KeyTailClass::Alnum,
            min: 24,
        },
        allows_hyphen_left: true,
    },
    KeyGrammar {
        head: b"rk_test_",
        family: KeyFamily::Stripe,
        tail: KeyTail::Run {
            class: KeyTailClass::Alnum,
            min: 24,
        },
        allows_hyphen_left: true,
    },
    // `_`: the single-entry evidence-pass group (the GitLab
    // session-cookie marker on the Azure alphabet).
    KeyGrammar {
        head: b"_gitlab_session=",
        family: KeyFamily::GitLab,
        tail: KeyTail::Run {
            class: KeyTailClass::Azure,
            min: 40,
        },
        allows_hyphen_left: true,
    },
];

/// One head-byte group's `(start, len)` range in [`KEY_GRAMMARS`],
/// derived from the table at compile time (const evaluation walks it),
/// so the ranges can never go stale against the rows they slice. The
/// derivation assumes the group is CONTIGUOUS (first row with the
/// head through the last), which is the table's stated layout and what
/// the `anchor_buckets_slice_the_grammar_table` test pins; a
/// non-contiguous spelling would slice wrong rows and fail it.
const fn bucket_range(head: u8) -> (usize, usize) {
    let mut start = usize::MAX;
    let mut len = 0usize;
    let mut i = 0usize;
    while i < KEY_GRAMMARS.len() {
        if KEY_GRAMMARS[i].head[0] == head {
            if start == usize::MAX {
                start = i;
            }
            len += 1;
        }
        i += 1;
    }
    if start == usize::MAX {
        (0, 0)
    } else {
        (start, len)
    }
}

/// The head-byte groups the anchor dispatch slices out, in the order
/// [`is_key_anchor`] spells them. `B`, `X` and `-` carry no table rows
/// (the JWT, Slack and PEM marker grammars own those heads); `x` carries
/// both the `xai-` row and Slack's marker. Every group is derived by
/// [`bucket_range`]. A `match` on the
/// byte, not a 256-entry range table: the table would put a load→load
/// pair (range entry, then the row slice) on the walk's carried chain at
/// every anchor, and the arm compares stay off it (the same reasoning
/// [`chunk_by_segment_impl`]'s `ASCII_WS` comment carries for its own
/// break check).
const G_BUCKET: (usize, usize) = bucket_range(b'g');
const S_BUCKET: (usize, usize) = bucket_range(b's');
const A_BUCKET: (usize, usize) = bucket_range(b'A');
const A_LOWER_BUCKET: (usize, usize) = bucket_range(b'a');
const F_BUCKET: (usize, usize) = bucket_range(b'f');
const W_BUCKET: (usize, usize) = bucket_range(b'w');
const C_BUCKET: (usize, usize) = bucket_range(b'c');
const X_BUCKET: (usize, usize) = bucket_range(b'x');
const Y_BUCKET: (usize, usize) = bucket_range(b'y');
const P_BUCKET: (usize, usize) = bucket_range(b'p');
const R_BUCKET: (usize, usize) = bucket_range(b'r');
const N_BUCKET: (usize, usize) = bucket_range(b'n');
const H_BUCKET: (usize, usize) = bucket_range(b'h');
const S_UPPER_BUCKET: (usize, usize) = bucket_range(b'S');
const UNDERSCORE_BUCKET: (usize, usize) = bucket_range(b'_');

/// The grammar rows one scan position can reach: exactly the table rows
/// whose head starts with that byte (a head whose first byte differs from
/// the position byte can never match there), in table order. This is
/// the walk's per-anchor cost (one match arm plus the group's own
/// `starts_with` compares, never a scan of the whole table), and it is
/// what keeps a grown table from taxing every anchor byte: prose's
/// letters walk only their own head-byte group (the few rows that byte
/// can begin), a `-` (the PEM head, and the common dash of ordinary
/// hyphenated text) walks none.
#[inline]
pub(crate) fn grammars_for_anchor(b: u8) -> &'static [KeyGrammar] {
    let (start, len) = match b {
        b'g' => G_BUCKET,
        b's' => S_BUCKET,
        b'A' => A_BUCKET,
        b'a' => A_LOWER_BUCKET,
        b'f' => F_BUCKET,
        b'w' => W_BUCKET,
        b'c' => C_BUCKET,
        b'x' => X_BUCKET,
        b'y' => Y_BUCKET,
        b'p' => P_BUCKET,
        b'r' => R_BUCKET,
        b'n' => N_BUCKET,
        b'h' => H_BUCKET,
        b'S' => S_UPPER_BUCKET,
        b'_' => UNDERSCORE_BUCKET,
        // Any other byte has no table rows and is not an anchor at all
        // (is_key_anchor filtered it already).
        _ => (0, 0),
    };
    &KEY_GRAMMARS[start..start + len]
}

/// The end offset of the grammar `grammar`'s match at `pos`, or `None`
/// when the head does not sit there or the tail is not the shape.
#[inline]
pub(crate) fn grammar_match_at(bytes: &[u8], pos: usize, grammar: &KeyGrammar) -> Option<usize> {
    if !bytes[pos..].starts_with(grammar.head) {
        return None;
    }
    tail_end(bytes, pos + grammar.head.len(), grammar.tail)
}

/// The first bytes any family head (or the JWT/Slack/PEM marker) can
/// start with: the per-byte dispatch that keeps the walk linear-cheap on
/// prose (one `matches!` per byte; an anchor hit walks only its own
/// head-byte group in [`KEY_GRAMMARS`]). Every table head and all three
/// marker grammars begin with one of these, so nothing is missed by the
/// filter.
#[inline]
fn is_key_anchor(b: u8) -> bool {
    matches!(
        b,
        b'g' | b's'
            | b'a'
            | b'A'
            | b'f'
            | b'w'
            | b'c'
            | b'p'
            | b'r'
            | b'n'
            | b'h'
            | b'S'
            | b'B'
            | b'b'
            | b'x'
            | b'X'
            | b'y'
            | b'-'
            | b'_'
    )
}

/// The JWT family at one position: the HTTP `Bearer` auth-scheme
/// (case-insensitive per RFC 7235) followed by one or more ASCII whitespace
/// bytes (`[ \t\r\n]+`) and `eyJ`, then the segment grammar — three MAXIMAL
/// `[A-Za-z0-9_-]+` runs separated by single dots, the marker having consumed
/// the first segment's `eyJ` head (so the grammar's one-or-more needs at least
/// one more charset char before the first dot: the degenerate
/// `Bearer eyJ.a.b` is a non-match, and a second dot after a segment
/// ends the match attempt — an empty segment never matches). A bare
/// `eyJ` never matches anywhere: the family is MARKER-SCOPED because one
/// consumer's API legitimately carries eyJ-shaped non-secret cursors,
/// and redacting those would destroy the diagnostic this scrubber
/// exists to preserve. Returns the match END on success.
pub(crate) fn jwt_match_at(bytes: &[u8], start: usize) -> Option<usize> {
    const SCHEME: &[u8] = b"Bearer";
    const HEADER: &[u8] = b"eyJ";
    let scheme_end = start.checked_add(SCHEME.len())?;
    let scheme = bytes.get(start..scheme_end)?;
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return None;
    }
    let mut i = scheme_end;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    if i == scheme_end || !bytes[i..].starts_with(HEADER) {
        return None;
    }
    i += HEADER.len();
    for seg in 0..3 {
        let run_start = i;
        while i < bytes.len() && is_key_tail_byte(bytes[i]) {
            if bytes[i] == b'-' && bytes[i..].starts_with(PEM_BEGIN_HEAD) {
                break; // a PEM head is never JWT material (see `tail_run`)
            }
            i += 1;
        }
        if i == run_start {
            return None; // an empty segment: the grammar's `+` is one-or-more
        }
        if seg < 2 {
            if i >= bytes.len() || bytes[i] != b'.' {
                return None; // the single dot into the next segment
            }
            i += 1;
        }
    }
    Some(i)
}

/// Whether one ASCII literal byte matches `c` under CPython's Unicode
/// `re.IGNORECASE`. Besides ASCII case pairs, Python's simple case folding
/// admits exactly four non-ASCII codepoints for ASCII literals: `İ`/`ı` for
/// `i`, `ſ` for `s`, and `K` for `k`.
pub(crate) fn re_ignorecase_byte_matches(needle: u8, c: char) -> bool {
    if c.is_ascii() {
        return needle.eq_ignore_ascii_case(&(c as u8));
    }
    match needle.to_ascii_lowercase() {
        b'i' => matches!(c, '\u{0130}' | '\u{0131}'),
        b's' => c == '\u{017f}',
        b'k' => c == '\u{212a}',
        _ => false,
    }
}

/// CPython-`IGNORECASE` prefix test at `at`, returning the byte end because
/// a non-ASCII fold can be wider than its ASCII literal. `at` may be any
/// byte offset in the caller's scan; non-boundaries simply cannot match.
pub(crate) fn starts_with_re_ci(text: &str, at: usize, needle: &[u8]) -> Option<usize> {
    if !text.is_char_boundary(at) {
        return None;
    }
    let mut end = at;
    for &literal in needle {
        let c = text[end..].chars().next()?;
        if !re_ignorecase_byte_matches(literal, c) {
            return None;
        }
        end += c.len_utf8();
    }
    Some(end)
}

/// CPython-`IGNORECASE` suffix test ending at the character boundary `end`,
/// returning the candidate's byte start. The needles are short, closed rule
/// names, so this reverse walk is bounded exactly like the old byte compare.
pub(crate) fn ends_with_re_ci(text: &str, end: usize, needle: &[u8]) -> Option<usize> {
    debug_assert!(text.is_char_boundary(end));
    let mut start = end;
    for &literal in needle.iter().rev() {
        let (i, c) = text[..start].char_indices().next_back()?;
        if !re_ignorecase_byte_matches(literal, c) {
            return None;
        }
        start = i;
    }
    Some(start)
}

/// The Slack family at one position: case-insensitive `xox`, one of
/// `[abprso]` (case-insensitive), `-`, then one-or-more
/// (digit-run + `-`) sections, then a final alphanumeric run of at
/// least one char (detect-secrets' `xox(?:a|b|p|o|s|r)-(?:\d+-)+[a-z0-9]+`
/// under IGNORECASE, pinned verbatim — Slack's documented `xoxb-`/`xoxp-`
/// prefixes and dash-separated section structure). The final run is
/// maximal and its class consumes digits: a digit run NOT followed by a
/// dash is where the final (secret) section starts, digit-led spellings
/// included (`xoxb-1-23`, the modern bot-token layout's digit-led
/// 32-char secret) — the run is rewound to the final class, not refused.
/// A trailing digit run with NO dash-terminated section before it
/// (`xoxb-123`) is still no match: the grammar needs one full
/// digit-run+dash section first. Single-pass, no backtracking: the
/// scanner never re-opens a consumed section (the pinned refusals
/// `xoxb-1-2-3-`, `xoxb-1-2--3` — the greedy regex would backtrack a
/// trailing dash run into the final class; the scanner's refusal is
/// the pinned contract). The head follows the cited IGNORECASE rule's
/// Unicode simple folds; the digit and final-run classes are ASCII only:
/// Python's `\d` under the cited pattern would also match Unicode
/// digits (`xoxb-١٢٣-…`), which the scanner refuses — the documented
/// scanner/oracle divergence. Returns the matched head's byte length and
/// the match END on success (a Unicode case fold can widen the head).
pub(crate) fn slack_match_at(text: &str, pos: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let head_len = slack_head_len(text, pos)?;
    let head_end = pos + head_len;
    if bytes.get(head_end) != Some(&b'-') {
        return None;
    }
    let mut i = head_end + 1;
    let mut sections = 0;
    loop {
        let digits_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == digits_start {
            break;
        }
        if bytes.get(i) != Some(&b'-') {
            // A digit run not followed by a dash is where the FINAL
            // section starts: the cited grammar's final `[a-z0-9]+`
            // class consumes digits, so the final (secret) section may
            // open with a digit run (`xoxb-1-23`, the modern bot-token
            // layout's digit-led 32-char secret). Rewind the run — the
            // final-run class re-consumes it below — rather than
            // refusing the token: refusing here would miss every token
            // whose final section starts with a digit.
            i = digits_start;
            break;
        }
        i += 1;
        sections += 1;
    }
    if sections == 0 {
        return None;
    }
    let final_start = i;
    while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
        i += 1;
    }
    (i > final_start).then_some((head_len, i))
}

/// The Slack token head's byte length at `pos`: ASCII case-insensitive
/// `xox` plus one `[abprso]` family letter under the cited IGNORECASE
/// rule's simple folds, which also admit `ſ` (U+017F) for `s` and so make
/// a 5-byte head. The dash that must follow the head, and the section
/// grammar after it, belong to [`slack_match_at`]; the head alone is also
/// what `scrub_secrets` keeps verbatim in the token it emits.
pub(crate) fn slack_head_len(text: &str, pos: usize) -> Option<usize> {
    let head_end = starts_with_re_ci(text, pos, b"xox")?;
    let family = text[head_end..].chars().next()?;
    if !matches!(
        family,
        'a' | 'A' | 'b' | 'B' | 'p' | 'P' | 'r' | 'R' | 's' | 'S' | '\u{017f}' | 'o' | 'O'
    ) {
        return None;
    }
    Some(head_end + family.len_utf8() - pos)
}

/// The PEM label word class: `[A-Za-z0-9]`, ASCII only, so the marker
/// parse walks raw bytes.
#[inline]
fn is_pem_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

/// One PEM label production, `<words> PRIVATE KEY-----` (or the PGP
/// spelling `<words> PRIVATE KEY BLOCK-----`), at `words_start` (the
/// first byte after `-----BEGIN ` or `-----END `): zero or more
/// `[A-Za-z0-9]+` words, single-space separated, then the fixed tail, the
/// FIRST position where a word boundary is followed by a tail winning
/// (so `RSA` in `RSA PRIVATE KEY-----` is the words; a doubled space, a
/// non-word byte, or a missing tail fails the marker). The zero-word
/// spelling is RFC 7468 §4's PKCS#8 label (`-----BEGIN PRIVATE KEY-----`,
/// <https://www.rfc-editor.org/rfc/rfc7468#section-4>): the label carries
/// no algorithm words, so the run walk starts at a close, not at a word.
/// The `BLOCK` close is the PGP private-key label's own (`PGP PRIVATE
/// KEY BLOCK`) and still requires at least one word; only the plain
/// close has a zero-word spelling. Both closes share the head ` PRIVATE
/// KEY`, and the byte after that head selects between them, so one fused
/// check answers both at each word end. Returns the words end and the
/// marker end.
pub(crate) fn pem_marker_end(bytes: &[u8], words_start: usize) -> Option<(usize, usize)> {
    // Both closes share the head " PRIVATE KEY"; the byte after it
    // selects which one can follow, so the two never compete at one
    // word end (the bare close needs "-----" there, the PGP label's
    // own " BLOCK-----"), and the fused check prices the common
    // non-PEM word end where the bare close alone used to: a mismatch
    // inside the shared head, one compare deep for prose-shaped text.
    // A word end that fails the head (the "FOO BAR-----" shape) fails
    // both closes exactly as the two separate starts_with checks did.
    const HEAD: &[u8] = b" PRIVATE KEY";
    const DASHES: &[u8] = b"-----";
    const BLOCK: &[u8] = b" BLOCK-----";
    // The zero-word close at `words_start` itself: the RFC 7468 PKCS#8
    // label, whose head has no separating space because there is no word
    // to separate it from. Only the plain close is valid here: `PRIVATE
    // KEY BLOCK` belongs to the PGP label and still requires its `PGP`
    // (or another algorithm) word below.
    const PKCS8: &[u8] = b"PRIVATE KEY-----";
    if bytes[words_start..].starts_with(PKCS8) {
        return Some((words_start, words_start + PKCS8.len()));
    }
    let mut p = words_start;
    loop {
        let w = p;
        while p < bytes.len() && is_pem_word_byte(bytes[p]) {
            p += 1;
        }
        if w == p {
            return None; // an empty word: the label ran out or doubled its space
        }
        if let Some(end) = pem_close_end(bytes, p, HEAD, DASHES, BLOCK) {
            return Some((p, end));
        }
        if p >= bytes.len() || bytes[p] != b' ' {
            return None;
        }
        p += 1;
    }
}

/// The close tail at `at`: `head` immediately followed by the plain
/// dashes or by `BLOCK-----`. Returns the marker end (one past the
/// tail) when either holds.
#[inline]
fn pem_close_end(
    bytes: &[u8],
    at: usize,
    head: &[u8],
    dashes: &[u8],
    block: &[u8],
) -> Option<usize> {
    if !bytes[at..].starts_with(head) {
        return None;
    }
    let q = at + head.len();
    if bytes[q..].starts_with(dashes) {
        return Some(q + dashes.len());
    }
    if bytes[q..].starts_with(block) {
        return Some(q + block.len());
    }
    None
}

/// The PEM family at one position, over a hoisted END-literal index:
/// `-----BEGIN ` + algorithm words + ` PRIVATE KEY-----`, then any bytes
/// including newlines (the key body), then `-----END ` with the SAME
/// words and ` PRIVATE KEY-----`. Both markers required — an unterminated
/// BEGIN
/// is a documented non-match — and the first `-----END ` at or past the
/// body start whose words parse AND equal the BEGIN's terminates the
/// block (an unparseable or mismatched END is skipped, a later matching
/// one still terminates). The whole block is the match; the token prefix
/// is the constant `PEM` (never input material, so the report's offset
/// map collapses the whole token to the replaced span's end). Returns
/// the match END on success.
///
/// `truncate_through_eof` is the `pem_key_truncated` lane: when the BEGIN
/// header parses and NO matching END exists, the match runs through the
/// end of the text instead of refusing — a truncated key dump never
/// leaves raw key bytes behind. The lane is a SUPERSET of the plain one
/// (a complete block keeps its normal span either way), so selecting both
/// runs this one fused scan.
/// `index` is the pass's one `-----END ` sweep (see `pem_end_index`),
/// built lazily here on the first VALID header (headers are rare;
/// dashes are not — an eager sweep would tax every dash-bearing
/// input). Each BEGIN then pays one hash probe on its words and walks
/// that words' cursor forward — bucket membership IS words equality, so
/// the first candidate at or past the body start is the match by
/// construction, and ENDs belonging to earlier blocks (before the body
/// start) are passed once and never revisited. A pass costs O(ENDs) to
/// build plus O(ENDs) over all of its BEGINs, so a same-label flood (n
/// unmatched ENDs, then n complete blocks) stays linear instead of
/// paying a search per BEGIN; a flood of distinct BEGIN words against
/// mismatched ENDs — the shape the old per-words failure memo degraded
/// super-linearly on (~2.87 exponent measured) — is a probe that
/// misses. The one canonical spelling, the secret-token scanner's
/// `pem_key` grammar reuses it verbatim (the keys rule's own marker
/// machinery, shared not duplicated).
pub(crate) fn pem_match_at(
    bytes: &[u8],
    start: usize,
    index: &mut Option<PemEndIndex>,
    truncate_through_eof: bool,
) -> Option<usize> {
    if !bytes[start..].starts_with(PEM_BEGIN_HEAD) {
        return None;
    }
    let (words_end, body_start) = pem_marker_end(bytes, start + PEM_BEGIN_HEAD.len())?;
    let words = &bytes[start + PEM_BEGIN_HEAD.len()..words_end];
    let ends = index.get_or_insert_with(|| pem_end_index(bytes));
    match ends.first_at_or_after(words, body_start) {
        Some(end) => Some(end),
        None if truncate_through_eof => Some(bytes.len()),
        None => None,
    }
}

/// One parsed-END label's candidates — `(candidate, marker_end)` pairs in
/// increasing candidate order, one left-to-right sweep filling them —
/// plus the cursor the scan walks them with.
#[derive(Default)]
struct PemEnds {
    pairs: Vec<(usize, usize)>,
    /// The candidate the next lookup starts from. BEGIN body starts
    /// arrive in NONdecreasing order in both passes (the scan resumes at
    /// each match's end), so the cursor only ever advances and every
    /// candidate is compared once per pass — the amortization that keeps
    /// a same-label flood linear. A caller that asked out of order would
    /// still get the leftmost answer, never a later one: see
    /// [`PemEnds::first_at_or_after`]'s rewind.
    cursor: usize,
}

/// The END-literal index: parsed END words → that words' candidates.
/// Byte-vec keys are sound — the word class is ASCII-only
/// (`is_pem_word_byte`), so the raw marker bytes hash as themselves.
pub(crate) struct PemEndIndex {
    buckets: HashMap<Vec<u8>, PemEnds>,
}

impl PemEndIndex {
    /// The marker end of the first candidate for `words` at or past
    /// `body_start`.
    fn first_at_or_after(&mut self, words: &[u8], body_start: usize) -> Option<usize> {
        let bucket = self.buckets.get_mut(words)?;
        if bucket.cursor > 0 && bucket.pairs[bucket.cursor - 1].0 >= body_start {
            // The cursor is already past the answer: a query whose body
            // start moved BACKWARD (no in-tree caller — both scans are
            // left-to-right). Rewind by binary search so the answer is
            // still the leftmost candidate; a later one could skip the
            // very END that closes this block.
            bucket.cursor = bucket.pairs.partition_point(|&(cand, _)| cand < body_start);
        } else {
            while bucket.cursor < bucket.pairs.len() && bucket.pairs[bucket.cursor].0 < body_start {
                bucket.cursor += 1;
            }
        }
        bucket.pairs.get(bucket.cursor).map(|&(_, end)| end)
    }
}

/// The pass's one `-----END ` sweep, bucketed by parsed words: every
/// position where the END literal opens AND the marker after it parses,
/// as `(candidate, marker_end)` pairs keyed by the END's own words,
/// each bucket in increasing candidate order (one left-to-right sweep
/// fills them). Built lazily on the first valid PEM header (headers are
/// rare; dashes are not — an eager sweep would tax every dash-bearing
/// input), then shared by every BEGIN in the pass: a BEGIN pays one
/// hash probe plus a cursor step, never a re-scan of the suffix. A
/// candidate whose words do not parse is dropped at build time —
/// BEGIN-independently, it can never match any BEGIN.
pub(crate) fn pem_end_index(bytes: &[u8]) -> PemEndIndex {
    const END_HEAD: &[u8] = b"-----END ";
    let mut ends = PemEndIndex {
        buckets: HashMap::new(),
    };
    let mut q = 0;
    while q < bytes.len() {
        let Some(rel) = memchr(b'-', &bytes[q..]) else {
            break;
        };
        let cand = q + rel;
        q = cand + 1; // one-char steps: overlapping markers stay exact
        if bytes[cand..].starts_with(END_HEAD)
            && let Some((words_end, end)) = pem_marker_end(bytes, cand + END_HEAD.len())
        {
            let bucket = ends
                .buckets
                .entry(bytes[cand + END_HEAD.len()..words_end].to_vec())
                .or_default();
            // The invariant the cursor leans on: one left-to-right
            // sweep fills every bucket in increasing candidate order
            // (debug-only: free in release).
            debug_assert!(
                bucket
                    .pairs
                    .last()
                    .is_none_or(|&(last_cand, _)| last_cand < cand),
                "END bucket out of candidate order"
            );
            bucket.pairs.push((cand, end));
        }
    }
    ends
}

/// Whether `pos` opens the PEM BEGIN marker head (`-----BEGIN `) — the
/// boundary rule's carve-out. `-` is a key-tail byte, and PEM is the only
/// family anchoring on one, so a head glued to preceding key material
/// reads as mid-token and never scans on its own: a preceding block's
/// `-----END …-----` close is a dash run of key-tail material (the
/// cert-then-key bundle with the newline squeezed out), a shared close
/// puts the previous label's last word directly before the head, and a
/// vendor token's tail sits there just as easily. All three are one
/// class: a `-----BEGIN ` literal is a CLEAN boundary, the same
/// formatting-material reasoning as `escape_ends_before`, one byte class
/// over.
///
/// The glue byte's CLASS is deliberately not consulted — any key-tail
/// byte carves, not only a PEM word byte. A token tail ending in `_`,
/// `+`, `/`, `=` or `.` puts exactly that byte before the head, and
/// asking for a word byte there resurrected the leak this carve exists
/// to close (`github_pat_…=-----BEGIN …`: the header is right there and
/// the body verbatim). What the carve opens, the block grammar closes:
/// `pem_match_at` still requires both valid markers with equal words, so
/// the only input this redacts past the plain word-boundary rule is a
/// complete, self-validating private-key block glued to preceding
/// material.
///
/// Still mid-token (pinned): any run too short to spell the head at all —
/// no `-----BEGIN ` literal exists to carve. Only the head is carved:
/// the END half never anchors the walk (`pem_end_index` sweeps every
/// dash boundary-rule-free). And no non-PEM tail may consume a head —
/// see [`PEM_BEGIN_HEAD`]: without that cut the run swallows the head and
/// this carve never gets a position to fire at.
#[inline]
pub(crate) fn pem_begin_head_at(bytes: &[u8], pos: usize) -> bool {
    bytes[pos..].starts_with(PEM_BEGIN_HEAD)
}

/// Classification of the left boundary immediately before `pos` for the
/// key and secret scanners.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum KeyLeftBoundary {
    /// Start of input, non-tail byte, complete escape, ANSI CSI, or PEM BEGIN head.
    Clean,
    /// Literal ASCII `'-'` (not ending an escape/CSI or opening PEM): allowed only
    /// for grammars with `allows_hyphen_left == true` (and Slack).
    Hyphen,
    /// Word byte (`[A-Za-z0-9_]`) without escape/CSI/PEM carve-out: blocked for all.
    Blocked,
}

impl KeyLeftBoundary {
    /// Whether a [`KEY_GRAMMARS`] row may match at this boundary — the one
    /// table-grammar gate both scanner loops (`keys_pass` and
    /// `secret_impl::scan_secrets`) share: `Clean` admits every row,
    /// `Hyphen` only the rows whose head is an unambiguous vendor prefix,
    /// and `Blocked` none.
    ///
    /// Total on purpose even though both loops short-circuit `Blocked`
    /// before iterating, so any future caller (or a direct unit test) gets
    /// the complete contract. Non-table arms keep their own boundary
    /// rules: `jwt_match_at`, `pem_match_at` and the opt-in bare-40-hex
    /// class stay `Clean`-only, and Slack inherits only the earlier
    /// `Blocked` short-circuit.
    #[inline]
    pub(crate) fn permits_table_grammar(self, grammar: &KeyGrammar) -> bool {
        match self {
            KeyLeftBoundary::Clean => true,
            KeyLeftBoundary::Hyphen => grammar.allows_hyphen_left,
            KeyLeftBoundary::Blocked => false,
        }
    }
}

/// Classify the left boundary at `pos` for both `pii_impl::keys_pass`
/// and `secret_impl::scan_secrets`.
///
/// Keeping `b'-'` inside [`TAIL_CLASS`] preserves maximal tails and JWT
/// base64url segments while allowing unambiguous vendor prefixes (and Slack)
/// to match immediately after a literal hyphen. Short 1–3 lowercase hyphenated
/// heads (`sk-`, `xai-`, `ak-`, `wk-`, `fw-`, `cn-`, `wd-`, `w-`, `wa-`),
/// `Bearer` JWTs, and bare 40-hex legacy tokens still require
/// [`KeyLeftBoundary::Clean`].
#[inline]
pub(crate) fn key_left_boundary(bytes: &[u8], pos: usize) -> KeyLeftBoundary {
    if pos == 0 {
        return KeyLeftBoundary::Clean;
    }
    let prev = bytes[pos - 1];
    if !is_key_tail_byte(prev)
        || escape_ends_before(bytes, pos)
        || ansi_csi_ends_before(bytes, pos)
        || pem_begin_head_at(bytes, pos)
    {
        KeyLeftBoundary::Clean
    } else if prev == b'-' {
        KeyLeftBoundary::Hyphen
    } else {
        KeyLeftBoundary::Blocked
    }
}

/// The report's span kind: the contact rule that fired, or the key
/// family that did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpanKind {
    Email,
    Phone,
    Key(KeyFamily),
    Structured(StructuredRule),
}

impl SpanKind {
    /// The report's `type` field: the static rule or family span name.
    /// A `&'static str` so the Python binding carries names without an owned
    /// `String` allocation per span.
    pub const fn report_name(&self) -> &'static str {
        match self {
            SpanKind::Email => "contact_email",
            SpanKind::Phone => "contact_phone",
            SpanKind::Key(family) => family.report_name(),
            SpanKind::Structured(rule) => rule.name(),
        }
    }
}

/// One substitution a pass can record, in the pass's OWN input
/// coordinates: the replaced span, the token emitted, and the token's
/// verbatim head — the token's `[0..verbatim_len)` maps affinely to
/// `[verbatim_src..verbatim_src + verbatim_len)` (the bytes the token
/// kept: a key's family prefix, a `+`-led phone token's dialling
/// prefix, an email token's `@domain`), while the `~` + digest half has
/// no preimage and collapses to the replaced span's end. Tokens that keep
/// nothing (PEM, and a domestic phone token whose head digits are the area
/// code) carry `verbatim_len` 0; a later match can land inside a verbatim
/// head (an email domain can spell a phone number or structured
/// identifier), which is why that half needs affine mapping rather than
/// collapsing to the source end. The internal pipeline records the same
/// provenance as `RecordedEdit` with the token length instead of a second
/// token copy; this exported shape stays unchanged for Rust API
/// compatibility.
pub struct PassEdit {
    pub start: usize,
    pub end: usize,
    pub token: String,
    pub verbatim_src: usize,
    pub verbatim_len: usize,
}

/// A recorded pass's substitutions (in pass-input coordinates) with their
/// kinds, plus (keys pass only) the per-family SKIPPED counts
/// (detected-but-unselected matches, in `ALL` order; zeros elsewhere).
/// Exported for Rust API compatibility; the internal pipeline uses
/// `PassRecord`.
#[derive(Default)]
pub struct PassRec {
    pub edits: Vec<PassEdit>,
    pub kinds: Vec<SpanKind>,
    pub skipped: [usize; KEY_FAMILY_COUNT],
}

/// The keys pass core: every leftmost match of a family grammar over
/// `text`, `mask`-selected. A match whose family is selected becomes
/// its token (recorded into `rec` when present); a match whose family
/// is NOT selected is DETECTED but not redacted — the span is spent
/// whole and preserved verbatim (counted in `rec.skipped`, never
/// re-scanned inside: the preserved span stays whole, the "we preserved
/// a JWT, log it separately" semantic) — and a family whose grammar
/// fails (too-short tail) falls through to the shorter heads the left
/// boundary permits (a `Hyphen` boundary drops every head that does not
/// admit one). `Cow::Borrowed` when nothing matched (selected or not: a
/// skipped span still passes its bytes through untouched).
fn keys_pass<'a>(
    text: &'a str,
    mask: u32,
    render: TokenRender<'_>,
    rec: Option<&mut PassRecord>,
    mut allow: Option<&mut dyn FnMut(usize, usize) -> bool>,
) -> Cow<'a, str> {
    let bytes = text.as_bytes();
    let mut pos = 0;
    let mut emitter = PassEmitter::new(rec, render);
    let mut pem_ends: Option<PemEndIndex> = None;
    while pos < bytes.len() {
        let b = bytes[pos];
        if !is_key_anchor(b) {
            pos += 1;
            continue;
        }
        // The shared boundary gate, ahead of the grammar tries:
        // - `Clean` (start of input, non-tail byte, complete escape, ANSI CSI,
        //   or PEM BEGIN head): every grammar may fire.
        // - `Hyphen` (literal `'-'` without escape/CSI/PEM carve-out): only
        //   unambiguous vendor prefixes (`allows_hyphen_left`) and Slack may
        //   fire; short lowercase hyphenated heads and `Bearer` JWTs stay out.
        // - `Blocked` (`[A-Za-z0-9_]` without carve-out): mid-token for all.
        // Linearity holds even with `Hyphen`: failed `KeyTail::Run` walks are
        // strictly shorter than `min` (O(1)), a `KeyTail::GuardedRun` makes at
        // most two linear walks over its maximal run (the run walk plus the
        // guard pass over an in-band candidate) and only from a run start
        // (positions inside the run are `Blocked`, and a `Hyphen` boundary
        // skips its hyphen-denied head; an escape/CSI carve-out implies a
        // non-tail byte, so it opens a fresh run), `KeyTail::Split` bounds its
        // first segment to `first_width + 1` bytes (O(1)), `slack_match_at`
        // only skips digit-dash runs disjoint from any later `xox?` head, and
        // `jwt_match_at` stays `Clean`-only.
        let boundary = key_left_boundary(bytes, pos);
        if boundary == KeyLeftBoundary::Blocked {
            pos += 1;
            continue;
        }
        // (family, verbatim prefix length in the token, match end). The
        // verbatim length is the matched head's own length for the
        // table/JWT/Slack families (the token keeps the head verbatim) and
        // 0 for PEM (the token's `PEM` is a constant).
        let mut hit: Option<(KeyFamily, usize, usize)> = None;
        for grammar in grammars_for_anchor(b) {
            if !boundary.permits_table_grammar(grammar) {
                continue;
            }
            if let Some(end) = grammar_match_at(bytes, pos, grammar) {
                hit = Some((grammar.family, grammar.head.len(), end));
                break;
            }
            // A too-short tail falls through to the shorter heads this
            // boundary permits.
        }
        if hit.is_none() && boundary == KeyLeftBoundary::Clean && matches!(b, b'B' | b'b') {
            hit = jwt_match_at(bytes, pos).map(|end| (KeyFamily::Jwt, b"Bearer".len(), end));
        }
        if hit.is_none() && matches!(b, b'x' | b'X') {
            hit =
                slack_match_at(text, pos).map(|(head_len, end)| (KeyFamily::Slack, head_len, end));
        }
        if hit.is_none() && boundary == KeyLeftBoundary::Clean && b == b'-' {
            hit =
                pem_match_at(bytes, pos, &mut pem_ends, false).map(|end| (KeyFamily::Pem, 0, end));
        }
        let Some((family, verbatim_len, end)) = hit else {
            pos += 1;
            continue;
        };
        if mask & family.bit() == 0 {
            emitter.skip_key(family);
            pos = end; // spent whole, preserved verbatim
            continue;
        }
        if allow.as_deref_mut().is_some_and(|allow| allow(pos, end)) {
            // Do not spend an exempt candidate's span: a nested candidate is
            // judged on its own text. Every key match starts with ASCII, so
            // this advances on a character boundary.
            pos += 1;
            continue;
        }
        let matched = &text[pos..end];
        let head = if family == KeyFamily::Pem {
            "PEM"
        } else {
            &text[pos..pos + verbatim_len]
        };
        emitter.emit(
            text,
            TokenEmission {
                start: pos,
                end,
                head,
                matched,
                verbatim_src: pos,
                verbatim_len,
                kind: SpanKind::Key(family),
            },
        );
        pos = end;
    }
    emitter.finish(text)
}

// --- The structured rules: checksum- or structurally-validated
// identifiers (opt-in) -------------------------------------------------
//
// `contact_email`/`contact_phone` are shape grammars: a phone number is a
// digit run in a NANP spelling, and the rule is deliberately recall-biased.
// Payment cards, national identity numbers, bank accounts and network
// addresses cannot be told apart from order numbers and build versions by
// shape alone, so these four rules are OPT-IN and every one of them
// validates a checksum or a registry constraint before it fires. They are
// also the rules most likely to be wrong in the expensive direction (a
// visa card number that reaches telemetry), so each failure of validation
// leaves the candidate in clear rather than redacting half of it: the
// grammars are anchored at clean boundaries and validated whole.

/// One opt-in structured rule. The discriminant is the selection-mask bit
/// (`StructuredRules`), the name is the report's span `type` and the
/// `rules=` spelling, and the token prefix is the non-secret label that
/// tells the operator WHAT was redacted (`cc`/`ssn`/`iban`/`ipv4` — the
/// digest alone would make a 16-digit card and a 16-digit build id
/// indistinguishable).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StructuredRule {
    Iban,
    CreditCard,
    UsSsn,
    Ipv4,
}

impl StructuredRule {
    /// Every rule in the canonical PRECEDENCE order — `iban`, then
    /// `credit_card`, `us_ssn`, `ipv4` — which is also the order the
    /// `PII_RULES_STRUCTURED` preset and the pass try them at a shared
    /// start position.
    pub const ALL: [StructuredRule; 4] = [
        StructuredRule::Iban,
        StructuredRule::CreditCard,
        StructuredRule::UsSsn,
        StructuredRule::Ipv4,
    ];

    /// The `rules=`/report name: the closed set's spelling.
    pub const fn name(&self) -> &'static str {
        match self {
            StructuredRule::Iban => "iban",
            StructuredRule::CreditCard => "credit_card",
            StructuredRule::UsSsn => "us_ssn",
            StructuredRule::Ipv4 => "ipv4",
        }
    }

    /// The token's non-secret head: `iban~<12hex>` and kin.
    pub const fn token_prefix(&self) -> &'static str {
        match self {
            StructuredRule::Iban => "iban",
            StructuredRule::CreditCard => "cc",
            StructuredRule::UsSsn => "ssn",
            StructuredRule::Ipv4 => "ipv4",
        }
    }

    /// The selection-mask bit for this rule.
    pub(crate) const fn bit(&self) -> u8 {
        1u8 << (*self as u8)
    }
}

/// The number of structured rules: the per-rule count arrays' width
/// (`StructuredRule::ALL` order).
pub const STRUCTURED_RULE_COUNT: usize = StructuredRule::ALL.len();

/// Which structured rules a call applies: a private bit set over
/// [`StructuredRule::ALL`] (no public bit arithmetic — the binding walks
/// `rules=` names into it). The default `rules=None` selection is
/// [`StructuredRules::NONE`]: these rules are opt-in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StructuredRules(u8);

impl StructuredRules {
    /// No structured rule: the `rules=None` default.
    pub const NONE: Self = Self(0);
    /// Every structured rule (`PII_RULES_STRUCTURED` / `PII_RULES_ALL`).
    pub const ALL: Self = Self((1u8 << STRUCTURED_RULE_COUNT) - 1);

    /// The selection with `rule` added.
    pub const fn with(self, rule: StructuredRule) -> Self {
        Self(self.0 | rule.bit())
    }

    /// Whether `rule` is selected.
    pub const fn contains(self, rule: StructuredRule) -> bool {
        self.0 & rule.bit() != 0
    }

    /// Whether no rule is selected (the pass is the identity).
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The selection one [`StructuredRule::name`] names.
    pub fn from_name(name: &str) -> Option<Self> {
        StructuredRule::ALL
            .into_iter()
            .find(|rule| rule.name() == name)
            .map(|rule| Self::NONE.with(rule))
    }
}

/// The ISO 13616 IBAN prefix/length table: each country code with the
/// total IBAN length (country code + check digits + BBAN) the registry
/// assigns it. Sorted by code for the scanner's binary search, and pinned
/// entry-by-entry by `the_iban_table_is_sorted_unique_and_plausible`.
///
/// The 89 registry rows are the SWIFT IBAN registry's lengths (registry
/// v101: `AD 24`, `DE 22`, `NO 15`, …), verified entry-for-entry against
/// python-stdnum's `iban.dat` transcription of that registry with zero
/// mismatches, and further cross-checked by the 55 published example
/// IBANs in `iban_mod97_accepts_the_published_examples` — an example only
/// validates when BOTH its length here and its MOD-97 are right.
///
/// The table also carries the 22 prefixes in national use OUTSIDE that
/// registry (AO, BF, BJ, CF, CG, CI, CM, CV, DZ, GA, GQ, GW, IR, KM, MA,
/// MG, ML, MZ, NE, SN, TD, TG): omitting a prefix here is a MISSED
/// REDACTION for that country,
/// so the table is recall-biased the same way the vendor grammars are,
/// and `iban_mod97` still has to pass for the candidate to fire.
const IBAN_LENGTHS: [(&str, u8); 111] = [
    ("AD", 24),
    ("AE", 23),
    ("AL", 28),
    ("AO", 25),
    ("AT", 20),
    ("AZ", 28),
    ("BA", 20),
    ("BE", 16),
    ("BF", 28),
    ("BG", 22),
    ("BH", 22),
    ("BI", 27),
    ("BJ", 28),
    ("BR", 29),
    ("BY", 28),
    ("CF", 27),
    ("CG", 27),
    ("CH", 21),
    ("CI", 28),
    ("CM", 27),
    ("CR", 22),
    ("CV", 25),
    ("CY", 28),
    ("CZ", 24),
    ("DE", 22),
    ("DJ", 27),
    ("DK", 18),
    ("DO", 28),
    ("DZ", 26),
    ("EE", 20),
    ("EG", 29),
    ("ES", 24),
    ("FI", 18),
    ("FK", 18),
    ("FO", 18),
    ("FR", 27),
    ("GA", 27),
    ("GB", 22),
    ("GE", 22),
    ("GI", 23),
    ("GL", 18),
    ("GQ", 27),
    ("GR", 27),
    ("GT", 28),
    ("GW", 25),
    ("HN", 28),
    ("HR", 21),
    ("HU", 28),
    ("IE", 22),
    ("IL", 23),
    ("IQ", 23),
    ("IR", 26),
    ("IS", 26),
    ("IT", 27),
    ("JO", 30),
    ("KM", 27),
    ("KW", 30),
    ("KZ", 20),
    ("LB", 28),
    ("LC", 32),
    ("LI", 21),
    ("LT", 20),
    ("LU", 20),
    ("LV", 21),
    ("LY", 25),
    ("MA", 28),
    ("MC", 27),
    ("MD", 24),
    ("ME", 22),
    ("MG", 27),
    ("MK", 19),
    ("ML", 28),
    ("MN", 20),
    ("MR", 27),
    ("MT", 31),
    ("MU", 30),
    ("MZ", 25),
    ("NE", 28),
    ("NI", 28),
    ("NL", 18),
    ("NO", 15),
    ("OM", 23),
    ("PK", 24),
    ("PL", 28),
    ("PS", 29),
    ("PT", 25),
    ("QA", 29),
    ("RO", 24),
    ("RS", 22),
    ("RU", 33),
    ("SA", 24),
    ("SC", 31),
    ("SD", 18),
    ("SE", 24),
    ("SI", 19),
    ("SK", 24),
    ("SM", 27),
    ("SN", 28),
    ("SO", 23),
    ("ST", 25),
    ("SV", 28),
    ("TD", 27),
    ("TG", 28),
    ("TL", 23),
    ("TN", 24),
    ("TR", 26),
    ("UA", 29),
    ("VA", 22),
    ("VG", 24),
    ("XK", 20),
    ("YE", 30),
];

/// The registered total length for a two-letter IBAN country code.
fn iban_country_length(code: &[u8]) -> Option<u8> {
    IBAN_LENGTHS
        .binary_search_by(|(c, _)| c.as_bytes().cmp(code))
        .ok()
        .map(|i| IBAN_LENGTHS[i].1)
}

/// ISO/IEC 7812 Luhn: is `candidate` a Luhn-valid number? The candidate
/// spells ASCII digits with OPTIONAL single ASCII space/hyphen separators
/// (`4111-1111-1111-1111`), which is how a card is printed; every other
/// byte (a second separator in a row, a leading or trailing separator, a
/// non-ASCII digit) makes it not a number at all, so a caller validating
/// an arbitrary candidate fails closed.
///
/// The checksum only: how many digits a caller requires is its grammar's
/// business (the `credit_card` rule wants 13..=19), which is what lets
/// `CompiledRedactor`'s `luhn` validator reuse this over its own spans.
/// Pure integer arithmetic, one pass to read the digits and one to fold
/// them — the `luhn_digits` helper.
pub fn luhn(candidate: &str) -> bool {
    let mut digits = [0u8; 32];
    let mut count = 0;
    let mut after_separator = true; // a leading separator is not a number
    for b in candidate.bytes() {
        match b {
            b'0'..=b'9' => {
                let Some(slot) = digits.get_mut(count) else {
                    return false; // longer than any number this validates
                };
                *slot = b - b'0';
                count += 1;
                after_separator = false;
            }
            b' ' | b'-' => {
                if after_separator {
                    return false; // doubled, leading or separating-nothing
                }
                after_separator = true;
            }
            _ => return false,
        }
    }
    if count < 2 || after_separator {
        return false;
    }
    luhn_digits(digits.get(..count).unwrap_or(&digits))
}

/// The Luhn fold over already-validated decimal digits: double every
/// second digit from the right, subtract 9 from the doubled values that
/// overflow a digit, and require the total to end in zero.
fn luhn_digits(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = u32::from(d);
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// ISO 13616 IBAN validation: the `[A-Z]{2}\d{2}` country/check head, the
/// country's registered total length, single-space grouping only, and the
/// MOD-97 check over the rotated spelling (the four head characters moved
/// to the tail and every letter expanded to its two-digit base-36 value)
/// equal to 1. Lowercase is refused: an IBAN is uppercase by definition,
/// and accepting lowercase would make the country/length table guess.
///
/// MOD-97 is computed INCREMENTALLY — one running remainder below 97,
/// multiplied by 10 per digit or 100 per letter — so no bigint is needed
/// and the cost is linear in the candidate.
pub fn iban_mod97(candidate: &str) -> bool {
    let mut chars = [0u8; 34];
    let mut count = 0;
    let mut after_space = true; // a leading space is not an IBAN
    for b in candidate.bytes() {
        match b {
            b'A'..=b'Z' | b'0'..=b'9' => {
                let Some(slot) = chars.get_mut(count) else {
                    return false; // longer than the IBAN maximum
                };
                *slot = b;
                count += 1;
                after_space = false;
            }
            b' ' => {
                if after_space || count < 4 {
                    return false; // doubled, leading, or inside the country/check head
                }
                after_space = true;
            }
            _ => return false,
        }
    }
    if after_space || count < 15 {
        return false;
    }
    let head = chars.get(..count).unwrap_or(&chars);
    if !(head[0].is_ascii_uppercase() && head[1].is_ascii_uppercase()) {
        return false;
    }
    if !(head[2].is_ascii_digit() && head[3].is_ascii_digit()) {
        return false;
    }
    let code = &head[..2];
    match iban_country_length(code) {
        Some(len) if usize::from(len) == count => {}
        _ => return false,
    }
    let mut remainder = 0u32;
    for &b in head[4..].iter().chain(head[..4].iter()) {
        if b.is_ascii_digit() {
            remainder = (remainder * 10 + u32::from(b - b'0')) % 97;
        } else {
            remainder = (remainder * 100 + u32::from(b - b'A') + 10) % 97;
        }
    }
    remainder == 1
}

/// Strict dotted-quad IPv4: exactly four decimal octets of one to three
/// ASCII digits with no leading `+`/`-`/spaces, each in `0..=255`.
/// Leading zeros are accepted (`010` is the decimal 10) because the shape
/// is unambiguous once the value is checked; anything else — three
/// octets, a fifth, `256`, a non-ASCII digit — is not an address.
pub fn ipv4(candidate: &str) -> bool {
    let mut octets = 0u32;
    let mut value = 0u32;
    let mut digits = 0u32;
    for b in candidate.bytes() {
        match b {
            b'0'..=b'9' => {
                digits += 1;
                if digits > 3 {
                    return false;
                }
                value = value * 10 + u32::from(b - b'0');
            }
            b'.' => {
                if digits == 0 || octets == 3 || value > 255 {
                    return false;
                }
                octets += 1;
                value = 0;
                digits = 0;
            }
            _ => return false,
        }
    }
    digits > 0 && octets == 3 && value <= 255
}

/// US Social Security Number structural validation: the dashed
/// `AAA-GG-SSSS` spelling only (the SSA's own form; the undashed run is
/// an ordinary nine-digit number and is deliberately not a match), with
/// the SSA's assignment rules — area `001..=899` excluding `666` (never
/// issued), group `01..=99`, serial `0001..=9999` — so the paper-format
/// placeholders (`000-00-0000`, `666-…`, `9xx-…`) never fire.
pub fn us_ssn(candidate: &str) -> bool {
    let b = candidate.as_bytes();
    if b.len() != 11 || b[3] != b'-' || b[6] != b'-' {
        return false;
    }
    let mut n = [0u32; 9];
    let mut k = 0;
    for (i, &c) in b.iter().enumerate() {
        if i == 3 || i == 6 {
            continue;
        }
        if !c.is_ascii_digit() {
            return false;
        }
        n[k] = u32::from(c - b'0');
        k += 1;
    }
    let area = n[0] * 100 + n[1] * 10 + n[2];
    let group = n[3] * 10 + n[4];
    let serial = n[5] * 1000 + n[6] * 100 + n[7] * 10 + n[8];
    (1..=899).contains(&area) && area != 666 && group != 0 && serial != 0
}

/// The IBAN candidate at `start`: the country/length gate first (so the
/// tail walk is bounded by the registry length, never by the text), then
/// the alnum/single-space run, then `iban_mod97`. A glued alnum byte on
/// either side is a mid-token fragment and never fires.
///
/// When `may_hold_uuid` is true, the scan refuses to bridge a space into a
/// bounded canonical UUID so a preceding prefix never swallows the UUID's
/// leading hex group.
fn iban_match_at(text: &str, bytes: &[u8], start: usize, may_hold_uuid: bool) -> Option<usize> {
    if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    let head = bytes.get(start..start + 4)?;
    if !(head[0].is_ascii_uppercase() && head[1].is_ascii_uppercase()) {
        return None;
    }
    if !(head[2].is_ascii_digit() && head[3].is_ascii_digit()) {
        return None;
    }
    let want = usize::from(iban_country_length(&head[..2])?);
    let mut i = start;
    let mut count = 0;
    let mut after_space = true;
    while i < bytes.len() && count < want {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() {
            count += 1;
            i += 1;
            after_space = false;
        } else if b == b' ' && !after_space {
            if may_hold_uuid && canonical_uuid_end_at(text, i + 1).is_some() {
                return None;
            }
            i += 1;
            after_space = true;
        } else {
            return None;
        }
    }
    if count != want || after_space {
        return None;
    }
    if bytes.get(i).is_some_and(u8::is_ascii_alphanumeric) {
        return None; // a longer alnum run: not this country's length
    }
    let candidate = text.get(start..i)?;
    iban_mod97(candidate).then_some(i)
}

/// The `credit_card` candidate at `start`: a `13..=19`-digit run spelled
/// with single optional space/hyphen separators, bounded immediately on
/// both edges by a non-ASCII-alphanumeric byte, and Luhn-valid. That
/// immediate edge check matches `iban_match_at` and `canonical_uuid_end_at`
/// (whereas `us_ssn_match_at` checks digit/`-` and `ipv4_match_at` checks
/// digit/`.` on entry and digits only at the end), so single-token
/// embedded runs like commit SHAs
/// (`0f9a4111111111111111b2`) or directly letter-glued numbers
/// (`VISA4111111111111111`) stay untouched, while `_`, `-`, spaces, and
/// non-ASCII bytes remain clean boundaries — delimiter-separated groups
/// (`Order A123 4111 1111 1111 1111`, `deadbeef-4111-1111-1111-1111-cafe`,
/// or a 13–19 digit Luhn-valid suffix after a space/hyphen in
/// `VISA4102 3782 822463 10005`) still redact their cleanly bounded
/// group(s). Candidates are evaluated per clean group end with the longest
/// cleanly bounded, non-exempt candidate winning, so the redaction boundary always
/// falls between printed groups and never inside one: a card followed by
/// another number (`4111 1111 1111 1111 2025`) still redacts, and a longer
/// letter-glued 19-digit number (`4111 1111 1111 1111 003a`) redacts its
/// cleanly bounded prefix and leaves the trailing glued group verbatim.
///
/// When `may_hold_uuid` is true, the scan stops before a separator that
/// opens a bounded canonical UUID so a card (or shorter digit run) placed
/// beside a UUID never swallows the UUID's leading decimal digits.
fn credit_card_match_at(
    text: &str,
    bytes: &[u8],
    start: usize,
    may_hold_uuid: bool,
    allow: &mut Option<&mut dyn FnMut(usize, usize) -> bool>,
) -> Option<usize> {
    if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    let mut i = start;
    let mut digits = 0;
    let mut best = None;
    while i < bytes.len() && digits < 19 {
        let b = bytes[i];
        if b.is_ascii_digit() {
            digits += 1;
            i += 1;
            let group_end = bytes.get(i).is_none_or(|n| !n.is_ascii_alphanumeric());
            if group_end
                && digits >= 13
                && luhn(text.get(start..i)?)
                && !candidate_is_exempt(allow, start, i)
            {
                best = Some(i);
            }
        } else if matches!(b, b' ' | b'-')
            && digits > 0
            && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
        {
            if may_hold_uuid && canonical_uuid_end_at(text, i + 1).is_some() {
                break;
            }
            i += 1; // one separator between two digits is part of the spelling
        } else {
            break;
        }
    }
    best
}

/// The `us_ssn` candidate at `start`: the fixed 11-byte dashed spelling,
/// `us_ssn`'s structural rules, and clean neighbours (no digit and no
/// further dash group on either side, so a fragment of a longer
/// number/date chain never fires).
fn us_ssn_match_at(text: &str, bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && matches!(bytes[start - 1], b'0'..=b'9' | b'-') {
        return None;
    }
    let end = start.checked_add(11)?;
    let candidate = text.get(start..end)?;
    if !us_ssn(candidate) {
        return None;
    }
    if bytes
        .get(end)
        .is_some_and(|&b| b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    Some(end)
}

/// The `ipv4` candidate at `start`: four decimal octets joined by single
/// dots, `ipv4`'s value check, and a clean START — no digit and no dot
/// immediately before the candidate, so a fragment of a longer dotted
/// numeral (`999.1.2.3.4`, `x256.0.0.1`) never fires and no chain is
/// re-scanned from an interior position. The end only requires that no
/// digit follows: a quad inside a longer dotted numeral is still a
/// complete address (`1.2.3.4.5` redacts the quad and leaves `.5`),
/// which is over-redaction in the safe direction — the alternative, a
/// chain lookahead, makes the decision depend on bytes a neighbouring
/// rule's redaction rewrites, and that is both a first-pass leak and a
/// fixed-point violation (pinned by the idempotence tests).
fn ipv4_match_at(text: &str, bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 {
        let prev = bytes[start - 1];
        if prev.is_ascii_digit() || prev == b'.' {
            return None;
        }
    }
    let mut i = start;
    let mut octets = 0;
    while octets < 4 {
        let mut digits = 0;
        while digits < 3 && bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
            digits += 1;
        }
        if digits == 0 || bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        octets += 1;
        if octets < 4 {
            if bytes.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
    }
    if bytes.get(i).is_some_and(|&b| b.is_ascii_digit()) {
        return None;
    }
    let candidate = text.get(start..i)?;
    ipv4(candidate).then_some(i)
}

fn candidate_is_exempt(
    allow: &mut Option<&mut dyn FnMut(usize, usize) -> bool>,
    start: usize,
    end: usize,
) -> bool {
    allow.as_deref_mut().is_some_and(|allow| allow(start, end))
}

/// One structured candidate at `start`, in the canonical precedence order
/// (`iban` → `credit_card` → `us_ssn` → `ipv4`). The heads are disjoint —
/// an IBAN opens on an uppercase letter, the rest on a digit — so the
/// letter arm tries only the IBAN and the digit arm walks the other three.
fn structured_match_at(
    text: &str,
    bytes: &[u8],
    start: usize,
    rules: StructuredRules,
    may_hold_uuid: bool,
    allow: &mut Option<&mut dyn FnMut(usize, usize) -> bool>,
) -> Option<(StructuredRule, usize)> {
    // Precedence chooses the first APPLIED candidate at this start. An
    // exempt candidate does not hide another rule's shorter match at the
    // same position; if every candidate is exempt, the caller advances one
    // byte and keeps looking for a nested start.
    let b = bytes[start];
    if b.is_ascii_uppercase() {
        if rules.contains(StructuredRule::Iban)
            && let Some(end) = iban_match_at(text, bytes, start, may_hold_uuid)
            && !candidate_is_exempt(allow, start, end)
        {
            return Some((StructuredRule::Iban, end));
        }
        return None;
    }
    if !b.is_ascii_digit() {
        return None;
    }
    if rules.contains(StructuredRule::CreditCard)
        && let Some(end) = credit_card_match_at(text, bytes, start, may_hold_uuid, allow)
    {
        return Some((StructuredRule::CreditCard, end));
    }
    if rules.contains(StructuredRule::UsSsn)
        && let Some(end) = us_ssn_match_at(text, bytes, start)
        && !candidate_is_exempt(allow, start, end)
    {
        return Some((StructuredRule::UsSsn, end));
    }
    if rules.contains(StructuredRule::Ipv4)
        && let Some(end) = ipv4_match_at(text, bytes, start)
        && !candidate_is_exempt(allow, start, end)
    {
        return Some((StructuredRule::Ipv4, end));
    }
    None
}

/// The structured pass: every leftmost validated candidate becomes
/// `<prefix>~<digest>` (`cc`/`ssn`/`iban`/`ipv4`), in ONE left-to-right
/// walk over the selected rules. Skipping the whole matched span is what
/// makes the pass strictly idempotent: no rule can fire inside a token it
/// produced, and the phone pass that follows treats the token's
/// `~<12hex>` tail as the breaker it already treats every other token
/// tail as. Every scanner draws from a bounded window (the longest legal
/// spelling is a 34-character grouped IBAN, 67 bytes), so the pass is
/// O(n) even on separator floods. `Cow::Borrowed` when nothing fires.
fn structured_pass<'a>(
    text: &'a str,
    rules: StructuredRules,
    render: TokenRender<'_>,
    rec: Option<&mut PassRecord>,
    mut allow: Option<&mut dyn FnMut(usize, usize) -> bool>,
) -> Cow<'a, str> {
    if rules.is_empty() {
        return Cow::Borrowed(text);
    }
    let bytes = text.as_bytes();
    let may_hold_uuid = (rules.contains(StructuredRule::CreditCard)
        || rules.contains(StructuredRule::Iban))
        && may_hold_canonical_uuid(bytes);
    let mut pos = 0;
    let mut emitter = PassEmitter::new(rec, render);
    while pos < bytes.len() {
        // A token's `~<12hex>` tail is DERIVED material, not input: step
        // over the whole span so no candidate can open inside it — a
        // digest hex run flowing into following text through a dot or a
        // dash (`…cc~<12hex>.168.0.1` would otherwise re-fire as an
        // address) — the phone pass's breaker rule. Every position is
        // visited in order, so the `~` is always reached before the
        // digest it opens; the token is a finished unit, so a real
        // candidate after it starts its own clean run past the digest.
        // This is what makes the pass a fixed point, and it costs one
        // compare per position on prose.
        if bytes[pos] == b'~'
            && let Some(end) = token_span_end_at(text, pos)
        {
            pos = end;
            continue;
        }
        // A bounded canonical UUID (`8-4-4-4-12` ASCII hex) is an opaque
        // identifier, not a credit card (and cannot hold an IBAN, SSN, or
        // IPv4). Stepping over the whole UUID keeps both its leading groups
        // and any interior digit-dash slice out of `credit_card_match_at`,
        // gated on `may_hold_uuid` so non-UUID inputs pay zero extra work.
        if may_hold_uuid
            && bytes[pos].is_ascii_hexdigit()
            && let Some(end) = canonical_uuid_end_at(text, pos)
        {
            pos = end;
            continue;
        }
        let Some((rule, end)) =
            structured_match_at(text, bytes, pos, rules, may_hold_uuid, &mut allow)
        else {
            pos += 1;
            continue;
        };
        emitter.emit(
            text,
            TokenEmission {
                start: pos,
                end,
                head: rule.token_prefix(),
                matched: &text[pos..end],
                verbatim_src: pos,
                verbatim_len: 0,
                kind: SpanKind::Structured(rule),
            },
        );
        pos = end;
    }
    emitter.finish(text)
}

/// Which rules a call applies. `scrub_pii` with no rule is the
/// identity (the caller's `rules=[]`). `key_families` scopes the keys
/// rule to a subset of families (the `families=` selection as a private
/// mask over the scanner's family table — an implementation detail, no
/// public bit arithmetic); it is meaningless when `keys` is false, and
/// with `keys` true a zero mask selects nothing (the identity — the
/// Python binding refuses that spelling outright). `structured` selects
/// the opt-in structured rules ([`StructuredRules`]); the `rules=None`
/// default is [`StructuredRules::NONE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PiiRules {
    pub email: bool,
    pub phone: bool,
    pub keys: bool,
    pub key_families: u32,
    pub structured: StructuredRules,
}

impl PiiRules {
    /// The empty selection (`rules=[]`): no rule active, every key family
    /// selected so a later `families=` assignment keeps its default domain.
    pub const NONE: PiiRules = PiiRules {
        email: false,
        phone: false,
        keys: false,
        key_families: KEY_FAMILY_MASK_ALL,
        structured: StructuredRules::NONE,
    };

    /// The union of two selections: every rule active in either is active in
    /// the result, with duplicate names and caller order irrelevant.
    pub const fn merge(self, other: Self) -> Self {
        Self {
            email: self.email || other.email,
            phone: self.phone || other.phone,
            keys: self.keys || other.keys,
            key_families: self.key_families | other.key_families,
            structured: StructuredRules(self.structured.0 | other.structured.0),
        }
    }

    /// The default `rules=None`: the canonical pipeline — keys first,
    /// then email, then phone — over every key family this version
    /// knows, and NO structured rule: those are opt-in through
    /// [`StructuredRules`] / the Python `PII_RULES_STRUCTURED` preset,
    /// so the default never redacts a plain number that happens to look
    /// like a network address or a build id. (The name is historical:
    /// it predates the keys and structured rules; it is NOT "every
    /// rule".)
    pub const BOTH: PiiRules = PiiRules {
        email: true,
        phone: true,
        keys: true,
        key_families: KEY_FAMILY_MASK_ALL,
        structured: StructuredRules::NONE,
    };

    /// The `PII_RULES_STRUCTURED` preset: the four opt-in structured rules
    /// and nothing else ([`PII_RULES_STRUCTURED_NAMES`]'s selection).
    pub const STRUCTURED: PiiRules = PiiRules {
        email: false,
        phone: false,
        keys: false,
        key_families: KEY_FAMILY_MASK_ALL,
        structured: StructuredRules::ALL,
    };

    /// The `PII_RULES_ALL` preset: every contact, key, and structured rule
    /// ([`PII_RULES_ALL_NAMES`]'s selection).
    pub const ALL: PiiRules = PiiRules {
        structured: StructuredRules::ALL,
        ..Self::BOTH
    };

    /// The preset one of the namespace-preset names (`"default"`,
    /// `"structured"`, `"all"`) this namespace publishes, `None` for an
    /// unknown spelling: the `pii:` builtin preset string's closed set.
    /// [`BuiltinRule::PRESET_SPECS`](crate::redactor_impl::BuiltinRule::PRESET_SPECS)
    /// is the namespaced list the bindings' refusal messages read.
    pub fn from_preset(name: &str) -> Option<Self> {
        match name {
            "default" => Some(Self::BOTH),
            "structured" => Some(Self::STRUCTURED),
            "all" => Some(Self::ALL),
            _ => None,
        }
    }
}

/// The `PII_RULES_DEFAULT` preset — what `rules=None` selects — as the
/// exported tuple's exact membership and order (Addendum 9's spelling:
/// the two contact rules, then the keys rule, NOT the canonical pipeline
/// order; execution order and the preset's published spelling are
/// deliberately separate contracts).
pub const PII_RULES_DEFAULT_NAMES: [&str; 3] = ["contact_email", "contact_phone", "api_keys"];

/// The `PII_RULES_STRUCTURED` preset: the four opt-in structured rules
/// in their canonical precedence order [`StructuredRule::ALL`].
pub const PII_RULES_STRUCTURED_NAMES: [&str; 4] = ["iban", "credit_card", "us_ssn", "ipv4"];

/// The `PII_RULES_ALL` preset: every rule, in the canonical PIPELINE
/// order (`api_keys` → `contact_email` → the structured pass →
/// `contact_phone`). This tuple is also the accepted set the binding's
/// unknown-name `ValueError` prints, so the message can never drift from
/// what actually parses.
pub const PII_RULES_ALL_NAMES: [&str; 7] = [
    "api_keys",
    "contact_email",
    "iban",
    "credit_card",
    "us_ssn",
    "ipv4",
    "contact_phone",
];

/// The selection one [`PII_RULES_ALL_NAMES`] name stands for: the single
/// rule alone, with every key family when the name is `api_keys` (the
/// `families=` selection has no name spelling of its own).
pub fn rules_from_name(name: &str) -> Option<PiiRules> {
    let one = |email, phone, keys| PiiRules {
        email,
        phone,
        keys,
        key_families: KEY_FAMILY_MASK_ALL,
        structured: StructuredRules::NONE,
    };
    match name {
        "api_keys" => Some(one(false, false, true)),
        "contact_email" => Some(one(true, false, false)),
        "contact_phone" => Some(one(false, true, false)),
        other => StructuredRules::from_name(other).map(|structured| PiiRules {
            structured,
            ..one(false, false, false)
        }),
    }
}

/// One stage of the canonical PII pass pipeline: the single source of truth
/// for execution order, keys → email → structured → phone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PiiPass {
    Keys,
    Email,
    Structured,
    Phone,
}

const PII_PIPELINE: [PiiPass; 4] = [
    PiiPass::Keys,
    PiiPass::Email,
    PiiPass::Structured,
    PiiPass::Phone,
];

const PII_PASS_COUNT: usize = PII_PIPELINE.len();

impl PiiPass {
    fn active(self, rules: PiiRules) -> bool {
        match self {
            Self::Keys => rules.keys,
            Self::Email => rules.email,
            Self::Structured => !rules.structured.is_empty(),
            Self::Phone => rules.phone,
        }
    }
}

/// Run one canonical pipeline stage with the shared emitter/recorder core.
fn run_pass<'a>(
    pass: PiiPass,
    text: &'a str,
    rules: PiiRules,
    render: TokenRender<'_>,
    rec: Option<&mut PassRecord>,
    allow: Option<&mut dyn FnMut(usize, usize) -> bool>,
) -> Cow<'a, str> {
    match pass {
        PiiPass::Keys => keys_pass(text, rules.key_families, render, rec, allow),
        PiiPass::Email => email_pass(text, render, rec, allow),
        PiiPass::Structured => structured_pass(text, rules.structured, render, rec, allow),
        PiiPass::Phone => phone_pass(text, render, rec, allow),
    }
}

/// One pipeline stage's `Cow` fold: an active stage over a `Borrowed` input
/// runs on the borrow, and over an `Owned` intermediate folds back into it:
/// fired, its own output; unfired, the intermediate itself. Neither branch
/// copies.
fn fold_stage<'a, P>(mid: Cow<'a, str>, mut pass: P) -> Cow<'a, str>
where
    P: for<'x> FnMut(&'x str) -> Cow<'x, str>,
{
    match mid {
        Cow::Borrowed(t) => pass(t),
        Cow::Owned(s) => match pass(&s) {
            Cow::Borrowed(_) => Cow::Owned(s),
            Cow::Owned(fin) => Cow::Owned(fin),
        },
    }
}

/// Scrub `text` of credential and contact material: the keys
/// substitution over the whole string FIRST (a key's tail can spell a
/// dash-separated domestic phone run and a whole key an email local
/// part, so the credential must be eaten before the contact passes
/// scan), then the email substitution over its result, then the single
/// structured pass over that (the opt-in structured rules, in their
/// own `iban` → `credit_card` → `us_ssn` → `ipv4` precedence),
/// then the phone substitution last — each exactly once, no cascade —
/// or whichever subset `rules` selects (the keys rule over whichever
/// subset `rules.key_families` selects). The structured pass runs
/// BEFORE the phone pass so the domestic group re-cut cannot rewrite
/// ten-digit windows inside a spaced IBAN; each structured token's
/// `~<12hex>` tail is then a phone breaker.
/// Every pass digests with the SAME `salt`: one unified tag at
/// `salt=None` (the binding's `DEFAULT_SALT`) and an explicit string —
/// `""` included — salts every rule alike. `Cow::Borrowed` — the
/// identity path — exactly when no active rule matches (a skipped,
/// unselected family still passes its bytes through untouched).
pub fn scrub_pii<'a>(text: &'a str, rules: PiiRules, salt: &str) -> Cow<'a, str> {
    let mut mid = Cow::Borrowed(text);
    for pass in PII_PIPELINE {
        if !pass.active(rules) {
            continue;
        }
        mid = fold_stage(mid, |t| {
            run_pass(pass, t, rules, TokenRender::Digest { salt }, None, None)
        });
    }
    mid
}

/// Scrub `text` under an input cap and a fail-closed overflow policy, the
/// additive sibling of [`scrub_pii`] for callers that bound the text they
/// accept.
///
/// The cap is enforced before any pass runs, so `rules=[]` (the identity
/// lane) still refuses an oversized text. Past the cap under
/// [`LimitPolicy::Redact`] the answer is the policy's own replacement, owned
/// and never borrowed from the argument.
pub fn scrub_pii_with_limit<'a>(
    text: &'a str,
    rules: PiiRules,
    salt: &str,
    max_input_chars: Option<usize>,
    limit_policy: &LimitPolicy,
) -> Result<Cow<'a, str>, RedactorError> {
    limit_impl::scrub_with_limit(text, max_input_chars, limit_policy, |text| {
        scrub_pii(text, rules, salt)
    })
}

/// Map a position in a pass's OUTPUT back to the pass's input, through
/// that pass's recorded edits: a position in copied material shifts by
/// the cumulative delta; a position inside a token's verbatim head maps
/// affinely to its source bytes (the head IS those bytes), INCLUDING
/// the head-end boundary itself (a span END at the `~` slot consumed
/// the head through its last byte, so its preimage end is the head
/// end); a position strictly past the head — the derived digest half,
/// which has no preimage — collapses to the replaced span's end.
/// Monotone by construction, so mapped spans stay ordered and
/// well-formed: a later match that began inside a token's digest is
/// recorded from that token's input end (the first position whose
/// material is real input — exactly the keys-before-email corner's
/// shape), and a match that ran into a token's verbatim head maps back
/// onto the producing span (the input bytes fed two tokens; both spans
/// are recorded).
/// The offset-map cursor: a monotone sweep over one pass's edits for a stream
/// of spans with NON-DECREASING start positions. Each pass emits its spans
/// left-to-right, and every map is monotone, so every mapping stream in the
/// report or the span-only scan qualifies: one sweep per pass, O(edits +
/// spans) total instead of O(edits × spans). [`Self::map_span`] advances the
/// cursor only to `start` and maps `end` through a `Copy`, so same-start
/// multi-end probes (such as credit-card length checks) remain exact even
/// when an earlier pass edited bytes between `start` and `end`.
#[derive(Clone, Copy)]
struct EditMap<'e> {
    edits: &'e [RecordedEdit],
    idx: usize,
    delta: isize,
    #[cfg(debug_assertions)]
    last_start: usize,
}

impl<'e> EditMap<'e> {
    fn new(edits: &'e [RecordedEdit]) -> Self {
        EditMap {
            edits,
            idx: 0,
            delta: 0,
            #[cfg(debug_assertions)]
            last_start: 0,
        }
    }

    fn map(&mut self, pos: usize) -> usize {
        while self.idx < self.edits.len() {
            let e = &self.edits[self.idx];
            let new_start = (e.start as isize + self.delta) as usize;
            if pos < new_start {
                break; // before this edit: copied material, identity by delta
            }
            let new_end = new_start + e.token_len;
            if pos < new_end {
                let off = pos - new_start;
                return if off <= e.verbatim_len {
                    e.verbatim_src + off
                } else {
                    e.end
                };
            }
            self.delta += e.token_len as isize - (e.end - e.start) as isize;
            self.idx += 1;
        }
        (pos as isize - self.delta) as usize
    }

    /// Map a `(start, end)` span in a non-decreasing-start stream.
    ///
    /// Advances `self` only up to `start` and maps `end` on a cursor copy so
    /// repeated probes at the same `start` never see a cursor already past an
    /// intervening edit.
    fn map_span(&mut self, start: usize, end: usize) -> (usize, usize) {
        debug_assert!(start <= end);
        #[cfg(debug_assertions)]
        {
            debug_assert!(start >= self.last_start);
            self.last_start = start;
        }
        let mapped_start = self.map(start);
        let mut end_map = *self;
        let mapped_end = end_map.map(end);
        (mapped_start, mapped_end)
    }
}

/// The report-assembly cursor over one pass's edits; the span-only scan uses
/// the shared [`EditMap`] directly and never constructs report back maps.
struct BackMap<'e> {
    cursor: EditMap<'e>,
}

impl<'e> BackMap<'e> {
    fn new(edits: &'e [RecordedEdit]) -> Self {
        Self {
            cursor: EditMap::new(edits),
        }
    }

    fn map_span(&mut self, start: usize, end: usize) -> (usize, usize) {
        self.cursor.map_span(start, end)
    }
}

/// The report's chain of preceding-pass [`BackMap`] cursors, ordered newest
/// to oldest. Its length follows the passes the pipeline actually ran.
struct BackMapChain<'e> {
    maps: Vec<BackMap<'e>>,
}

impl<'e> BackMapChain<'e> {
    fn new(passes_newest_first: &[&'e [RecordedEdit]]) -> Self {
        Self {
            maps: passes_newest_first
                .iter()
                .map(|edits| BackMap::new(edits))
                .collect(),
        }
    }

    fn map_span(&mut self, mut start: usize, mut end: usize) -> (usize, usize) {
        for map in &mut self.maps {
            (start, end) = map.map_span(start, end);
        }
        (start, end)
    }
}

/// The single-position spelling of the cursor above: a fresh sweep per
/// call. Test-only (the unit pins below exercise the arithmetic
/// directly); the report sweeps each pass once via `BackMap`.
#[cfg(test)]
fn map_back(edits: &[RecordedEdit], pos: usize) -> usize {
    BackMap::new(edits).map_span(pos, pos).0
}

/// Build one offset cursor per preceding pass that recorded edits, in
/// pipeline order (oldest to newest), so `iter_mut().rev()` maps newest-first.
fn prior_edit_maps<'e>(records: &'e [PassRecord]) -> ([EditMap<'e>; PII_PASS_COUNT], usize) {
    let mut maps = [EditMap::new(&[]); PII_PASS_COUNT];
    let mut count = 0;
    for record in records {
        if record.edits.is_empty() {
            continue;
        }
        maps[count] = EditMap::new(&record.edits);
        count += 1;
    }
    (maps, count)
}

/// Map a span backward through a chronological slice of preceding-pass
/// cursors, newest pass first.
fn map_span_through(maps: &mut [EditMap<'_>], start: usize, end: usize) -> (usize, usize) {
    let mut mapped_start = start;
    let mut mapped_end = end;
    for map in maps.iter_mut().rev() {
        (mapped_start, mapped_end) = map.map_span(mapped_start, mapped_end);
    }
    (mapped_start, mapped_end)
}

/// One redaction span, INPUT byte coordinates (the binding renders
/// codepoint indices): the rule that fired, or the key family that did.
pub struct ReportSpan {
    pub kind: SpanKind,
    pub start: usize,
    pub end: usize,
}

/// The `scrub_pii_report` accounting, in pipeline order: the scrubbed
/// text, the per-rule redacted counts (the two contact rules, the
/// per-family key counts — `key_counts`, `ALL` order — and the per-rule
/// structured counts — `structured_counts`, `StructuredRule::ALL`
/// order), the per-family skipped counts (`skipped_counts`, families NOT
/// in the active selection that would have matched anyway — detection
/// ran, redaction did not), and the redaction spans in input
/// coordinates, ordered by start.
pub struct ScrubReport {
    pub text: String,
    pub email_count: usize,
    pub phone_count: usize,
    pub key_counts: [usize; KEY_FAMILY_COUNT],
    pub structured_counts: [usize; STRUCTURED_RULE_COUNT],
    pub skipped_counts: [usize; KEY_FAMILY_COUNT],
    pub spans: Vec<ReportSpan>,
}

/// Merge already start-ordered pass streams in linear time. Iterating the
/// heads in pass order preserves the stable pipeline order when starts tie.
fn merge_start_ordered<T>(passes: Vec<Vec<T>>, start_of: impl Fn(&T) -> usize) -> Vec<T> {
    let total: usize = passes.iter().map(Vec::len).sum();
    let mut iterators: Vec<std::iter::Peekable<std::vec::IntoIter<T>>> = passes
        .into_iter()
        .map(|pass| pass.into_iter().peekable())
        .collect();
    let mut out = Vec::with_capacity(total);
    for _ in 0..total {
        let mut winner: Option<(usize, usize)> = None;
        for (index, iter) in iterators.iter_mut().enumerate() {
            let Some(item) = iter.peek() else {
                continue;
            };
            let start = start_of(item);
            if winner.is_none_or(|(best_start, _)| start < best_start) {
                winner = Some((start, index));
            }
        }
        let (_, index) = winner.expect("a non-empty merge has a remaining pass");
        out.push(
            iterators[index]
                .next()
                .expect("the winning pass has a remaining item"),
        );
    }
    out
}

/// One recorded pass in [`scrub_pii_report_filtered`]: every applied
/// candidate mapped to the original input. Later passes scan the output of
/// those applied edits.
#[derive(Default)]
struct FilteredPass {
    spans: Vec<ReportSpan>,
    applied: Vec<RecordedEdit>,
}

/// The shared report pipeline. `allow` reads each candidate in ORIGINAL
/// input coordinates. The standalone report exempts nothing and does not map
/// candidates inside its scanners; a compiled redactor supplies its rule's
/// allowlist so an exempt earlier pass cannot consume text a later,
/// non-exempt rule needs.
fn scrub_pii_report_filtered(
    text: &str,
    rules: PiiRules,
    salt: &str,
    exempt_during_pass: bool,
    mut allow: impl FnMut(usize, usize) -> bool,
) -> ScrubReport {
    let mut mid = Cow::Borrowed(text);
    let mut filtered: Vec<FilteredPass> = Vec::new();
    let mut skipped_counts = [0usize; KEY_FAMILY_COUNT];
    for pass in PII_PIPELINE {
        if !pass.active(rules) {
            continue;
        }
        let (produced_owned, spans, applied, skipped) = {
            let prior_edits: Vec<&[RecordedEdit]> = filtered
                .iter()
                .rev()
                .map(|recorded| recorded.applied.as_slice())
                .collect();
            let mut rec = PassRecord::default();
            let produced_owned = {
                let source = mid.as_ref();
                let produced = if exempt_during_pass {
                    let mut pass_map = BackMapChain::new(&prior_edits);
                    let mut mapped_allow = |start: usize, end: usize| {
                        let (start, end) = pass_map.map_span(start, end);
                        allow(start, end)
                    };
                    run_pass(
                        pass,
                        source,
                        rules,
                        TokenRender::Digest { salt },
                        Some(&mut rec),
                        Some(&mut mapped_allow),
                    )
                } else {
                    run_pass(
                        pass,
                        source,
                        rules,
                        TokenRender::Digest { salt },
                        Some(&mut rec),
                        None,
                    )
                };
                match produced {
                    Cow::Borrowed(_) => None,
                    Cow::Owned(out) => Some(out),
                }
            };
            let mut span_map = BackMapChain::new(&prior_edits);
            let mut spans = Vec::with_capacity(rec.edits.len());
            for (edit, kind) in rec.edits.iter().zip(rec.kinds) {
                let (start, end) = span_map.map_span(edit.start, edit.end);
                spans.push(ReportSpan { kind, start, end });
            }
            (produced_owned, spans, rec.edits, rec.skipped)
        };
        if let Some(out) = produced_owned {
            mid = Cow::Owned(out);
        }
        if matches!(pass, PiiPass::Keys) {
            skipped_counts = skipped;
        }
        filtered.push(FilteredPass { spans, applied });
    }
    let final_text = mid.into_owned();

    let mut email_count = 0usize;
    let mut phone_count = 0usize;
    let mut key_counts = [0usize; KEY_FAMILY_COUNT];
    let mut structured_counts = [0usize; STRUCTURED_RULE_COUNT];
    for pass in &filtered {
        for span in &pass.spans {
            match span.kind {
                SpanKind::Email => email_count += 1,
                SpanKind::Phone => phone_count += 1,
                SpanKind::Key(family) => key_counts[family as usize] += 1,
                SpanKind::Structured(rule) => structured_counts[rule as usize] += 1,
            }
        }
    }
    let pass_spans: Vec<Vec<ReportSpan>> = filtered.into_iter().map(|pass| pass.spans).collect();
    let spans = merge_start_ordered(pass_spans, |span| span.start);
    ScrubReport {
        text: final_text,
        email_count,
        phone_count,
        key_counts,
        structured_counts,
        skipped_counts,
        spans,
    }
}

/// The span-only PII scan: run the canonical pass pipeline and return every
/// redaction span in ORIGINAL byte coordinates, without rendering report
/// text, assembling counts or [`ReportSpan`]s, constructing report back maps,
/// or computing ordinary SHA-256 digests. A non-final active pass that matches
/// renders only the masked breaker geometry (verbatim head + `~` + 12 hex
/// placeholders) so later passes see identical token boundaries, except where
/// a later pass consults the real digest: a token directly followed by an
/// ASCII digit when a later active structured pass includes `us_ssn` or
/// `ipv4`, and keys-pass tokens whose digest can become an email local part
/// when Email is active beside such a structured pass. Those checks consult
/// the preceding byte or hash the email-local-part match text, so those
/// tokens render the real salted digest to stay identical to the report path.
/// The final active pass records spans without rendering output at all. The
/// optional predicate receives each candidate in original coordinates and has
/// the same exempt-in-pass semantics as the report path.
pub(crate) fn scrub_pii_spans(
    text: &str,
    rules: PiiRules,
    salt: &str,
    mut allow: Option<&mut dyn FnMut(usize, usize) -> bool>,
) -> Vec<(usize, usize)> {
    let mut records: [PassRecord; PII_PASS_COUNT] = std::array::from_fn(|_| PassRecord::default());
    let mut pass_spans: [Vec<(usize, usize)>; PII_PASS_COUNT] = std::array::from_fn(|_| Vec::new());
    let mut mid = Cow::Borrowed(text);
    for (index, pass) in PII_PIPELINE.into_iter().enumerate() {
        if !pass.active(rules) {
            continue;
        }
        let later_active = PII_PIPELINE[index + 1..]
            .iter()
            .any(|later| later.active(rules));
        let later_boundary_structured = PII_PIPELINE[index + 1..].iter().any(|later| {
            *later == PiiPass::Structured
                && (rules.structured.contains(StructuredRule::UsSsn)
                    || rules.structured.contains(StructuredRule::Ipv4))
        });
        let render = if !later_active {
            TokenRender::RecordOnly
        } else if later_boundary_structured {
            if pass == PiiPass::Keys && rules.email {
                TokenRender::PlaceholderUnlessDigitOrEmailLocalPart { salt }
            } else {
                TokenRender::PlaceholderUnlessDigit { salt }
            }
        } else {
            TokenRender::Placeholder
        };
        let produced_owned = {
            let (prior, current) = records.split_at_mut(index);
            let rec = &mut current[0];
            let (mut allow_maps, allow_count) = prior_edit_maps(prior);
            let source = mid.as_ref();
            let produced = if let Some(allow_fn) = allow.as_deref_mut() {
                let mut mapped_allow = |start: usize, end: usize| {
                    let (start, end) = map_span_through(&mut allow_maps[..allow_count], start, end);
                    allow_fn(start, end)
                };
                run_pass(
                    pass,
                    source,
                    rules,
                    render,
                    Some(rec),
                    Some(&mut mapped_allow),
                )
            } else {
                run_pass(pass, source, rules, render, Some(rec), None)
            };
            match produced {
                Cow::Borrowed(_) => None,
                Cow::Owned(out) => Some(out),
            }
        };
        if let Some(out) = produced_owned {
            mid = Cow::Owned(out);
        }
        if records[index].edits.is_empty() {
            continue;
        }
        let (mut maps, map_count) = prior_edit_maps(&records[..index]);
        let mut mapped = Vec::with_capacity(records[index].edits.len());
        for edit in &records[index].edits {
            let (start, end) = map_span_through(&mut maps[..map_count], edit.start, edit.end);
            mapped.push((start, end));
        }
        pass_spans[index] = mapped;
    }
    let mut nonempty = pass_spans.into_iter().filter(|spans| !spans.is_empty());
    let Some(first) = nonempty.next() else {
        return Vec::new();
    };
    let rest: Vec<Vec<(usize, usize)>> = nonempty.collect();
    if rest.is_empty() {
        return first;
    }
    let mut groups = Vec::with_capacity(rest.len() + 1);
    groups.push(first);
    groups.extend(rest);
    merge_start_ordered(groups, |span| span.0)
}

/// Scrub `text` exactly as `scrub_pii` would for the same arguments,
/// and account for every redaction: the keys substitution over the
/// input (its spans are already input coordinates), then the email
/// substitution over its result, then the structured substitution over
/// that, then the phone substitution — each pass recorded, each later
/// span mapped back through the earlier passes' substitutions by the
/// `BackMap` cursor, the four span sets merged in start order. Counts
/// and spans cover only ACTIVE rules; a skipped (unselected but
/// matching) family counts in `skipped_counts` and leaves no span.
pub fn scrub_pii_report(text: &str, rules: PiiRules, salt: &str) -> ScrubReport {
    scrub_pii_report_filtered(text, rules, salt, false, |_, _| false)
}

/// Scrub `text` exactly as [`scrub_pii`] would for the same arguments,
/// refusing a text past `max_input_chars`.
///
/// The cap is enforced before any pass runs, and it always refuses: an
/// accounting assembled from text no pass examined would describe redactions
/// that never happened.
pub fn scrub_pii_report_with_limit(
    text: &str,
    rules: PiiRules,
    salt: &str,
    max_input_chars: Option<usize>,
) -> Result<ScrubReport, RedactorError> {
    limit_impl::refuse_input_over_limit(text, max_input_chars)?;
    Ok(scrub_pii_report(text, rules, salt))
}

/// The hyphen-denied table heads, spelled INDEPENDENTLY of
/// [`KeyGrammar::allows_hyphen_left`] so the exhaustive boundary tests in
/// this module and in `secret_impl` fail when a row's flag is mistyped
/// rather than quietly agreeing with the table they exist to pin.
#[cfg(test)]
pub(crate) const HYPHEN_DENIED_HEADS: &[&[u8]] = &[
    b"sk-", b"ak-", b"fw-", b"wk-", b"wd-", b"w-", b"wa-", b"cn-", b"xai-",
];

/// A minimal valid token for `grammar`: its literal head plus `'A'` bytes
/// (members of every [`KeyTailClass`]) at exactly the pinned width. A
/// [`KeyTail::Split`] row gets its exact-width first segment, the
/// delimiter and the second minimum, which keeps the two `cn-` rows
/// (segmented vs shared-class run) mutually distinguishable. A
/// [`KeyTail::GuardedRun`] row gets a tail the guard accepts: all `'A'`
/// is ASCII hex, which the guard's first condition refuses.
#[cfg(test)]
pub(crate) fn minimal_key_token(grammar: &KeyGrammar) -> String {
    let head = std::str::from_utf8(grammar.head).expect("table heads are ASCII");
    let tail = match grammar.tail {
        KeyTail::Run { min, .. } => "A".repeat(min),
        KeyTail::GuardedRun { min, .. } => guarded_tail(min),
        KeyTail::Split {
            first_width,
            delim,
            second_min,
            ..
        } => format!(
            "{}{}{}",
            "A".repeat(first_width),
            delim as char,
            "A".repeat(second_min)
        ),
    };
    format!("{head}{tail}")
}

/// A tail of exactly `width` bytes the urlsafe guard accepts: a lowercase
/// letter, a segment-internal uppercase letter, a digit, and a non-hex
/// letter, cycling. The `'z'` is what keeps the tail off the all-hex
/// refusal; the `'A'` past index zero is the internal uppercase; the `'1'`
/// satisfies the digit arm.
#[cfg(test)]
fn guarded_tail(width: usize) -> String {
    const CYCLE: &[u8] = b"aA1z";
    (0..width).map(|i| CYCLE[i % CYCLE.len()] as char).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrub(text: &str, rules: PiiRules, salt: &str) -> String {
        scrub_pii(text, rules, salt).into_owned()
    }

    fn digest(salt: &str, matched: &str) -> String {
        token_digest(salt, matched)
    }

    #[test]
    fn the_input_limit_sibling_bounds_the_identity_lane_and_the_report_always_refuses() {
        let text = "contact ana@example.com";
        let policy = LimitPolicy::Redact("***".to_owned());
        let empty = PiiRules {
            email: false,
            phone: false,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        assert_eq!(
            scrub_pii_with_limit(text, PiiRules::BOTH, "", None, &LimitPolicy::Throw)
                .expect("unbounded"),
            scrub_pii(text, PiiRules::BOTH, "")
        );
        let error = scrub_pii_with_limit(text, empty, "", Some(4), &LimitPolicy::Throw)
            .expect_err("over the cap");
        assert_eq!(
            error.kind(),
            crate::redactor_error::RedactorErrorKind::InputLimitExceeded
        );
        let answer =
            scrub_pii_with_limit(text, empty, "", Some(4), &policy).expect("the policy answers");
        assert!(
            matches!(answer, Cow::Owned(_)),
            "an unread input is never borrowed"
        );
        assert_eq!(answer, "***");
        // A report has no overflow policy: the cap always refuses.
        assert_eq!(
            scrub_pii_report_with_limit(text, PiiRules::BOTH, "", None)
                .expect("unbounded")
                .text,
            scrub_pii_report(text, PiiRules::BOTH, "").text
        );
        let error = scrub_pii_report_with_limit(text, PiiRules::BOTH, "", Some(4))
            .err()
            .expect("over the cap");
        assert_eq!(
            error.kind(),
            crate::redactor_error::RedactorErrorKind::InputLimitExceeded
        );
    }

    #[test]
    fn space_bridged_domestic_pairs_scrub_per_group() {
        // The width cut's group re-scan: a maximal run wider than the
        // NANP shapes spent WHOLE leaked every number it bridged. Each
        // bridged number tokens with its OWN GROUP's digest (the paren
        // spelling's group span carries the parens).
        let phone = PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        for (text, groups) in [
            (
                "415-555-2671 415-555-2672",
                ("415-555-2671", "415-555-2672"),
            ),
            (
                "(415) 555-2671 (415) 555-2672",
                ("(415) 555-2671", "(415) 555-2672"),
            ),
            (
                "call 415-555-2671 415-555-2672 now",
                ("415-555-2671", "415-555-2672"),
            ),
        ] {
            let out = scrub(text, phone, "");
            for group in [groups.0, groups.1] {
                let token = format!("~{}", digest("", group));
                assert!(out.contains(&token), "{text:?} -> {out:?}");
                assert!(!out.contains(group), "{text:?} -> {out:?}");
            }
        }
        assert_eq!(
            scrub("415-555-2671 415-555-2672", phone, ""),
            format!(
                "~{} ~{}",
                digest("", "415-555-2671"),
                digest("", "415-555-2672")
            )
        );
    }

    #[test]
    fn group_recut_allowlists_omit_the_exempt_group_from_the_report() {
        let phone = PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        let report = scrub_pii_report_filtered(
            "415-555-2671 212-555-0199",
            phone,
            "",
            true,
            |start, end| (start, end) == (0, 12),
        );
        assert_eq!(
            report.text,
            format!("415-555-2671 ~{}", digest("", "212-555-0199"))
        );
        assert_eq!(report.phone_count, 1);
        assert_eq!(report.spans.len(), 1);
        assert_eq!((report.spans[0].start, report.spans[0].end), (13, 25));
    }

    #[test]
    fn keys_substitution_shifts_email_pass_coordinates_without_breaking_allowlist() {
        let text = "key=AKIAABCDEFGHIJKLMNOP then a@b.co and c@d.co";
        let key_start = text.find("AKIAABCDEFGHIJKLMNOP").expect("key present");
        let key_end = key_start + "AKIAABCDEFGHIJKLMNOP".len();
        let exempt_start = text.find("a@b.co").expect("exempt email present");
        let exempt_end = exempt_start + "a@b.co".len();
        let other_start = text.find("c@d.co").expect("second email present");
        let other_end = other_start + "c@d.co".len();

        let rules = PiiRules {
            email: true,
            phone: false,
            keys: true,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        let report = scrub_pii_report_filtered(text, rules, "", true, |start, end| {
            (start, end) == (exempt_start, exempt_end)
        });

        let key_token = format!("AKIA~{}", digest("", "AKIAABCDEFGHIJKLMNOP"));
        let email_token = format!("@d.co~{}", digest("", "c@d.co"));
        assert_ne!(
            key_token.len(),
            key_end - key_start,
            "keys substitution must shift subsequent pass-local coordinates"
        );
        assert_eq!(report.spans.len(), 2);
        assert_eq!(
            (report.spans[0].start, report.spans[0].end),
            (key_start, key_end)
        );
        assert_eq!(
            (report.spans[1].start, report.spans[1].end),
            (other_start, other_end)
        );
        assert_eq!(
            report.text,
            format!("key={key_token} then a@b.co and {email_token}")
        );
        assert_eq!(report.key_counts[KeyFamily::Aws as usize], 1);
        assert_eq!(report.key_counts.iter().sum::<usize>(), 1);
        assert_eq!(report.email_count, 1);
        assert_eq!(report.phone_count, 0);
        assert_eq!(report.structured_counts, [0; STRUCTURED_RULE_COUNT]);
    }

    #[test]
    fn the_group_recut_near_miss_neighbors_stay_out() {
        // The re-scan's false-positive guards: a 4-digit credit-card
        // group's count passes through ten only INSIDE a digit run, a
        // dash-chained id overshoots between dashes (the cut is
        // SPACE-only), and a bare 10-digit group has no separator.
        let phone = PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        for text in [
            "4111 1111 1111 1111",
            "415-555-2671-555-123-4567",
            "415-555-2671-1-234-567-8901",
            "123456789012-415-555-2671",
            "1234 5678 9012",
            "123 456 789 012",
            "1 234 567 89012",
        ] {
            assert_eq!(scrub(text, phone, ""), text);
        }
        // The bare id next to a real number stays out; the number scrubs.
        assert_eq!(
            scrub("9876543210 415-555-2671", phone, ""),
            format!("9876543210 ~{}", digest("", "415-555-2671"))
        );
        // Dash-chained ID followed by a space-bridged phone leaves the ID intact
        // and scrubs only the phone (never stealing trailing digits from the ID).
        assert_eq!(
            scrub("415-555-2671-91 415-555-2672", phone, ""),
            format!("415-555-2671-91 ~{}", digest("", "415-555-2672"))
        );
        // Short numeric prefixes before a space-separated or parenthesised phone
        // discard only the prefix token on overshoot instead of jumping mid-phone.
        for (text, prefix, matched) in [
            ("12 415 555 2671", "12 ", "415 555 2671"),
            ("12 (415) 555-2671", "12 ", "(415) 555-2671"),
            ("2 415 555 2671", "2 ", "415 555 2671"),
            ("2026 (415) 555-2671", "2026 ", "(415) 555-2671"),
            ("1 1 415 555 2671", "1 ", "1 415 555 2671"),
        ] {
            assert_eq!(
                scrub(text, phone, ""),
                format!("{prefix}~{}", digest("", matched)),
                "{text:?}"
            );
        }
    }

    #[test]
    fn clean_input_is_identity() {
        let text = "plain prose, café, emoji \u{1f600}, digits 4096 and 1200";
        assert!(matches!(
            scrub_pii(text, PiiRules::BOTH, DEFAULT_SALT),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn empty_rules_is_identity_even_with_contacts() {
        let text = "a@b.co +14155552671";
        assert!(matches!(
            scrub_pii(
                text,
                PiiRules {
                    email: false,
                    phone: false,
                    keys: false,
                    key_families: KEY_FAMILY_MASK_ALL,
                    structured: StructuredRules::NONE,
                },
                ""
            ),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn email_tokens_keep_the_domain_verbatim() {
        let rules = PiiRules {
            email: true,
            phone: false,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        assert_eq!(
            scrub("a@b.co", rules, ""),
            format!("@b.co~{}", digest("", "a@b.co"))
        );
        assert_eq!(
            scrub("a@.b.co", rules, ""),
            format!("@.b.co~{}", digest("", "a@.b.co"))
        );
        assert_eq!(
            scrub("A@B.CO", rules, ""),
            format!("@B.CO~{}", digest("", "A@B.CO"))
        );
    }

    #[test]
    fn the_domain_split_backtracks_like_the_regex() {
        let rules = PiiRules {
            email: true,
            phone: false,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        // The largest dot with a two-letter tail wins; the tail's own
        // trailing class bytes survive the match.
        assert_eq!(
            scrub("a@b.co9", rules, ""),
            format!("@b.co~{}9", digest("", "a@b.co"))
        );
        assert_eq!(
            scrub("a@b.co.", rules, ""),
            format!("@b.co~{}.", digest("", "a@b.co"))
        );
        assert_eq!(
            scrub("a@b.co.uk", rules, ""),
            format!("@b.co.uk~{}", digest("", "a@b.co.uk"))
        );
        // One letter after every dot: never a match.
        assert_eq!(scrub("a@b.c.d", rules, ""), "a@b.c.d");
    }

    #[test]
    fn the_local_run_is_clipped_at_the_previous_match() {
        let rules = PiiRules {
            email: true,
            phone: false,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        // The first match ends before "9"; the resume makes "9" the next
        // local part.
        assert_eq!(
            scrub("a@b.co9@x.yz", rules, ""),
            format!(
                "@b.co~{}@x.yz~{}",
                digest("", "a@b.co"),
                digest("", "9@x.yz")
            )
        );
    }

    #[test]
    fn non_ascii_domain_bytes_break_the_run() {
        let rules = PiiRules {
            email: true,
            phone: false,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        assert_eq!(scrub("a@b.cö", rules, ""), "a@b.cö");
        assert_eq!(scrub("a@ö.co", rules, ""), "a@ö.co");
    }

    #[test]
    fn rfc_quoted_locals_and_ip_domains_leak_whole() {
        // C1/C2: RFC quoted-string locals and IP-literal/dotted-quad
        // domains never match — the whole address survives. No grammar
        // widening (parity): canonicalize before scrub.
        let rules = PiiRules {
            email: true,
            phone: false,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        for text in [
            r#""user@name"@example.com"#,
            r#""a@b"@x.co"#,
            "user@[192.168.1.1]",
            "user@192.168.1.1",
        ] {
            assert!(
                matches!(scrub_pii(text, rules, ""), Cow::Borrowed(_)),
                "{text}"
            );
        }
    }

    #[test]
    fn a_degenerate_domain_of_alternating_dots_stays_linear() {
        // The split's backward sweep is O(run), not O(run²): a domain of
        // 100_000 alternating "a." bytes resolves without rescanning, on
        // both sides of the match line. The single-letter tail makes the
        // whole address a documented non-match (no dot anywhere has two
        // letters after it); the "zz" tail makes the LAST dot the match.
        let rules = PiiRules {
            email: true,
            phone: false,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        let dots: String = "a.".repeat(50_000);
        let non_match = format!("x@{dots}a");
        assert!(matches!(scrub_pii(&non_match, rules, ""), Cow::Borrowed(_)));
        let matched = format!("x@{dots}zz");
        let expected = format!("@{dots}zz~{}", digest("", &matched));
        assert_eq!(scrub(&matched, rules, ""), expected);
    }

    #[test]
    fn phone_tokens_keep_the_first_three_code_points() {
        let rules = PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        assert_eq!(
            scrub("+14155552671", rules, ""),
            format!("+14~{}", digest("", "+14155552671"))
        );
        // The domestic spelling's third code point is the space.
        assert_eq!(
            scrub("+1 (415) 555-2671", rules, ""),
            format!("+1 ~{}", digest("", "+1 (415) 555-2671"))
        );
        // Non-ASCII digits carry their own spelling into the prefix.
        let arabic = "+\u{0661}\u{0662}\u{0663}\u{0664}\u{0665}\u{0666}\u{0667}\u{0668}";
        assert_eq!(
            scrub(arabic, rules, ""),
            format!("+\u{0661}\u{0662}~{}", digest("", arabic))
        );
    }

    #[test]
    fn the_phone_anchoring_is_documented_non_matches() {
        let rules = PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        assert_eq!(
            scrub("read 4096 bytes in 1200 ms", rules, ""),
            "read 4096 bytes in 1200 ms"
        );
        assert_eq!(scrub("+ (415) 555-2671", rules, ""), "+ (415) 555-2671");
        assert_eq!(scrub("+1234567", rules, ""), "+1234567");
        assert_eq!(scrub("+12\u{00b3}45678", rules, ""), "+12\u{00b3}45678"); // No, not Nd
    }

    #[test]
    fn a_class_run_spans_two_numbers_split_by_one_space() {
        let rules = PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        let matched = "+4712345678 1234567890";
        assert_eq!(
            scrub(matched, rules, ""),
            format!("+47~{}", digest("", matched))
        );
    }

    #[test]
    fn the_match_ends_at_the_last_digit_of_the_run() {
        let rules = PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        assert_eq!(
            scrub("call +1 (415) 555-2671 , ok", rules, ""),
            format!("call +1 ~{} , ok", digest("", "+1 (415) 555-2671"))
        );
    }

    #[test]
    fn a_second_plus_starts_the_match() {
        let rules = PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        assert_eq!(
            scrub("+1+4155552671", rules, ""),
            format!("+1+41~{}", digest("", "+4155552671"))
        );
    }

    // --- The domestic matcher (the extension past the source) --------------------

    fn phone_only() -> PiiRules {
        PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        }
    }

    #[test]
    fn domestic_shapes_match_in_every_separator_spelling() {
        for (text, matched) in [
            ("(415) 555-2671", "(415) 555-2671"),
            ("415-555-2671", "415-555-2671"),
            ("415.555.2671", "415.555.2671"),
            ("415 555 2671", "415 555 2671"),
            ("1-415-555-2671", "1-415-555-2671"),
            ("1 (415) 555-2671", "1 (415) 555-2671"),
            ("1 415 555 2671", "1 415 555 2671"),
            ("1415 555 2671", "1415 555 2671"),
        ] {
            // Digest alone: a domestic match has no dialling prefix;
            // its head digits are the area code, so the token keeps
            // none of them (the oracle's `+`-only prefix rule).
            assert_eq!(
                scrub(text, phone_only(), ""),
                format!("~{}", digest("", matched)),
                "{text}"
            );
        }
    }

    #[test]
    fn domestic_matches_skip_leading_spaces_and_spare_trailing_separators() {
        // Digest alone in every token: the head digits are the area
        // code, never echoed.
        assert_eq!(
            scrub("call 415-555-2671 ok", phone_only(), ""),
            format!("call ~{} ok", digest("", "415-555-2671"))
        );
        // A leading structural separator is part of the spelling.
        assert_eq!(
            scrub("x -415-555-2671 , ok", phone_only(), ""),
            format!("x ~{} , ok", digest("", "-415-555-2671"))
        );
        // Extensions survive past the last digit, same as international.
        assert_eq!(
            scrub("415-555-2671 x1234", phone_only(), ""),
            format!("~{} x1234", digest("", "415-555-2671"))
        );
    }

    #[test]
    fn international_tokens_still_carry_the_dialling_prefix() {
        // The `+`-led control for the digest-alone domestic rule: a
        // `+`-led match's first three code points ARE the dialling
        // prefix (coarse, non-identifying) and stay in the token
        // byte-exact, compact and spaced spellings alike. The domestic
        // fix narrowed the prefix rule to the `+`-led branch and must
        // not touch this.
        assert_eq!(
            scrub("+4712345678", phone_only(), ""),
            format!("+47~{}", digest("", "+4712345678"))
        );
        assert_eq!(
            scrub("call +1 (415) 555-2671 ok", phone_only(), ""),
            format!("call +1 ~{} ok", digest("", "+1 (415) 555-2671"))
        );
    }

    #[test]
    fn bare_digit_runs_never_match_even_at_ten_or_eleven() {
        // The documented cut: a bare unseparated digit run is an order
        // number or id; the separator requirement is also what keeps a
        // token's own digest hex unmatchable (strict idempotence).
        for text in [
            "4155552671",
            "14155552671",
            "ref 4155552671 x",
            "id 4155552671 ",
            "order 1234567890 closed",
        ] {
            assert_eq!(scrub(text, phone_only(), ""), text, "{text}");
        }
    }

    #[test]
    fn bare_leading_separator_ids_stay_untouched() {
        // A leading structural separator is absorbed into a real match's
        // span, but it is not a separator BETWEEN digits: the same bare
        // ten- or eleven-digit run behind `-`, `.`, `(`, or `)` is still
        // an id, and the pass returns borrowed identity.
        for text in [
            "order-1234567890",
            "backup-1700000000.tar.gz",
            "v.1234567890",
            "(1234567890)",
            "order-11234567890",
            "order-1234567890 -9876543210",
        ] {
            assert_eq!(scrub(text, phone_only(), ""), text, "{text}");
            assert!(
                matches!(scrub_pii(text, phone_only(), ""), Cow::Borrowed(_)),
                "{text}"
            );
        }
    }

    #[test]
    fn a_bare_id_bridged_to_a_real_number_lets_only_the_number_scrub() {
        // The group re-cut probes each group between its own first and
        // last digit: the separator-free leading group stays out while
        // the real number beside it still scrubs, and the output is a
        // fixed point.
        let once = scrub("order-1234567890 555-123-4567", phone_only(), "");
        assert_eq!(
            once,
            format!("order-1234567890 ~{}", digest("", "555-123-4567"))
        );
        assert!(matches!(
            scrub_pii(&once, phone_only(), ""),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn absorbed_leading_separators_still_match_around_internal_separators() {
        // The controls the narrower probe must not disturb: an absorbed
        // leading separator plus a separator between digits is a phone,
        // and an unspaced extension still survives past the last digit.
        for (text, matched) in [
            ("(415)5551234", "(415)5551234"),
            ("x -415-555-2671", "-415-555-2671"),
            ("call 415-555-2671 ok", "415-555-2671"),
        ] {
            assert_eq!(
                scrub(text, phone_only(), ""),
                text.replace(matched, &format!("~{}", digest("", matched))),
                "{text}"
            );
        }
        for (text, suffix) in [
            ("555-123-4567x100", "x100"),
            ("555-123-4567ext100", "ext100"),
        ] {
            assert_eq!(
                scrub(text, phone_only(), ""),
                format!("~{}{suffix}", digest("", "555-123-4567")),
                "{text}"
            );
        }
    }

    #[test]
    fn the_width_discipline_rejects_nine_twelve_and_wrong_eleven() {
        for text in [
            "415-555-267",               // nine digits
            "415-555-267123",            // twelve: an id, not a phone
            "415-555-2671-555-123-4567", // twenty in ONE run: an id
            "915-555-26712",             // eleven, but not led by ASCII '1'
        ] {
            assert_eq!(scrub(text, phone_only(), ""), text, "{text}");
        }
        // Eleven in Nd digits whose first is the Arabic-Indic ONE, not
        // the ASCII '1': not the NANP trunk-prefix shape.
        let arabic_eleven = "\u{0661}\u{0661}\u{0665} \u{0665}\u{0665}\u{0665} \u{0662}\u{0666}\u{0667}\u{0661}\u{0662}";
        assert_eq!(scrub(arabic_eleven, phone_only(), ""), arabic_eleven);
    }

    #[test]
    fn unicode_nd_digits_spell_domestic_numbers() {
        // Ten Arabic-Indic digits, space-separated: a domestic match
        // whose token is the digest alone, no Nd digit echoed ahead of
        // the `~`; the script changes the digest input, not the rule.
        let arabic =
            "\u{0664}\u{0661}\u{0665} \u{0665}\u{0665}\u{0665} \u{0662}\u{0666}\u{0667}\u{0661}";
        assert_eq!(
            scrub(arabic, phone_only(), ""),
            format!("~{}", digest("", arabic))
        );
    }

    #[test]
    fn a_plus_before_a_run_is_international_territory_never_domestic() {
        // Ten digits behind a + is the INTERNATIONAL match; a separator
        // right after the +, or a run too short for the {6,} middle, is
        // the source's documented non-match — never a domestic fallback.
        assert_eq!(
            scrub("+415-555-2671", phone_only(), ""),
            format!("+41~{}", digest("", "+415-555-2671"))
        );
        assert_eq!(
            scrub("+ (415) 555-2671", phone_only(), ""),
            "+ (415) 555-2671"
        );
        assert_eq!(scrub("+415-555", phone_only(), ""), "+415-555");
    }

    #[test]
    fn a_long_spelling_matches_on_seven_digits() {
        // The regex's {6,} middle counts separators: the run
        // "1 415 555 " holds seven digits across nine class chars, and
        // its last digit sits at the eighth char or beyond — a match,
        // the exact shape the parity corpus catches when an email pass
        // eats a phone piece's tail digits.
        let matched = "+1 415 555";
        assert_eq!(
            scrub("ring +1 415 555 now", phone_only(), ""),
            format!("ring +1 ~{} now", digest("", matched))
        );
        // The short spelling of the same seven digits never matches.
        assert_eq!(scrub("+1415555", phone_only(), ""), "+1415555");
    }

    #[test]
    fn two_domestic_matches_with_a_break_both_scrub() {
        let (a, b) = ("415-555-2671", "415-555-2672");
        assert_eq!(
            scrub("415-555-2671, 415-555-2672", phone_only(), ""),
            format!("~{}, ~{}", digest("", a), digest("", b))
        );
    }

    #[test]
    fn an_email_token_domain_that_spells_a_number_is_re_tokenized() {
        // The documented over-redaction corner: the email pass tokens
        // the whole address, and the phone pass re-tokens the domestic
        // shape the DOMAIN spelled (the dot between the digit groups is
        // the separator that makes it matchable; digits before a final
        // ".co" alone are not). Safe direction; converges.
        let matched = "user@555.1234567.co";
        let once = scrub(matched, PiiRules::BOTH, "");
        assert_eq!(
            once,
            format!("@~{}.co~{}", digest("", "555.1234567"), digest("", matched))
        );
        let twice = scrub(&once, PiiRules::BOTH, "");
        assert!(matches!(
            scrub_pii(&twice, PiiRules::BOTH, ""),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn a_match_start_glued_to_hex_or_tilde_is_an_identifier_fragment() {
        // The clean-boundary rule: a domestic match's first char may not
        // be glued to neither `~` nor a lowercase a-f — the token-interior
        // alphabet (hex a-f + `~`, exactly; NOT "letters" in general) —
        // so a run starting inside a token's digest can never flow out
        // into following text and compose a fresh "number" out of hex
        // digits.
        for text in [
            "job255128-4096",
            "value~255-123-4567",
            "ref c415-555-2671",
            "ref a415-555-2671",
            "ref f415-555-2671",
        ] {
            assert_eq!(scrub(text, phone_only(), ""), text, "{text}");
        }
        // A clean boundary is anything else — g/z, uppercase A-F, and
        // every word-separated spelling. Only lowercase a-f and `~` are
        // dirty by design. The tokens are the digest alone (domestic:
        // no prefix, the head digits are the area code).
        for (text, matched, prefix_glue) in [
            ("jobg415-555-2671", "415-555-2671", "jobg"),
            ("jobz415-555-2671", "415-555-2671", "jobz"),
            ("jobG415-555-2671", "415-555-2671", "jobG"),
            ("jobA415-555-2671", "415-555-2671", "jobA"),
            ("jobF415-555-2671", "415-555-2671", "jobF"),
        ] {
            assert_eq!(
                scrub(text, phone_only(), ""),
                format!("{prefix_glue}~{}", digest("", matched)),
                "{text}"
            );
        }
        assert_eq!(
            scrub("item 415-555-2671", phone_only(), ""),
            format!("item ~{}", digest("", "415-555-2671"))
        );
    }

    #[test]
    fn an_email_tokens_digest_cannot_compose_a_domestic_number() {
        // The parity suite's falsifier, verbatim: three adjacent
        // addresses whose email pass leaves tokens whose digest tails
        // plus the following numbers could spell ten-digit runs — the
        // clean-boundary rule keeps the phone pass off them, exactly
        // two email tokens fire, and the numbers survive untouched.
        let text = "fungai.chetima@example.comfungai.chetima@example.com\
fungai.chetima@example.comread 4096 bytes in 1200 ms";
        let once = scrub(text, PiiRules::BOTH, "");
        assert_eq!(once.matches('~').count(), 2, "{once}");
        assert!(once.ends_with(" 4096 bytes in 1200 ms"), "{once}");
        let twice = scrub(&once, PiiRules::BOTH, "");
        assert!(matches!(
            scrub_pii(&twice, PiiRules::BOTH, ""),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn an_email_token_is_a_breaker_before_an_adjacent_domestic_number() {
        // The email pass emits `@domain~<12hex>`; the digest tail
        // must not compose with a following domestic number into one
        // spent-whole run (silent under-redaction). The token is a
        // breaker: each number scrubs exactly, and the output converges.
        for (text, matched) in [
            (
                "candidate ada+tag@azx.io 415-555-2671 no answer",
                "415-555-2671",
            ),
            ("fungai.chetima@example.com-415-555-2671", "-415-555-2671"),
        ] {
            let once = scrub(text, PiiRules::BOTH, "");
            assert!(
                !once.contains(matched),
                "digest tail swallowed the adjacent number in {once:?}"
            );
            assert!(
                once.contains(&format!("~{}", digest("", matched))),
                "the number did not scrub exactly in {once:?}"
            );
            let twice = scrub(&once, PiiRules::BOTH, "");
            assert!(
                matches!(scrub_pii(&twice, PiiRules::BOTH, ""), Cow::Borrowed(_)),
                "no convergence in {twice:?}"
            );
        }
    }

    #[test]
    fn phone_only_stays_strictly_idempotent_with_domestic_matches() {
        let once = scrub("(415) 555-2671 415-555-2672 +14155552673", phone_only(), "");
        assert!(matches!(
            scrub_pii(&once, phone_only(), ""),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn phone_only_is_idempotent_on_leading_one_bridged_domestic_runs() {
        for (text, expected) in [
            (
                "(1234567889) 0 555-123-4567",
                format!(
                    "~{} ~{}",
                    digest("", "(1234567889) 0"),
                    digest("", "555-123-4567")
                ),
            ),
            (
                "1234567889 0 555-123-4567",
                format!(
                    "~{} ~{}",
                    digest("", "1234567889 0"),
                    digest("", "555-123-4567")
                ),
            ),
            (
                "order-123azxdev_ (1234567889) 0 555-123-4567 (415)5551234",
                format!(
                    "order-123azxdev_ ~{} ~{} ~{}",
                    digest("", "(1234567889) 0"),
                    digest("", "555-123-4567"),
                    digest("", "(415)5551234")
                ),
            ),
        ] {
            let once = scrub(text, phone_only(), "");
            assert!(
                matches!(scrub_pii(&once, phone_only(), ""), Cow::Borrowed(_)),
                "phone-only is not idempotent on {text:?}: pass1={once:?}, pass2={:?}",
                scrub(&once, phone_only(), "")
            );
            assert_eq!(once, expected, "unexpected pass-1 scrub for {text:?}");
        }
    }

    #[test]
    fn phone_only_is_idempotent_on_leading_one_non_phone_shape_bridged_runs() {
        for (text, expected) in [
            (
                "1999-01-15 12 0 555-123-4567",
                format!(
                    "~{} ~{}",
                    digest("", "1999-01-15 12 0"),
                    digest("", "555-123-4567")
                ),
            ),
            (
                "127.0.0.1 8080 0 555-123-4567",
                format!(
                    "~{} ~{}",
                    digest("", "127.0.0.1 8080 0"),
                    digest("", "555-123-4567")
                ),
            ),
            (
                "192.168.100.1 - 0 555-123-4567",
                format!(
                    "~{} ~{}",
                    digest("", "192.168.100.1 - 0"),
                    digest("", "555-123-4567")
                ),
            ),
        ] {
            let once = scrub(text, phone_only(), "");
            assert!(
                matches!(scrub_pii(&once, phone_only(), ""), Cow::Borrowed(_)),
                "phone-only is not idempotent on {text:?}: pass1={once:?}, pass2={:?}",
                scrub(&once, phone_only(), "")
            );
            assert_eq!(once, expected, "unexpected pass-1 scrub for {text:?}");
        }
    }

    #[test]
    fn phone_only_preserves_the_prefix_a_rejected_leading_one_group_grew_from() {
        // The growth past a rejected leading-`1` 10-digit group must not
        // corrupt the non-phone prefix it grew from: an overshoot at the
        // 12th digit re-anchors past the rejected group (the bridge space
        // re-records the rewind anchor), never into it, and the count
        // then never completes.
        for text in ["1999-01-15 12 4567-8901", "127.0.0.1 8080 456-789"] {
            assert_eq!(scrub(text, phone_only(), ""), text, "{text}");
        }
    }

    #[test]
    fn phone_only_spends_a_dirty_start_leading_one_group_bridging_a_phone() {
        // A dirty-start leading-`1` 10-digit group cannot grow into the
        // 11-digit shape (the clean start cannot change by growing), so
        // the rejection is spent and the bridged group still scrubs whole.
        // Without the clean-start guard the dirty group would stay unspent,
        // grow to eleven rejected digits, and leak `15-555-2671`.
        let text = "a1234567890 4 15-555-2671";
        let once = scrub(text, phone_only(), "");
        assert_eq!(
            once,
            format!("a1234567890 ~{}", digest("", "4 15-555-2671"))
        );
        assert!(
            matches!(scrub_pii(&once, phone_only(), ""), Cow::Borrowed(_)),
            "phone-only is not idempotent on {text:?}: pass1={once:?}, pass2={:?}",
            scrub(&once, phone_only(), "")
        );
    }

    #[test]
    fn the_email_pass_runs_before_the_phone_pass() {
        // One email whose local part is a whole E.164 number: the email
        // rule eats it, and nothing remains for the phone rule.
        let matched = "user+14155552671@example.com";
        assert_eq!(
            scrub(matched, PiiRules::BOTH, ""),
            format!("@example.com~{}", digest("", matched))
        );
    }

    #[test]
    fn the_default_salt_is_not_the_unsalted_digest() {
        let unsalted = scrub("a@b.co", PiiRules::BOTH, "");
        let default = scrub("a@b.co", PiiRules::BOTH, DEFAULT_SALT);
        assert_ne!(unsalted, default);
        assert_eq!(default, format!("@b.co~{}", digest(DEFAULT_SALT, "a@b.co")));
    }

    #[test]
    fn phone_only_is_strictly_idempotent() {
        let rules = PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        let once = scrub("+14155552671 +14155552672", rules, "");
        assert!(matches!(scrub_pii(&once, rules, ""), Cow::Borrowed(_)));
    }

    #[test]
    fn adjacent_email_matches_re_fire_once_then_converge() {
        let rules = PiiRules {
            email: true,
            phone: false,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        let once = scrub("a@b.co9@x.yz", rules, "");
        let twice = scrub(&once, rules, "");
        assert_ne!(once, twice);
        assert!(matches!(scrub_pii(&twice, rules, ""), Cow::Borrowed(_)));
    }

    #[test]
    fn a_match_followed_by_an_unmatched_at_run_re_fires_once() {
        // The corner's second shape: "x@b.co" consumed the local-part
        // material before the second `@`, so "@w.vu" never matched on
        // its own — but the first token's digest hex is local-part
        // material, and pass two fires on [hex + "@w.vu"].
        let rules = PiiRules {
            email: true,
            phone: false,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        let once = scrub("x@b.co@w.vu", rules, "");
        let twice = scrub(&once, rules, "");
        assert_ne!(once, twice);
        assert!(matches!(scrub_pii(&twice, rules, ""), Cow::Borrowed(_)));
    }

    #[test]
    fn adjacent_embedded_email_match_converges() {
        // Adjacent email matches (`A@a.Az.A@a.Az`) where the second span's
        // string (`.A@a.Az`) embeds the first's (`A@a.Az`): pin exact
        // tokens, convergence, and phone-only identity (no digits, so the
        // phone pass must stay borrowed).
        let once = scrub("A@a.Az.A@a.Az", PiiRules::BOTH, "");
        assert_eq!(
            once,
            format!(
                "@a.Az~{}@a.Az~{}",
                digest("", "A@a.Az"),
                digest("", ".A@a.Az")
            )
        );
        let twice = scrub(&once, PiiRules::BOTH, "");
        assert!(
            matches!(scrub_pii(&twice, PiiRules::BOTH, ""), Cow::Borrowed(_)),
            "no convergence in {twice:?}"
        );
        assert!(matches!(
            scrub_pii("A@a.Az.A@a.Az", phone_only(), ""),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn tokens_are_fixed_points() {
        for token in [
            format!("@b.co~{}", digest("", "a@b.co")),
            format!("+14~{}", digest("", "+14155552671")),
            format!("+1 ~{}", digest("", "+1 (415) 555-2671")),
        ] {
            assert!(
                matches!(scrub_pii(&token, PiiRules::BOTH, ""), Cow::Borrowed(_)),
                "{token}"
            );
        }
    }

    #[test]
    fn the_nd_table_agrees_with_the_ascii_fast_path() {
        for b in b'0'..=b'9' {
            assert!(is_nd(b as char));
        }
        for b in b'a'..=b'z' {
            assert!(!is_nd(b as char));
        }
        // One representative per script beyond ASCII, plus the non-Nd
        // numerics that must never match.
        for c in '\u{0660}'..='\u{0669}' {
            assert!(is_nd(c), "Arabic-Indic {c:?}");
        }
        assert!(is_nd('\u{0966}')); // Devanagari
        assert!(is_nd('\u{FF10}')); // fullwidth
        assert!(is_nd('\u{1D7CE}')); // mathematical bold
        assert!(is_nd('\u{1E950}')); // Adlam
        assert!(is_nd('\u{1FBF7}')); // segmented digit seven: Nd, not No
        assert!(!is_nd('\u{00B2}')); // superscript two: No
        assert!(!is_nd('\u{2169}')); // Roman numeral: Nl
        // Table hygiene: sorted, non-overlapping, and the committed
        // Unicode 16.0.0 count (760). The per-interpreter exhaustive pin
        // lives in tests/test_scrub_pii.py::TestNdExhaustive (unicodedata
        // as oracle, observed through `+`-anchored matches).
        assert_eq!(ND_RANGES.len(), 71);
        let mut total = 0u32;
        let mut prev_hi = 0u32;
        for &(lo, hi) in &ND_RANGES {
            assert!(lo <= hi, "{lo:#X}..={hi:#X}");
            assert!(lo > prev_hi, "unsorted/overlapping at {lo:#X}");
            total += hi - lo + 1;
            prev_hi = hi;
        }
        assert_eq!(total, 760);
        assert!(!is_nd('\u{FF0B}')); // fullwidth plus: not a digit
        assert!(!is_nd('~'));
        assert!(!is_nd('+'));
    }

    // --- The keys rule (the credential extension past the source) --------

    fn keys_only() -> PiiRules {
        PiiRules {
            email: false,
            phone: false,
            keys: true,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        }
    }

    /// A deterministic 62-char-alphabet cycle, letters-only below 53: no
    /// accidental contact shape rides inside a battery key.
    fn key_tail(n: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        (0..n)
            .map(|i| ALPHABET[i % ALPHABET.len()] as char)
            .collect()
    }

    const JWT: &str = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\
eyJzdWIiOiIxMjM0NTY3ODkwIn0.\
dozjgNryP4J3jVmNHc0FKW3YtV9zZ2YwXqR8uT1aB5cDe";

    /// An AWS-tail cycle: uppercase letters and digits only (the
    /// access-key ID alphabet — no lowercase anywhere in it).
    fn aws_tail(n: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        (0..n)
            .map(|i| ALPHABET[i % ALPHABET.len()] as char)
            .collect()
    }

    /// An Azure-tail cycle: the connection-string secret alphabet.
    fn azure_tail(n: usize) -> String {
        const ALPHABET: &[u8] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=";
        (0..n)
            .map(|i| ALPHABET[i % ALPHABET.len()] as char)
            .collect()
    }

    /// A PEM block: the BEGIN marker with algorithm words, base64 body
    /// lines (contact-inert by construction — no separators, no `@`),
    /// and the END marker with the same words.
    fn pem_block(words: &str) -> String {
        pem_block_close(words, " PRIVATE KEY")
    }

    /// The same span with a chosen label close: the PGP family spells
    /// ` PRIVATE KEY BLOCK` before the closing dashes.
    fn pem_block_close(words: &str, close: &str) -> String {
        format!(
            "-----BEGIN {words}{close}-----\n\
             MIIEpAIBAAKCAQEA7b\n\
             qY4sLk2MnOpQrStUvW\n\
             xYz0123456789ABCD\n\
             -----END {words}{close}-----"
        )
    }

    fn key_vectors() -> Vec<(String, &'static str)> {
        let t48 = key_tail(48);
        vec![
            (format!("sk-{t48}"), "sk-"),
            (format!("sk-proj-{t48}"), "sk-proj-"),
            (format!("sk-svcacct-{t48}"), "sk-svcacct-"),
            (format!("sk-ant-api03-{}", key_tail(95)), "sk-ant-"),
            (format!("AIza{}", key_tail(35)), "AIza"),
            (format!("fw-{t48}"), "fw-"),
            (format!("fw_{t48}"), "fw_"),
            (format!("ak-{t48}"), "ak-"),
            (format!("wk-{t48}"), "wk-"),
            (format!("ghp_{}", key_tail(36)), "ghp_"),
            (format!("gho_{}", key_tail(36)), "gho_"),
            (format!("ghu_{}", key_tail(36)), "ghu_"),
            (format!("ghs_{}", key_tail(36)), "ghs_"),
            (format!("ghr_{}", key_tail(36)), "ghr_"),
            (format!("glpat-{}", key_tail(20)), "glpat-"),
            (format!("glwt-{}", key_tail(20)), "glwt-"),
            (format!("glffct-{}", key_tail(20)), "glffct-"),
            (
                format!("_gitlab_session={}", azure_tail(44)),
                "_gitlab_session=",
            ),
            (format!("github_pat_{}", key_tail(22)), "github_pat_"),
            (format!("azxdev_{}", key_tail(20)), "azxdev_"),
            (format!("wd-{}", key_tail(43)), "wd-"),
            // The minted gateway bands: the legacy unconditional 43+ `w-`
            // run, the guarded 32..=42 `w-` band, and every `wa-` width.
            (format!("w-{}", key_tail(43)), "w-"),
            (format!("w-{}", key_tail(32)), "w-"),
            ("w-AbCdEf0123456789_GhIjKlMnOpQrStUv".to_string(), "w-"),
            (format!("wa-{}", key_tail(32)), "wa-"),
            ("wa-AbCdEf0123456789_GhIjKlMnOpQrStUv".to_string(), "wa-"),
            (format!("wa-{}", key_tail(43)), "wa-"),
            // A realistic `secrets.token_urlsafe(24)`: exactly 32 chars,
            // mixed case, digits, no separators.
            ("w-Xq7rT2pL9vB4nM8kZ1sD6fG3hJ5cW0aE".to_string(), "w-"),
            (format!("cn-{}", key_tail(20)), "cn-"),
            // The Cennan segmented PAT: exactly 12 + `.` + 43+.
            (format!("cn-{}.{}", key_tail(12), key_tail(43)), "cn-"),
            // The 17-character Airtable ID plus the 64-hex secret.
            (
                format!("pat{}.{}", key_tail(14), "0123456789abcdef".repeat(4)),
                "pat",
            ),
            (format!("SG.{}.{}", key_tail(22), key_tail(43)), "SG."),
            (format!("whsec_{}", key_tail(24)), "whsec_"),
            (format!("whsk_{}", key_tail(24)), "whsk_"),
            (format!("hf_{}", key_tail(20)), "hf_"),
            (format!("gsk_{}", key_tail(20)), "gsk_"),
            (format!("npm_{}", key_tail(36)), "npm_"),
            (format!("pypi-AgE{}", key_tail(50)), "pypi-AgE"),
            (format!("sk_live_{}", key_tail(24)), "sk_live_"),
            (format!("rk_test_{}", key_tail(24)), "rk_test_"),
            // Slack's cited section grammar (digit sections + alnum final
            // run), assembled at runtime.
            (
                "xoxb".to_string() + "-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv",
                "xoxb",
            ),
            (JWT.to_string(), "Bearer"),
            // Split across the concatenation: the joined shape trips
            // push protection (Amazon's documented example, not a
            // secret).
            ("AKIA".to_string() + "IOSFODNN7EXAMPLE", "AKIA"),
            (format!("ASIA{}", aws_tail(16)), "ASIA"),
            (format!("A3T{}", aws_tail(17)), "A3T"),
            (format!("AROA{}", aws_tail(16)), "AROA"),
            (format!("AGPA{}", aws_tail(16)), "AGPA"),
            (format!("xai-{}", key_tail(20)), "xai-"),
            (format!("ya29.{}", key_tail(20)), "ya29."),
            (pem_block("RSA"), "PEM"),
            (pem_block_close("PGP", " PRIVATE KEY BLOCK"), "PEM"),
            // RFC 7468 §4's PKCS#8 label: zero algorithm words.
            (
                "-----BEGIN PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7b\n-----END PRIVATE KEY-----"
                    .to_string(),
                "PEM",
            ),
            (format!("AccountKey={}", azure_tail(44)), "AccountKey="),
        ]
    }

    #[test]
    fn every_key_family_scrubs_with_its_verbatim_prefix() {
        for (key, prefix) in key_vectors() {
            assert_eq!(
                scrub(&key, keys_only(), ""),
                format!("{prefix}~{}", digest("", &key)),
                "{key}"
            );
            // The full pipeline composes identically: keys first, and no
            // contact shape rides inside a battery key.
            assert_eq!(
                scrub(&key, PiiRules::BOTH, ""),
                format!("{prefix}~{}", digest("", &key))
            );
        }
    }

    #[test]
    fn key_non_matches_stay_identity() {
        let t48 = key_tail(48);
        // Letters-only hex tails (`a`-`f`): no near-miss composes a
        // domestic phone run, so each shape is inert to EVERY rule.
        let hex64 = "abcdef".repeat(10) + "abcd";
        let hex48 = "abcdef".repeat(8);
        for text in [
            format!("sk-{}", key_tail(19)),  // one under
            "sk-".to_string(),               // the bare prefix
            format!("SKI-{t48}"),            // uppercase
            format!("AIza{}", key_tail(34)), // one under
            format!("ghp_{}", key_tail(35)), // one under
            format!("gho_{}", key_tail(35)),
            format!("ghu_{}", key_tail(35)),
            format!("ghs_{}", key_tail(35)),
            format!("ghr_{}", key_tail(35)),
            format!("glpat-{}", key_tail(19)),
            format!("github_pat_{}", key_tail(21)),
            format!("azxdev_{}", key_tail(19)),
            format!("wd-{}", key_tail(42)),
            format!("w-{}", key_tail(31)),
            format!("wa-{}", key_tail(31)),
            // The urlsafe guard's own negatives: kebab slugs at the 32..=42
            // `w-` band and at every `wa-` width, a Title-Case slug, a
            // CamelCase identifier, an ISO timestamp, a mixed-case UUID, a
            // 32-hex digest, and a left-hyphenated head.
            "wa-north-west-energy-rfp-2026-annual".to_string(),
            "w-2026-annual-report".to_string(),
            "wa-state-department-of-ecology-2026".to_string(),
            "wa-State-Department-Of-Ecology-2026".to_string(),
            "w-Project-Alpha-Deployment-Cfg-001".to_string(),
            "wa-WashingtonStateDeptOfEcologyWaAb".to_string(),
            "wa-north-west-energy-rfp-2026-annual-report-final".to_string(),
            "w-2026-12-13T10-20-30Z-utc-stamp-1".to_string(),
            "wa-550E8400-e29B-41D4-A716-446655440000".to_string(),
            "w-0123456789abcdef0123456789abcdef".to_string(),
            "foo-wa-AbCdEf0123456789_GhIjKlMnOpQrStUv".to_string(),
            format!("cn-{}", key_tail(19)),
            // The segmented Cennan grammar's own near misses: 11 and 13
            // leading chars, a 42-char secret.
            format!("cn-{}.{}", key_tail(11), key_tail(43)),
            format!("cn-{}.{}", key_tail(13), key_tail(43)),
            format!("cn-{}.{}", key_tail(12), key_tail(42)),
            // The new vendor grammars' one-under tails.
            format!("pat{}.{}", key_tail(13), hex64),
            format!("pat{}.{}", key_tail(14), hex48),
            format!("SG.{}.{}", key_tail(21), key_tail(43)),
            format!("SG.{}.{}", key_tail(22), key_tail(42)),
            format!("whsec_{}", key_tail(23)),
            format!("whsk_{}", key_tail(23)),
            format!("hf_{}", key_tail(19)),
            format!("gsk_{}", key_tail(19)),
            format!("npm_{}", key_tail(35)),
            format!("pypi-AgE{}", key_tail(49)),
            format!("sk_live_{}", key_tail(23)),
            // Identifier-shaped prose the alnum-only tails reject.
            "hf_model_checkpoint_dir".to_string(),
            "gsk_api_key_value".to_string(),
            format!("fw-{}", key_tail(19)),
            format!("ak-{}", key_tail(19)),
            format!("wk-{}", key_tail(19)),
            format!("AKIA{}", aws_tail(15)), // one under the access-key ID
            format!("akia{}", aws_tail(16)), // lowercase: not the prefix
            format!("ASIA{}", aws_tail(15)),
            format!("A3T{}", aws_tail(16)), // one under (17): 19 total
            format!("AROA{}", aws_tail(15)), // one under
            format!("aroa{}", aws_tail(16)), // lowercase: not the prefix
            format!("glwt-{}", key_tail(19)),
            format!("glffct-{}", key_tail(19)),
            // The Google refresh-token spelling: documented exclusion —
            // the one family head that would end in an Nd digit (see the
            // table doc): a phone number and a refresh token in one
            // space-bridged run would compose a phone match through the
            // token's own head.
            format!("1//{}", key_tail(20)),
            format!("x1//{}", key_tail(20)), // mid-token prefix
            format!("_gitlab_session={}", azure_tail(39)), // one under
            format!("_GITLAB_SESSION={}", azure_tail(44)), // uppercase: not the prefix
            format!("xai-{}", key_tail(19)),
            "XAI-".to_string() + &key_tail(20),
            format!("ya29.{}", key_tail(19)),
            "YA29.".to_string() + &key_tail(20),
            format!("AccountKey={}", azure_tail(39)),
            "Accountkey=".to_string() + &azure_tail(44),
            format!("xAKIA{}", aws_tail(16)),   // mid-token prefix
            format!("xgho_{}", key_tail(36)),   // mid-token prefix
            format!("xglpat-{}", key_tail(20)), // mid-token prefix
            format!("xxai-{}", key_tail(20)),
            format!("xya29.{}", key_tail(20)),
            format!("xAccountKey={}", azure_tail(40)),
            {
                let full = pem_block("RSA");
                full[..full.len() - "-----END RSA PRIVATE KEY-----".len()].to_string()
            }, // unterminated BEGIN
            // Mismatched words: the first verifying END wins, a
            // mismatched one is skipped.
            pem_block("RSA").replace(
                "-----END RSA PRIVATE KEY-----",
                "-----END EC PRIVATE KEY-----",
            ), // mismatched words
            // The bare PKCS#8 label is a MATCH now (RFC 7468 §4), so it
            // is a positive vector; the doubled-space / hyphen /
            // underscore labels below stay refused (the zero-word arm
            // needs the head at the exact close position).
            "-----begin rsa private key-----\nMIIEpAIBAAKCAQEA7b\n-----end rsa private key-----"
                .to_string(), // lowercase markers
            "-----BEGIN RSA  PRIVATE KEY-----\nMIIE\n-----END RSA  PRIVATE KEY-----".to_string(), // doubled space
            "-----BEGIN RSA-EC PRIVATE KEY-----\nMIIE\n-----END RSA-EC PRIVATE KEY-----"
                .to_string(), // hyphen word
            "-----BEGIN RSA_EC PRIVATE KEY-----\nMIIE\n-----END RSA_EC PRIVATE KEY-----"
                .to_string(), // underscore word
            format!("xak-{t48}"), // mid-token prefix (the boundary rule)
            "bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.c2ln".to_string(), // lowercase marker
            // The non-secret cursor class: eyJ-shaped, never behind Bearer.
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.c2ln.dozj".to_string(),
            // Two segments only.
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.c2ln".to_string(),
            // The degenerate first segment (no charset char after eyJ).
            "Bearer eyJ.a.b.c".to_string(),
            // An empty middle segment (the double dot).
            "Bearer eyJhbGciOiJIUzI1Ni..dozjgNryP4J3".to_string(),
        ] {
            assert!(
                matches!(scrub_pii(&text, PiiRules::BOTH, ""), Cow::Borrowed(_)),
                "{text}"
            );
        }
    }

    #[test]
    fn the_w_and_wa_bands_apply_the_guard_at_the_documented_edges() {
        // The band is the tail's maximal-run width, and the guard is what
        // separates a random token from a slug at that width.
        let slug42 = "a-".repeat(21); // 42 bytes, all lowercase segments
        assert_eq!(slug42.len(), 42);
        for (head, tail) in [("w-", slug42.as_str()), ("wa-", slug42.as_str())] {
            let text = format!("{head}{tail}");
            assert!(
                matches!(scrub_pii(&text, keys_only(), ""), Cow::Borrowed(_)),
                "{text}"
            );
        }
        // The same 42-byte width carrying a random-looking tail matches in
        // both bands (the former `w-` 42-char negative is now a positive).
        for head in ["w-", "wa-"] {
            for width in [32, 42, 43] {
                let key = format!("{head}{}", key_tail(width));
                assert_eq!(
                    scrub(&key, keys_only(), ""),
                    format!("{head}~{}", digest("", &key)),
                    "{head} at {width}"
                );
            }
        }
        // Legacy backward compatibility: a 43+ `w-` tail stays unconditional
        // whatever it spells, while `wa-` guards that same slug away. The
        // all-lowercase, all-hex 43-byte floor would fail the guard, so it
        // pins the exact unconditional boundary rather than passing through it.
        let legacy_floor = format!("w-{}", "a".repeat(43));
        assert_eq!(
            scrub(&legacy_floor, keys_only(), ""),
            format!("w-~{}", digest("", &legacy_floor))
        );
        let legacy_slug = "north-west-energy-rfp-2026-annual-report-final";
        let legacy = format!("w-{legacy_slug}");
        assert_eq!(
            scrub(&legacy, keys_only(), ""),
            format!("w-~{}", digest("", &legacy))
        );
        let guarded = format!("wa-{legacy_slug}");
        assert!(matches!(
            scrub_pii(&guarded, keys_only(), ""),
            Cow::Borrowed(_)
        ));
        // The guarded run inherits the PEM carve-out: an armor head right
        // after a guarded tail still anchors, so the block redacts whole
        // instead of being swallowed by the tail.
        let pem = pem_block("RSA");
        let with_pem = format!("wa-{}{pem}", "aA1z".repeat(8));
        let scrubbed = scrub(&with_pem, keys_only(), "");
        assert!(scrubbed.contains("PEM~"), "{scrubbed}");
        assert!(!scrubbed.contains("MIIEpAIBAAKCAQEA7b"), "{scrubbed}");
    }

    /// A reproducible xorshift64 for the seeded corpus test: no randomness
    /// crate is a dependency, and one fixed seed makes every case replayable.
    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    #[test]
    fn a_seeded_corpus_of_urlsafe_tokens_matches_and_slug_corpora_do_not() {
        // Simulated `secrets.token_urlsafe(24)` output: exactly 32 base64url
        // chars. The `aB1` opening guarantees the case mix and digit a real
        // token almost always has, so the corpus does not depend on the
        // guard's documented ~1e-5 miss on a uniform draw; the 29 random
        // chars keep the breadth. The seed is fixed, so a recall regression
        // turns this red rather than a rare sample turning it flaky.
        const BASE64URL: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..600 {
            for head in ["w-", "wa-"] {
                let mut tail = String::from("aB1");
                tail.extend((0..29).map(|_| {
                    BASE64URL[(xorshift(&mut state) % BASE64URL.len() as u64) as usize] as char
                }));
                let key = format!("{head}{tail}");
                assert_eq!(
                    scrub(&key, keys_only(), ""),
                    format!("{head}~{}", digest("", &key)),
                    "{key}"
                );
            }
        }
        // The slug battery: lowercase and Title-Case kebab identifiers at the
        // guarded widths. Neither carries a segment-internal uppercase beside
        // a lowercase letter, so neither matches.
        const WORDS: &[&str] = &[
            "north",
            "west",
            "energy",
            "report",
            "annual",
            "deployment",
            "ecology",
        ];
        let mut state = 0x0123_4567_89AB_CDEFu64;
        for _ in 0..400 {
            let mut words = Vec::new();
            let mut width = 0usize;
            while width < 32 {
                let word = WORDS[(xorshift(&mut state) % WORDS.len() as u64) as usize];
                width += word.len() + usize::from(!words.is_empty());
                words.push(word);
            }
            let lower = words.join("-");
            assert!(
                (32..=42).contains(&lower.len()),
                "seeded slug width {} falls outside w-'s guarded band: {lower}",
                lower.len()
            );
            let title = words
                .iter()
                .map(|w| {
                    let mut chars = w.chars();
                    chars
                        .next()
                        .map(|f| f.to_ascii_uppercase())
                        .into_iter()
                        .chain(chars)
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("-");
            for slug in [&lower, &title] {
                for head in ["w-", "wa-"] {
                    let text = format!("{head}{slug}");
                    assert!(
                        matches!(scrub_pii(&text, keys_only(), ""), Cow::Borrowed(_)),
                        "{text}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_fourth_jwt_segment_survives_the_three_segment_grammar() {
        // The grammar is exactly three maximal runs: `Bearer eyJa.b.c.d`
        // scrubs through the third segment and `.d` survives (the tail
        // beyond the match is not the grammar's business).
        assert_eq!(
            scrub("Bearer eyJa.b.c.d", keys_only(), ""),
            format!("Bearer~{}.d", digest("", "Bearer eyJa.b.c"))
        );
    }

    #[test]
    fn the_longest_prefix_wins_and_falls_through() {
        // `sk-ant-` outranks bare `sk-` when its own grammar holds...
        let key = format!("sk-ant-{}", key_tail(40));
        assert_eq!(
            scrub(&key, keys_only(), ""),
            format!("sk-ant-~{}", digest("", &key))
        );
        // ...and one under the Anthropic minimum falls through to the
        // bare `sk-` family, whose tail swallows the `ant-` spelling.
        let short = format!("sk-ant-{}", key_tail(19));
        assert_eq!(
            scrub(&short, keys_only(), ""),
            format!("sk-~{}", digest("", &short))
        );
    }

    #[test]
    fn a_prefix_glued_to_a_charset_char_is_mid_token() {
        let first = scrub(&format!("sk-{}", key_tail(48)), keys_only(), "");
        let second = format!("ghp_{}", key_tail(36));
        // A key glued to a preceding word (`xak-...`) is that token's
        // fragment; a key glued to a token's digest hex is mid-token the
        // same way — conservative, and what keeps the pass idempotent
        // against composed input. Word-separated keys both fire.
        assert_eq!(
            scrub(&format!("xak-{}", key_tail(48)), keys_only(), ""),
            format!("xak-{}", key_tail(48))
        );
        assert_eq!(
            scrub(&format!("{first}{second}"), keys_only(), ""),
            format!("{first}{second}")
        );
        assert_eq!(
            scrub(&format!("{first} {second}"), keys_only(), ""),
            format!("{first} ghp_~{}", digest("", &second))
        );
    }

    #[test]
    fn key_left_boundary_classifies_clean_hyphen_and_blocked() {
        assert_eq!(key_left_boundary(b"AKIA", 0), KeyLeftBoundary::Clean);
        assert_eq!(key_left_boundary(b"=AKIA", 1), KeyLeftBoundary::Clean);
        assert_eq!(key_left_boundary(b"-AKIA", 1), KeyLeftBoundary::Hyphen);
        assert_eq!(key_left_boundary(b"\\-sk-", 2), KeyLeftBoundary::Clean);
        assert_eq!(key_left_boundary(b"_AKIA", 1), KeyLeftBoundary::Blocked);
        assert_eq!(key_left_boundary(b"xAKIA", 1), KeyLeftBoundary::Blocked);
        assert_eq!(
            key_left_boundary(b"-x-----BEGIN RSA PRIVATE KEY-----", 2),
            KeyLeftBoundary::Clean
        );
    }

    #[test]
    fn the_table_boundary_gate_covers_every_boundary_state() {
        // All three arms of `permits_table_grammar`: `Clean` admits every
        // row, `Hyphen` only the hyphen-permitting ones, `Blocked` none —
        // the whole contract, including the arm both scanner loops reach
        // through their own `Blocked` short-circuit.
        let allowed = KEY_GRAMMARS
            .iter()
            .find(|g| g.allows_hyphen_left)
            .expect("the table carries hyphen-permitting rows");
        let denied = KEY_GRAMMARS
            .iter()
            .find(|g| !g.allows_hyphen_left)
            .expect("the table carries hyphen-denying rows");
        assert!(KeyLeftBoundary::Clean.permits_table_grammar(allowed));
        assert!(KeyLeftBoundary::Clean.permits_table_grammar(denied));
        assert!(KeyLeftBoundary::Hyphen.permits_table_grammar(allowed));
        assert!(!KeyLeftBoundary::Hyphen.permits_table_grammar(denied));
        assert!(!KeyLeftBoundary::Blocked.permits_table_grammar(allowed));
        assert!(!KeyLeftBoundary::Blocked.permits_table_grammar(denied));
    }

    #[test]
    fn a_short_family_tail_falls_through_only_on_a_non_hyphen_boundary() {
        // Short `sk-ant-` tail falls through to bare `sk-` on a clean boundary,
        // but does NOT fall through after a literal hyphen because bare `sk-`
        // rejects `KeyLeftBoundary::Hyphen`.
        let short_ant = format!("sk-ant-{}", key_tail(19));
        assert_eq!(
            scrub(&short_ant, keys_only(), ""),
            format!("sk-~{}", digest("", &short_ant))
        );
        let hyphen_short_ant = format!("-{short_ant}");
        assert!(matches!(
            scrub_pii(&hyphen_short_ant, keys_only(), ""),
            Cow::Borrowed(_)
        ));
        let full_ant = format!("sk-ant-{}", key_tail(20));
        assert_eq!(
            scrub(&format!("-{full_ant}"), keys_only(), ""),
            format!("-sk-ant-~{}", digest("", &full_ant))
        );
    }

    #[test]
    fn a_split_tail_bounds_its_first_segment_at_a_pem_begin_head() {
        // Bounded first-segment walk on `KeyTail::Split` preserves the PEM BEGIN cut.
        let pem = pem_block("RSA");
        let sg_pem = format!("SG.{}{pem}", key_tail(22));
        assert_eq!(
            scrub(&sg_pem, keys_only(), ""),
            format!("SG.{}PEM~{}", key_tail(22), digest("", &pem))
        );
    }

    #[test]
    fn every_table_row_gates_the_hyphen_left_boundary_independently() {
        // One token per `KEY_GRAMMARS` row, driven through the public
        // `scrub_pii` at all four left boundaries against `HYPHEN_DENIED_HEADS`
        // — an expectation list derived from nothing in the table's own
        // `allows_hyphen_left` flags, so flipping a flag on an unexercised
        // row fails here instead of passing silently.
        for grammar in KEY_GRAMMARS {
            let head = std::str::from_utf8(grammar.head).expect("table heads are ASCII");
            let token = minimal_key_token(grammar);
            let token_digest = digest("", &token);
            let denied = HYPHEN_DENIED_HEADS.contains(&grammar.head);

            assert_eq!(
                scrub(&token, keys_only(), ""),
                format!("{head}~{token_digest}"),
                "clean boundary for head {head:?}"
            );

            let hyphenated = format!("-{token}");
            let expected = if denied {
                hyphenated.clone()
            } else {
                format!("-{head}~{token_digest}")
            };
            assert_eq!(
                scrub(&hyphenated, keys_only(), ""),
                expected,
                "hyphen boundary for head {head:?}"
            );

            for glue in ["_", "x"] {
                let glued = format!("{glue}{token}");
                assert!(
                    matches!(scrub_pii(&glued, keys_only(), ""), Cow::Borrowed(_)),
                    "{glue:?}-glued head {head:?} must stay mid-token"
                );
            }
        }
        // Every independently-listed denied head must actually be a table
        // row (a typo here would otherwise stop pinning that head).
        for denied in HYPHEN_DENIED_HEADS {
            assert!(
                KEY_GRAMMARS.iter().any(|g| g.head == *denied),
                "{denied:?} is not a KEY_GRAMMARS head"
            );
        }
    }

    #[test]
    fn an_escape_sequence_tail_is_a_clean_boundary() {
        // Logs carry keys inside JSON strings (`\n`), .NET spellings
        // (`\u0027`), and URL encodings (`%3D`): the escape's tail
        // letter/digit is key-charset material, but it is formatting,
        // not the word a key head would be glued to; the head after it
        // starts fresh and the family fires (the boundary rule's escape
        // exception). A real newline fired before; the escaped spelling
        // tokens identically.
        let tail = key_tail(24);
        let key = format!("sk-proj-{tail}");
        let token = format!("sk-proj-~{}", digest("", &key));
        for pre in ["\\n", "\\u0027", "%3D"] {
            assert_eq!(
                scrub(&format!("err:{pre}{key}"), keys_only(), ""),
                format!("err:{pre}{token}"),
                "{pre}"
            );
        }
        // Every head class the boundary rule gates: another table
        // prefix (glpat-), the JWT marker grammar, and the PEM span.
        let gho = format!("gho_{}", key_tail(36));
        assert_eq!(
            scrub(&format!("auth:\\n{gho}"), keys_only(), ""),
            format!("auth:\\ngho_~{}", digest("", &gho))
        );
        let pem = pem_block_close("PGP", " PRIVATE KEY BLOCK");
        assert_eq!(
            scrub(&format!("x\\n{pem}"), keys_only(), ""),
            format!("x\\nPEM~{}", digest("", &pem))
        );
        assert_eq!(
            scrub(&format!("x\\u0027{JWT}"), keys_only(), ""),
            format!("x\\u0027Bearer~{}", digest("", JWT))
        );
        // The ANSI CSI arm (the raw-ESC spelling): colored terminal
        // output carries keys the same way JSON strings do — the
        // sequence's final byte is a letter (mid-token by the plain
        // rule, formatting material in fact), and the head after it
        // fires. The no-ESC spelling (`[31m` prose) stays mid-token:
        // the sequence needs its anchor byte.
        let sk = format!("sk-{tail}");
        let sk_token = format!("sk-~{}", digest("", &sk));
        for pre in ["\x1b[31m", "\x1b[1;31m"] {
            assert_eq!(
                scrub(&format!("err:{pre}{sk}"), keys_only(), ""),
                format!("err:{pre}{sk_token}"),
                "{pre:?}"
            );
        }
        assert!(matches!(
            scrub_pii(&format!("[31m{sk}"), keys_only(), ""),
            Cow::Borrowed(_)
        ));
        // The JWT marker grammar behind a CSI sequence fires too (the
        // `B` head is mid-token material the same way).
        assert_eq!(
            scrub(&format!("\x1b[31m{JWT}"), keys_only(), ""),
            format!("\x1b[31mBearer~{}", digest("", JWT))
        );
        // The \UHHHHHHHH arm: Python's ascii()/backslashreplace spelling
        // of a non-BMP char — the \u arm's sibling, and the head after
        // it fires.
        assert_eq!(
            scrub(&format!("x\\U0001F600{sk}"), keys_only(), ""),
            format!("x\\U0001F600{sk_token}")
        );
    }

    #[test]
    fn an_escape_exception_needs_the_complete_sequence() {
        // The exception opens only on a COMPLETE escape: a doubled
        // backslash escapes itself (the neighbor stays a literal letter
        // and the head mid-token), a percent sign without two hex
        // digits is prose, and the escape tail must sit directly before
        // the head.
        let tail = key_tail(48);
        assert!(matches!(
            scrub_pii(&format!("err:\\\\nsk-{tail}"), keys_only(), ""),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            scrub_pii(&format!("x%3sk-{tail}"), keys_only(), ""),
            Cow::Borrowed(_)
        ));
        // A complete escape NOT directly before the head leaves the
        // intervening word letters between it and the head: the head is
        // still that word's fragment.
        assert!(matches!(
            scrub_pii(&format!("x%41abcsk-{tail}"), keys_only(), ""),
            Cow::Borrowed(_)
        ));
        // ...while the complete spelling right before the head fires.
        assert_eq!(
            scrub(&format!("x%3Dsk-{tail}"), keys_only(), ""),
            format!("x%3Dsk-~{}", digest("", &format!("sk-{tail}")))
        );
    }

    #[test]
    fn invisible_boundary_chars_are_safe_direction_fires() {
        // Safe direction: zero-width, RTL-override, and combining
        // characters directly before a key head are NOT key-charset
        // bytes — the head fires clean (over-redaction-safe, never a
        // leak). Their INSIDE-a-key use is the documented adversarial
        // bypass (canonicalize before scrub).
        let sk = format!("sk-{}", key_tail(48));
        let token = format!("sk-~{}", digest("", &sk));
        for glue in ["\u{200b}", "\u{202e}", "a\u{0301}"] {
            assert_eq!(
                scrub(&format!("x{glue}{sk}"), keys_only(), ""),
                format!("x{glue}{token}"),
                "{glue:?}"
            );
        }
        // The \cX control spelling (shell/Perl) has no log-tooling
        // evidence: a documented non-match, the grammar closed on
        // evidence like the family set.
        assert!(matches!(
            scrub_pii(&format!("\\cA{sk}"), keys_only(), ""),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn benign_escapes_without_keys_stay_identity() {
        // The escape exception is not a grammar widening past keys:
        // escaped or percent-encoded prose with no family head is the
        // identity, exactly as before.
        for text in [
            "err: 100%3D and \\u0027 and \\n and %2F",
            "C:\\Users\\n%41profiles",
        ] {
            assert!(
                matches!(scrub_pii(text, PiiRules::BOTH, ""), Cow::Borrowed(_)),
                "{text}"
            );
        }
    }

    #[test]
    fn pem_pgp_block_matches_whole() {
        // The PGP label's ` BLOCK` close: the same span grammar, both
        // markers required, the same constant PEM token.
        let block = pem_block_close("PGP", " PRIVATE KEY BLOCK");
        assert_eq!(
            scrub(&block, keys_only(), ""),
            format!("PEM~{}", digest("", &block))
        );
        // A PUBLIC KEY block is not the family: public keys are not
        // secrets, and the label grammar names PRIVATE KEY.
        let public = pem_block_close("PGP", " PUBLIC KEY BLOCK");
        assert!(matches!(
            scrub_pii(&public, keys_only(), ""),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn the_tail_run_is_maximal() {
        // A second key glued to the first is charset material for its
        // tail: ONE long match, over-redaction in the safe direction.
        let a = format!("sk-{}", key_tail(48));
        let b = format!("ghp_{}", key_tail(36));
        assert_eq!(
            scrub(&format!("{a}{b}"), keys_only(), ""),
            format!("sk-~{}", digest("", &format!("{a}{b}")))
        );
    }

    #[test]
    fn key_tokens_are_fixed_points_every_family() {
        // The idempotence-by-construction argument, verified per family:
        // the token's prefix ends `-`/`_` (or is `AIza`/`Bearer`), the
        // byte after it is `~` (never tail charset), and no family
        // prefix can be spelled inside 12 lowercase digest hex — so the
        // full pipeline never fires on a key token.
        for (key, prefix) in key_vectors() {
            let once = scrub(&key, PiiRules::BOTH, "");
            assert_eq!(once, format!("{prefix}~{}", digest("", &key)));
            assert!(
                matches!(scrub_pii(&once, PiiRules::BOTH, ""), Cow::Borrowed(_)),
                "{once}"
            );
        }
    }

    #[test]
    fn keys_run_before_email_and_phone() {
        // The pass-order pins: a key-shaped email local part is eaten by
        // the keys pass (the email pass then tokens the key token's
        // digest hex as a fresh local part, the documented safe corner),
        // and a key's dash-separated ten-digit run never surfaces to the
        // domestic phone matcher (the phone pass sees only the token).
        let key = format!("sk-{}", key_tail(48));
        let at = format!("{key}@x.co");
        let hex12 = digest("", &key);
        assert_eq!(
            scrub(&at, PiiRules::BOTH, ""),
            format!("sk-~@x.co~{}", digest("", &format!("{hex12}@x.co")))
        );
        let phonekey = format!("sk-proj-415-555-2671{}", key_tail(20));
        assert_eq!(
            scrub(
                &format!("leaked {phonekey} in an error"),
                PiiRules::BOTH,
                ""
            ),
            format!("leaked sk-proj-~{} in an error", digest("", &phonekey))
        );
        // The contrast: without the keys rule the same text loses its
        // digit run to the domestic matcher (the leading `-` absorbed
        // into the match); the order matters, and the token
        // keeps no digits either way.
        let phone_only_out = scrub(
            &format!("leaked {phonekey} in an error"),
            PiiRules {
                email: false,
                phone: true,
                keys: false,
                key_families: KEY_FAMILY_MASK_ALL,
                structured: StructuredRules::NONE,
            },
            "",
        );
        assert!(phone_only_out.contains(&format!("~{}", digest("", "-415-555-2671"))));
    }

    #[test]
    fn a_number_after_a_key_token_keeps_its_clean_run() {
        // A key token's `~` + 12 hex is a token span for the phone
        // pass's existing breaker, and the byte after it is a clean
        // boundary: the number after a scrubbed key scrubs exactly.
        let key = format!("fw-{}", key_tail(48));
        let text = format!("{key} 415-555-2671");
        assert_eq!(
            scrub(&text, PiiRules::BOTH, ""),
            format!("fw-~{} ~{}", digest("", &key), digest("", "415-555-2671"))
        );
    }

    #[test]
    fn one_default_tag_salts_every_rule() {
        // salt=None resolves to ONE tag for every rule: contacts and
        // keys digest with the same constant, and an explicit string —
        // "" included — salts every rule alike.
        let key = format!("sk-{}", key_tail(48));
        let text = format!("a@b.co {key}");
        let out = scrub_pii(text.as_str(), PiiRules::BOTH, DEFAULT_SALT).into_owned();
        assert_eq!(
            out,
            format!(
                "@b.co~{} sk-~{}",
                digest(DEFAULT_SALT, "a@b.co"),
                digest(DEFAULT_SALT, &key)
            )
        );
        let site = scrub_pii(text.as_str(), PiiRules::BOTH, "site").into_owned();
        assert_eq!(
            site,
            format!(
                "@b.co~{} sk-~{}",
                digest("site", "a@b.co"),
                digest("site", &key)
            )
        );
    }

    // --- Per-family selection and the report ---------------------------------

    fn keys_with_mask(mask: u32) -> PiiRules {
        PiiRules {
            email: false,
            phone: false,
            keys: true,
            key_families: mask,
            structured: StructuredRules::NONE,
        }
    }

    #[test]
    fn the_table_is_longest_prefix_first() {
        // The table's one total order, pinned structurally: whenever
        // one head is a proper prefix of another, the longer comes
        // first — so a new nesting family has exactly one place to
        // land, and drift fails here instead of as a fall-through
        // mystery. (The known nestings are the `sk-*` group and
        // `github_pat_`/`ghp_`.)
        for (i, a) in KEY_GRAMMARS.iter().enumerate() {
            for b in &KEY_GRAMMARS[i + 1..] {
                // A shorter head before a longer one it opens is the
                // misorder (the longer would never win); the reverse —
                // the `sk-*` group, `github_pat_`/`ghp_` — is the
                // discipline working.
                assert!(
                    !(b.head.starts_with(a.head) && a.head.len() < b.head.len()),
                    "misordered nesting: {:?} at {i} opens {:?}",
                    a.head,
                    b.head
                );
            }
        }
    }

    #[test]
    fn anchor_buckets_slice_the_grammar_table() {
        // The head-byte groups the scan dispatches through are exactly
        // the table's rows for that head, in table order, contiguous
        // (the layout `bucket_range`'s (start, len) derivation assumes).
        // A row added outside its group, or a group spelled
        // non-contiguously, fails here instead of silently skipping or
        // reaching rows at the scan positions that byte gates.
        let mut seen = 0usize;
        for b in 0u8..=255 {
            let bucket = grammars_for_anchor(b);
            let expected: Vec<_> = KEY_GRAMMARS
                .iter()
                .filter(|g| g.head[0] == b)
                .cloned()
                .collect();
            assert_eq!(
                bucket,
                expected.as_slice(),
                "the bucket for head byte {b} is not the table's own rows for it"
            );
            seen += expected.len();
        }
        // Every row is reachable through exactly one bucket: the
        // dispatch cannot skip a family.
        assert_eq!(seen, KEY_GRAMMARS.len());
        // The marker heads own no rows (pinned above by the bucket
        // assertion), so the post-walk JWT/Slack/PEM tries are the only
        // grammars those heads ever reach; a future family row
        // starting with one of those bytes lands in its bucket and fails
        // here only if the grouping is spelled wrong.
        assert!(grammars_for_anchor(b'-').is_empty());
        assert!(grammars_for_anchor(b'B').is_empty());
    }

    #[test]
    fn guarded_run_rows_use_shared_class_and_strict_unconditional_floor() {
        // `is_urlsafe_token_tail` requires both lowercase and uppercase
        // letters and rejects all-hex runs, so a non-`Shared` class (such as
        // `Hex` or `Aws`) would make the guard unsatisfiable. Likewise an
        // `unconditional_min <= min` would empty the guarded interval and
        // bypass the guard for every accepted run.
        let mut guarded_rows = 0usize;
        for grammar in KEY_GRAMMARS {
            if let KeyTail::GuardedRun {
                class,
                min,
                unconditional_min,
            } = grammar.tail
            {
                guarded_rows += 1;
                assert_eq!(
                    class,
                    KeyTailClass::Shared,
                    "guarded row {:?} must use KeyTailClass::Shared",
                    grammar.head
                );
                if let Some(floor) = unconditional_min {
                    assert!(
                        floor > min,
                        "guarded row {:?} has unconditional_min ({floor}) <= min ({min})",
                        grammar.head
                    );
                }
            }
        }
        assert!(guarded_rows > 0, "expected at least one GuardedRun row");
    }

    #[test]
    fn tail_class_table_agrees_with_the_predicates() {
        // The one-load table against the spelled-out classes, byte for
        // byte: drift here would silently change which bytes the
        // boundary rule treats as key-charset, or which tails the
        // escape gate divides into its shapes.
        for b in 0u8..=255 {
            assert_eq!(
                is_key_tail_byte(b),
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'),
                "tail class wrong for byte {b}"
            );
            assert_eq!(
                is_hex_tail_byte(b),
                b.is_ascii_hexdigit(),
                "hex-tail class wrong for byte {b}"
            );
        }
    }

    #[test]
    fn the_family_names_agree_with_all_in_order() {
        // The single order everywhere: ALL[i].name() is NAMES[i], the
        // discriminant is the mask bit, and ALL is the full mask. The
        // Python battery pins the literal tuple; this pins the wiring.
        assert_eq!(KeyFamily::ALL.len(), KEY_FAMILY_NAMES.len());
        for (i, f) in KeyFamily::ALL.iter().enumerate() {
            assert_eq!(f.name(), KEY_FAMILY_NAMES[i]);
            assert_eq!(f.bit(), 1u32 << i);
            assert_eq!(*f as usize, i);
            assert_eq!(KeyFamily::from_name(KEY_FAMILY_NAMES[i]), Some(*f));
            assert_eq!(
                KeyFamily::mask_from_name(KEY_FAMILY_NAMES[i]),
                Some(1u32 << i)
            );
        }
        assert_eq!(KeyFamily::from_name("not_a_family"), None);
        assert_eq!(KeyFamily::mask_from_name("not_a_family"), None);
        assert_eq!(KEY_FAMILY_MASK_ALL, (1u32 << 23) - 1);
    }

    #[test]
    fn a_five_part_jwe_keeps_parts_four_and_five_verbatim() {
        // The grammar is exactly three maximal segments: a 5-part JWE
        // behind Bearer scrubs through the third segment and keeps
        // parts 4-5 verbatim.
        assert_eq!(
            scrub("Bearer eyJa.b.c.d.e", keys_only(), ""),
            format!("Bearer~{}.d.e", digest("", "Bearer eyJa.b.c"))
        );
    }

    #[test]
    fn an_unselected_family_is_detected_not_redacted() {
        // The mask consults AFTER the grammar holds: a holding but
        // unselected family spends its span whole and preserves it
        // verbatim (no fall-through past a hold, no re-scan inside).
        let jwt_bit = KeyFamily::Jwt.bit();
        let no_jwt = KEY_FAMILY_MASK_ALL & !jwt_bit;
        let key = format!("sk-{}", key_tail(48));
        let text = format!("{JWT} {key}");
        assert_eq!(
            scrub(&text, keys_with_mask(no_jwt), ""),
            format!("{JWT} sk-~{}", digest("", &key))
        );
        // The single-family lane: only JWTs fire, an sk- key glued
        // beside one survives whole.
        assert_eq!(
            scrub(&text, keys_with_mask(jwt_bit), ""),
            format!("Bearer~{} {key}", digest("", JWT))
        );
    }

    #[test]
    fn pem_blocks_match_whole_and_span_lines() {
        // The whole multi-line block is one match; the token is the
        // constant PEM head over the full block's digest.
        let block = pem_block("EC");
        assert_eq!(
            scrub(&block, keys_only(), ""),
            format!("PEM~{}", digest("", &block))
        );
        // An empty body is still both markers: a match with nothing
        // between them.
        let empty = "-----BEGIN RSA PRIVATE KEY----------END RSA PRIVATE KEY-----";
        assert_eq!(
            scrub(empty, keys_only(), ""),
            format!("PEM~{}", digest("", empty))
        );
        // The search skips a mismatched END for a later matching one:
        // the stranger's END line is body material, and the block runs
        // whole to its own END.
        let nested = "-----BEGIN RSA PRIVATE KEY-----\n\
             MIIEpAIBAAKCAQEA7b\n\
             -----END EC PRIVATE KEY-----\n\
             -----END RSA PRIVATE KEY-----";
        assert_eq!(
            scrub(nested, keys_only(), ""),
            format!("PEM~{}", digest("", nested))
        );
    }

    #[test]
    fn pem_pairs_distinct_words_blocks_with_their_own_ends() {
        // The adversarial distinct-words shape at small scale, semantics
        // pinned: every BEGIN and every END carries its own words (the
        // flood where per-words memoization degraded super-linearly).
        // Each BEGIN skips the stranger's END and terminates at its own.
        let mut text = String::new();
        let mut expected = String::new();
        for i in 0..8 {
            let block = format!(
                "-----BEGIN K{i} PRIVATE KEY-----\nbody{i}\n-----END L{i} PRIVATE KEY-----\n-----END K{i} PRIVATE KEY-----"
            );
            text.push_str(&block);
            text.push('\n');
            expected.push_str(&format!("PEM~{}\n", digest("", &block)));
        }
        assert_eq!(scrub(&text, keys_only(), ""), expected);
        // The pure-miss flood: every BEGIN unterminated, every END a
        // stranger's — nothing matches, the text survives whole.
        let mut flood = String::new();
        for i in 0..8 {
            flood.push_str(&format!("-----BEGIN K{i} PRIVATE KEY-----\nbody{i}\n"));
        }
        for i in 0..8 {
            flood.push_str(&format!("-----END L{i} PRIVATE KEY-----\n"));
        }
        assert_eq!(scrub(&flood, keys_only(), ""), flood);
        // Position-awareness: an END ahead of any BEGIN belongs to no
        // block — the BEGIN stays unterminated, a documented non-match.
        let early_end = "-----END RSA PRIVATE KEY-----\n-----BEGIN RSA PRIVATE KEY-----";
        assert_eq!(scrub(early_end, keys_only(), ""), early_end);
    }

    #[test]
    fn pem_nested_same_words_ends_at_the_first_words_equal_end() {
        // Nested interleaving with EQUAL words: the outer BEGIN's first
        // at-or-past-body_start END with ITS words is the INNER one —
        // the outer block ends there (the grammar has no nesting; the
        // first words-equal END terminates, the same candidate the old
        // linear walk verified first) and the trailing END survives
        // verbatim.
        let head = "-----BEGIN RSA PRIVATE KEY-----\n-----BEGIN RSA PRIVATE KEY-----\nbody\n";
        let text = format!("{head}-----END RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----");
        let matched_len = text.len() - "\n-----END RSA PRIVATE KEY-----".len();
        assert_eq!(
            scrub(&text, keys_only(), ""),
            format!(
                "PEM~{}\n-----END RSA PRIVATE KEY-----",
                digest("", &text[..matched_len])
            )
        );
        // The same nesting with MISMATCHED inner words: the inner END is
        // a stranger's, the outer block runs whole to the last END.
        let text = "-----BEGIN RSA PRIVATE KEY-----\n\
                    -----BEGIN EC PRIVATE KEY-----\nbody\n\
                    -----END EC PRIVATE KEY-----\n\
                    -----END RSA PRIVATE KEY-----";
        assert_eq!(
            scrub(text, keys_only(), ""),
            format!("PEM~{}", digest("", text))
        );
    }

    #[test]
    fn pem_two_begins_sharing_words_share_one_end() {
        // Two identical BEGINs, one END: the FIRST BEGIN's body runs to
        // the END (swallowing the second BEGIN whole), the match
        // consumes both — one token, and the second BEGIN is never
        // rescanned.
        let text = "-----BEGIN RSA PRIVATE KEY-----\n\
                    -----BEGIN RSA PRIVATE KEY-----\nbody\n\
                    -----END RSA PRIVATE KEY-----";
        assert_eq!(
            scrub(text, keys_only(), ""),
            format!("PEM~{}", digest("", text))
        );
        // An END BEFORE the BEGIN sits out of every bucket window: the
        // partition_point skips it by position, and the first BEGIN
        // matches from its own marker to the later END.
        let lead = "-----END RSA PRIVATE KEY-----\n";
        let text =
            format!("{lead}-----BEGIN RSA PRIVATE KEY-----\nbody\n-----END RSA PRIVATE KEY-----");
        assert_eq!(
            scrub(&text, keys_only(), ""),
            format!("{lead}PEM~{}", digest("", &text[lead.len()..]))
        );
    }

    #[test]
    fn a_non_pem_tail_is_cut_at_a_pem_head() {
        // A tail class that holds `-` must not consume an adjacent
        // block's head: the run stops there, the vendor span ends before
        // the armor, and the block still matches whole. Swallowing the
        // head instead left the body verbatim (the scan resumed at the
        // space inside the header, where no `-----BEGIN ` literal is).
        let block = pem_block("RSA");
        let pat = format!("github_pat_{}", key_tail(22));
        let text = format!("{pat}{block}");
        assert_eq!(
            scrub(&text, keys_only(), ""),
            format!("github_pat_~{}PEM~{}", digest("", &pat), digest("", &block))
        );
        // The cut is on the HEAD, not on a preceding run's width: a tail
        // ending in dashes of its OWN keeps them, the armor stays whole.
        let tail = format!("github_pat_{}--", key_tail(20));
        let trailing = format!("{tail}{block}");
        assert_eq!(
            scrub(&trailing, keys_only(), ""),
            format!(
                "github_pat_~{}PEM~{}",
                digest("", &tail),
                digest("", &block)
            )
        );
    }

    #[test]
    fn pem_end_cursor_answers_a_backward_query_with_the_leftmost_end() {
        // Both passes ask in increasing body-start order and the cursor's
        // amortization leans on it; a backward query (no in-tree caller)
        // must still answer the LEFTMOST candidate at or past the body
        // start — a later END would skip the marker that closes the
        // block and leak the body.
        let block = pem_block("K");
        let text = format!("{block}\n{block}");
        let bytes = text.as_bytes();
        let mut index = None;
        let second = block.len() + 1;
        assert_eq!(
            pem_match_at(bytes, second, &mut index, false),
            Some(text.len())
        );
        assert_eq!(pem_match_at(bytes, 0, &mut index, false), Some(block.len()));
    }

    #[test]
    fn same_label_pem_flood_matches_each_block_after_unmatched_ends() {
        // A monotone sweep of same-label BEGINs over earlier unmatched ENDs
        // still finds each block's own end, both through the shared cursor
        // walk and through the public scrub entry point.
        const UNUSABLE: usize = 20_000;
        const BLOCKS: usize = 20_000;
        let block = pem_block("K");
        let flood = "-----END K PRIVATE KEY-----\n".repeat(UNUSABLE);
        let text = format!("{flood}{}", block.repeat(BLOCKS));
        let bytes = text.as_bytes();
        let mut index = None;
        let mut pos = flood.len();
        let mut ends = Vec::new();
        while let Some(end) = pem_match_at(bytes, pos, &mut index, false) {
            ends.push(end);
            pos = end;
            let bucket = index
                .as_ref()
                .expect("a matched block builds the index")
                .buckets
                .get(b"K".as_slice())
                .expect("every parsed END is bucketed by its words");
            let expected_cursor = if ends.len() == 1 {
                UNUSABLE
            } else {
                UNUSABLE + ends.len() - 1
            };
            assert_eq!(
                bucket.cursor, expected_cursor,
                "cursor must advance one candidate per block after skipping the flood"
            );
        }
        let expected_ends: Vec<usize> = (1..=BLOCKS)
            .map(|count| flood.len() + count * block.len())
            .collect();
        assert_eq!(ends, expected_ends);
        let bucket = index
            .as_ref()
            .expect("a matched block builds the index")
            .buckets
            .get(b"K".as_slice())
            .expect("every parsed END is bucketed by its words");
        assert_eq!(bucket.pairs.len(), UNUSABLE + BLOCKS);
        assert_eq!(bucket.cursor, UNUSABLE + BLOCKS - 1);
        let expected = format!(
            "{flood}{}",
            format!("PEM~{}", digest("", &block)).repeat(BLOCKS)
        );
        assert_eq!(scrub(&text, keys_only(), ""), expected);
    }

    #[test]
    fn pem_crlf_and_glued_mismatched_ends_match_whole() {
        // CRLF endings: \r is body material on both sides of the block.
        let block =
            "-----BEGIN EC PRIVATE KEY-----\r\nMIIEpAIBAAKCAQEA7b\r\n-----END EC PRIVATE KEY-----";
        assert_eq!(
            scrub(block, keys_only(), ""),
            format!("PEM~{}", digest("", block))
        );
        let tail = format!("{block}\r\nok");
        assert_eq!(
            scrub(&tail, keys_only(), ""),
            format!("PEM~{}\r\nok", digest("", block))
        );
        // Glued headers (no newline at all) with a mismatched END
        // between: the skip-then-match walk runs glued the same as
        // newline-separated.
        let text = "-----BEGIN RSA PRIVATE KEY----------END EC PRIVATE KEY----------END RSA PRIVATE KEY-----";
        assert_eq!(
            scrub(text, keys_only(), ""),
            format!("PEM~{}", digest("", text))
        );
    }

    #[test]
    fn pem_detection_runs_before_selection_through_the_index() {
        // PEM unselected: the grammar still runs (the bucket index is
        // grammar, consulted before the mask), the span is spent whole
        // and preserved, and the nested skip-mismatched-then-match shape
        // counts ONE skip — one grammar match, not one per END.
        let nested = "-----BEGIN RSA PRIVATE KEY-----\n\
                      -----END EC PRIVATE KEY-----\n\
                      -----END RSA PRIVATE KEY-----";
        let no_pem = KEY_FAMILY_MASK_ALL & !KeyFamily::Pem.bit();
        let rep = scrub_pii_report(nested, keys_with_mask(no_pem), "");
        assert_eq!(rep.skipped_counts[KeyFamily::Pem as usize], 1);
        assert_eq!(rep.skipped_counts.iter().sum::<usize>(), 1);
        assert_eq!(rep.spans.len(), 0);
        // Selected again: one redaction, one span.
        let rep = scrub_pii_report(nested, keys_only(), "");
        assert_eq!(rep.key_counts[KeyFamily::Pem as usize], 1);
        assert_eq!(rep.spans.len(), 1);
    }

    #[test]
    fn pem_words_stay_ascii_and_non_ascii_word_bytes_fail_the_marker() {
        // A multibyte BODY is body material. A multibyte byte inside the
        // END's words is a non-word byte: the marker parse fails there,
        // the END is skipped, a later well-formed END still terminates —
        // and the words key can never carry a non-ASCII byte through
        // is_pem_word_byte.
        let body = "\u{00e9}\u{4e16}\u{1f600}";
        let text = format!("-----BEGIN RSA PRIVATE KEY-----{body}-----END RSA PRIVATE KEY-----");
        assert_eq!(
            scrub(&text, keys_only(), ""),
            format!("PEM~{}", digest("", &text))
        );
        // The broken-words END (`R\u{00e9}S`: the parse dies on É) is
        // skipped for the well-formed one — a candidate dropped at BUILD
        // time in the index, the same skip the old walk made per lookup.
        let text = "-----BEGIN RSA PRIVATE KEY-----\n\
                    -----END R\u{00e9}S PRIVATE KEY-----\n\
                    -----END RSA PRIVATE KEY-----";
        assert_eq!(
            scrub(text, keys_only(), ""),
            format!("PEM~{}", digest("", text))
        );
        // A BEGIN whose words break on a non-ASCII byte fails its own
        // marker parse: no match, the text survives whole.
        let text =
            "-----BEGIN R\u{00e9}S PRIVATE KEY-----\nbody\n-----END R\u{00e9}S PRIVATE KEY-----";
        assert!(matches!(scrub_pii(text, keys_only(), ""), Cow::Borrowed(_)));
    }

    #[test]
    fn azure_tokens_keep_the_marker_and_span_connection_strings() {
        // The realistic context: the marker plus its secret inside a
        // storage connection string — the match is the marker and its
        // maximal tail only, the `;`-separated fields around it survive.
        let secret = azure_tail(44);
        let text = format!(
            "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={secret};EndpointSuffix=core"
        );
        let matched = format!("AccountKey={secret}");
        assert_eq!(
            scrub(&text, keys_only(), ""),
            format!(
                "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=~{};EndpointSuffix=core",
                digest("", &matched)
            )
        );
    }

    #[test]
    fn map_back_is_identity_without_edits() {
        assert_eq!(map_back(&[], 0), 0);
        assert_eq!(map_back(&[], 41), 41);
    }

    #[test]
    fn map_back_folds_verbatim_affine_and_collapses_digests() {
        // One keys edit: "sk-KEY(48)" [0,51) became "sk-~hex12" [0,16).
        // Copied material before shifts by nothing; the verbatim head
        // maps affinely INCLUDING its end boundary (a span END at the
        // `~` slot ate the head through its last byte); strictly past
        // the head the `~`+hex collapses to the replaced end; the
        // material after shifts by the delta.
        let edits = vec![RecordedEdit {
            start: 0,
            end: 51,
            token_len: 16,
            verbatim_src: 0,
            verbatim_len: 3,
        }];
        assert_eq!(map_back(&edits, 0), 0);
        assert_eq!(map_back(&edits, 2), 2); // inside "sk-": affine
        assert_eq!(map_back(&edits, 3), 3); // head end: affine (span END)
        assert_eq!(map_back(&edits, 9), 51); // mid-hex: collapse
        assert_eq!(map_back(&edits, 16), 51); // token end: the replaced end
        assert_eq!(map_back(&edits, 17), 52); // past the token: delta -35
        assert_eq!(map_back(&edits, 30), 65);
    }

    #[test]
    fn back_map_span_handles_same_start_queries_across_an_intervening_edit() {
        // An earlier pass replaced original [5..10) (5 bytes) with a 13-byte
        // token (delta = +8), so in the pass output bytes [0..5) map 1:1,
        // [5..18) are the token, and [18..) shift by -8 back to [10..).
        let edits = vec![RecordedEdit {
            start: 5,
            end: 10,
            token_len: 13,
            verbatim_src: 5,
            verbatim_len: 0,
        }];
        let mut cursor = BackMap::new(&edits);
        // Same-start multi-end queries spanning across the edit must keep the
        // cursor at `start = 2`, never advancing it past the edit on `end1`.
        assert_eq!(cursor.map_span(2, 20), (2, 12));
        assert_eq!(cursor.map_span(2, 25), (2, 17));
        // A later start past the edit advances normally.
        assert_eq!(cursor.map_span(22, 28), (14, 20));

        // Same contract through a two-pass `BackMapChain` (newest-to-oldest):
        // pass 2 shrank [20..26) (6 bytes) to 3 bytes (delta = -3), so pass-2
        // output positions 20..23 are the token and 23.. map to pass-1 26..
        // (and original 18..).
        let pass2_edits = vec![RecordedEdit {
            start: 20,
            end: 26,
            token_len: 3,
            verbatim_src: 20,
            verbatim_len: 0,
        }];
        let mut chain = BackMapChain::new(&[&pass2_edits, &edits]);
        assert_eq!(chain.map_span(2, 23), (2, 18));
        assert_eq!(chain.map_span(2, 27), (2, 22));
        assert_eq!(chain.map_span(23, 27), (18, 22));
    }

    #[test]
    fn email_pass_in_pass_exemption_preserves_borrowed_output_and_nested_emails() {
        let text = "alice@example.com";
        let mut allow = |start, end| &text[start..end] == "alice@example.com";
        let out = email_pass(
            text,
            TokenRender::Digest { salt: "" },
            None,
            Some(&mut allow),
        );
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out, text);

        // Exempting the first email advances past `@` without consuming the
        // tail, so an email formed from the domain and a following `@` stays
        // visible and monotonic.
        let chained = "alice@example.com@other.org";
        let mut rec = PassRecord::default();
        let mut allow_first = |start, end| &chained[start..end] == "alice@example.com";
        let out = email_pass(
            chained,
            TokenRender::Digest { salt: "" },
            Some(&mut rec),
            Some(&mut allow_first),
        );
        assert!(out.starts_with("alice@@other.org~"), "{out}");
        assert_eq!(rec.edits.len(), 1);
        assert_eq!((rec.edits[0].start, rec.edits[0].end), (6, chained.len()));
    }

    #[test]
    fn the_report_merge_preserves_pass_order_at_equal_starts() {
        let passes = vec![
            vec![
                ReportSpan {
                    kind: SpanKind::Key(KeyFamily::OpenAi),
                    start: 4,
                    end: 6,
                },
                ReportSpan {
                    kind: SpanKind::Key(KeyFamily::OpenAi),
                    start: 8,
                    end: 9,
                },
            ],
            vec![
                ReportSpan {
                    kind: SpanKind::Email,
                    start: 4,
                    end: 7,
                },
                ReportSpan {
                    kind: SpanKind::Email,
                    start: 9,
                    end: 10,
                },
            ],
            vec![ReportSpan {
                kind: SpanKind::Structured(StructuredRule::CreditCard),
                start: 4,
                end: 5,
            }],
            vec![
                ReportSpan {
                    kind: SpanKind::Phone,
                    start: 4,
                    end: 8,
                },
                ReportSpan {
                    kind: SpanKind::Phone,
                    start: 10,
                    end: 11,
                },
            ],
        ];

        let merged = merge_start_ordered(passes, |span| span.start);
        assert_eq!(
            merged.iter().map(|span| span.start).collect::<Vec<_>>(),
            [4, 4, 4, 4, 8, 9, 10]
        );
        assert!(matches!(merged[0].kind, SpanKind::Key(KeyFamily::OpenAi)));
        assert!(matches!(merged[1].kind, SpanKind::Email));
        assert!(matches!(
            merged[2].kind,
            SpanKind::Structured(StructuredRule::CreditCard)
        ));
        assert!(matches!(merged[3].kind, SpanKind::Phone));
    }

    #[test]
    fn the_report_counts_spans_and_sorts() {
        // The assembly contract, byte coordinates: keys spans direct,
        // email spans mapped through the keys edits, phone spans through
        // both — merged in start order with per-rule and per-family
        // counts, skipped in ALL order.
        let key = format!("sk-{}", key_tail(48));
        let text = format!("a@b.co {key} 415-555-2671");
        let rep = scrub_pii_report(&text, PiiRules::BOTH, "");
        assert_eq!(rep.text, scrub(&text, PiiRules::BOTH, ""));
        assert_eq!(rep.email_count, 1);
        assert_eq!(rep.phone_count, 1);
        assert_eq!(rep.key_counts[KeyFamily::OpenAi as usize], 1);
        assert_eq!(rep.key_counts.iter().sum::<usize>(), 1);
        assert_eq!(rep.skipped_counts, [0; KEY_FAMILY_COUNT]);
        // Sorted by start: the email span [0,6) first, then the key
        // span, then the phone span (mapped through the keys edit's
        // delta back to its input position).
        let key_start = 7;
        let phone_start = key_start + key.len() + 1;
        assert_eq!(rep.spans.len(), 3);
        assert!(matches!(rep.spans[0].kind, SpanKind::Email));
        assert_eq!((rep.spans[0].start, rep.spans[0].end), (0, 6));
        assert!(matches!(
            rep.spans[1].kind,
            SpanKind::Key(KeyFamily::OpenAi)
        ));
        assert_eq!(
            (rep.spans[1].start, rep.spans[1].end),
            (key_start, key_start + key.len())
        );
        assert!(matches!(rep.spans[2].kind, SpanKind::Phone));
        assert_eq!(
            (rep.spans[2].start, rep.spans[2].end),
            (phone_start, phone_start + 12)
        );
        assert_eq!(&text[phone_start..phone_start + 12], "415-555-2671");
    }

    #[test]
    fn span_only_scan_matches_report_spans_across_selections_and_allowlists() {
        let fixtures = [
            "mail a@b.co call 415-555-2671 key AKIAABCDEFGHIJKLMNOP card 4111111111111111",
            "key AKIAABCDEFGHIJKLMNOP keep@example.com tail@example.co 415-555-2671",
            "415-555-2671 415-555-2672 a@b.co key AKIAABCDEFGHIJKLMNOP",
        ];
        let selections = [
            ("default", PiiRules::BOTH),
            ("structured", PiiRules::STRUCTURED),
            ("all", PiiRules::ALL),
            (
                "email",
                rules_from_name("contact_email").expect("a known PII rule"),
            ),
            (
                "phone",
                rules_from_name("contact_phone").expect("a known PII rule"),
            ),
            (
                "keys",
                rules_from_name("api_keys").expect("a known PII rule"),
            ),
        ];
        for (name, rules) in selections {
            for text in fixtures {
                let expected: Vec<(usize, usize)> = scrub_pii_report(text, rules, "salt")
                    .spans
                    .into_iter()
                    .map(|span| (span.start, span.end))
                    .collect();
                assert_eq!(
                    scrub_pii_spans(text, rules, "salt", None),
                    expected,
                    "{name} without allowlist on {text:?}"
                );

                let expected_allow: Vec<(usize, usize)> =
                    scrub_pii_report_filtered(text, rules, "salt", true, |start, end| {
                        &text[start..end] == "keep@example.com"
                    })
                    .spans
                    .into_iter()
                    .map(|span| (span.start, span.end))
                    .collect();
                let mut allow = |start: usize, end: usize| &text[start..end] == "keep@example.com";
                assert_eq!(
                    scrub_pii_spans(text, rules, "salt", Some(&mut allow)),
                    expected_allow,
                    "{name} with allowlist on {text:?}"
                );
            }
        }
    }

    #[test]
    fn span_only_scan_matches_report_on_a_seeded_mixed_corpus() {
        let fragments = [
            "AKIAABCDEFGHIJKLMNOP",
            "sk-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
            "a@b.co",
            "user5@example.com",
            "keep@example.com",
            "@example.com",
            "123-45-6789",
            "192.168.0.1",
            "4111111111111111",
            "4111 1111 1111 1111",
            "GB82WEST12345698765432",
            "415-555-2671",
            "+1 415-555-2671",
            "deadbeef-cafe-babe-4111-111111111111",
            "0123456789abcdef",
            "0",
            "1",
            "-",
            ".",
            " ",
            "  ",
            "~",
            "@",
            "_",
            "plain",
            "\u{200b}",
        ];
        let mut state = 0x4d59_5df4_d0f3_3173u64;
        for case in 0..2_000usize {
            let mut text = String::new();
            for _ in 0..=case % 7 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                text.push_str(fragments[(state % fragments.len() as u64) as usize]);
            }
            for rules in [PiiRules::ALL, PiiRules::BOTH, PiiRules::STRUCTURED] {
                for salt in ["", "custom-salt"] {
                    let expected: Vec<(usize, usize)> = scrub_pii_report(&text, rules, salt)
                        .spans
                        .into_iter()
                        .map(|span| (span.start, span.end))
                        .collect();
                    assert_eq!(
                        scrub_pii_spans(&text, rules, salt, None),
                        expected,
                        "case {case}, salt {salt:?}, text {text:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_report_sweeps_two_edits_for_a_late_email() {
        // The delta accumulates over every edit, not just the first: an
        // email after TWO keys maps through both tokens' deltas to its
        // input position.
        let a = format!("sk-{}", key_tail(48));
        let b = format!("fw-{}", key_tail(48));
        let text = format!("{a} {b} a@b.co");
        let rep = scrub_pii_report(&text, PiiRules::BOTH, "");
        assert_eq!(rep.spans.len(), 3);
        let email_at = a.len() + 1 + b.len() + 1;
        assert!(matches!(rep.spans[2].kind, SpanKind::Email));
        assert_eq!(
            (rep.spans[2].start, rep.spans[2].end),
            (email_at, email_at + 6)
        );
        assert_eq!(&text[email_at..email_at + 6], "a@b.co");
    }

    #[test]
    fn the_report_skips_unselected_families_without_spans() {
        let key = format!("sk-{}", key_tail(48));
        let text = format!("{JWT} {key}");
        let no_jwt = KEY_FAMILY_MASK_ALL & !KeyFamily::Jwt.bit();
        let rep = scrub_pii_report(
            &text,
            PiiRules {
                email: false,
                phone: false,
                keys: true,
                key_families: no_jwt,
                structured: StructuredRules::NONE,
            },
            "",
        );
        assert_eq!(rep.key_counts[KeyFamily::OpenAi as usize], 1);
        assert_eq!(rep.skipped_counts[KeyFamily::Jwt as usize], 1);
        assert_eq!(rep.skipped_counts.iter().sum::<usize>(), 1);
        assert_eq!(rep.spans.len(), 1);
        assert!(matches!(
            rep.spans[0].kind,
            SpanKind::Key(KeyFamily::OpenAi)
        ));
    }

    // --- The structured rules -----------------------------------------

    /// A selection with only `rule` among the structured rules, every
    /// shape rule off.
    fn structured_only(rule: StructuredRule) -> PiiRules {
        PiiRules {
            email: false,
            phone: false,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE.with(rule),
        }
    }

    /// The `rules=None` selection with the four structured rules added:
    /// the composition the `PII_RULES_ALL` preset selects.
    fn everything() -> PiiRules {
        PiiRules {
            structured: StructuredRules::ALL,
            ..PiiRules::BOTH
        }
    }

    #[test]
    fn luhn_accepts_the_published_test_numbers_only() {
        for ok in [
            "4111111111111111",
            "4111-1111-1111-1111",
            "4111 1111 1111 1111",
            "4012888888881881",
            "4222222222222",
            "378282246310005",
            "5555555555554444",
            "6011111111111117",
        ] {
            assert!(luhn(ok), "{ok} should validate");
        }
        // A checksum failure, and every spelling that is not a number:
        // doubled/leading/trailing separators, non-ASCII digits, junk.
        for bad in [
            "4111111111111112",
            "",
            "4",
            "4111--1111-1111-1111",
            "4111-1111-1111-1111-",
            "-4111111111111111",
            "411111111111111a",
            "\u{0664}\u{0661}\u{0661}\u{0661}",
        ] {
            assert!(!luhn(bad), "{bad} should not validate");
        }
    }

    #[test]
    fn the_iban_table_is_sorted_unique_and_plausible() {
        assert_eq!(IBAN_LENGTHS.len(), 111);
        for pair in IBAN_LENGTHS.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{} then {}", pair[0].0, pair[1].0);
        }
        for (code, len) in IBAN_LENGTHS {
            assert_eq!(code.len(), 2, "{code}");
            assert!(code.bytes().all(|b| b.is_ascii_uppercase()), "{code}");
            assert!((15..=34).contains(&len), "{code}: {len}");
            assert_eq!(iban_country_length(code.as_bytes()), Some(len));
        }
        assert_eq!(iban_country_length(b"DE"), Some(22));
        assert_eq!(iban_country_length(b"NO"), Some(15));
        assert_eq!(iban_country_length(b"MT"), Some(31));
        assert_eq!(iban_country_length(b"ZZ"), None);
    }

    #[test]
    fn iban_mod97_accepts_the_published_examples() {
        // Published registry examples: each validates BOTH the country
        // length (the table above) and the incremental MOD-97, which is
        // the cross-check that keeps a table typo from shipping.
        for ok in [
            "DE89 3704 0044 0532 0130 00",
            "GB29 NWBK 6016 1331 9268 19",
            "FR14 2004 1010 0505 0001 3M02 606",
            "NL91 ABNA 0417 1643 00",
            "ES91 2100 0418 4502 0005 1332",
            "IT60 X054 2811 1010 0000 0123 456",
            "BE68 5390 0754 7034",
            "CH93 0076 2011 6238 5295 7",
            "AT61 1904 3002 3457 3201",
            "NO93 8601 1117 947",
            "PL61 1090 1014 0000 0712 1981 2874",
            "PT50 0002 0123 1234 5678 9015 4",
            "IE29 AIBK 9311 5212 3456 78",
            "LU28 0019 4006 4475 0000",
            "DK50 0040 0440 1162 43",
            "FI21 1234 5600 0007 85",
            "SE45 5000 0000 0583 9825 7466",
            "SI56 2633 0001 2039 086",
            "CZ65 0800 0000 1920 0014 5399",
            "SK31 1200 0000 1987 4263 7541",
            "HU42 1177 3016 1111 1018 0000 0000",
            "GR16 0110 1250 0000 0001 2300 695",
            "MT84 MALT 0110 0001 2345 MTLC AST0 01S",
            "CY17 0020 0128 0000 0012 0052 7600",
            "TR33 0006 1005 1978 6457 8413 26",
            "IL62 0108 0000 0009 9999 999",
            "SA03 8000 0000 6080 1016 7519",
            "AE07 0331 2345 6789 0123 456",
            "BR15 0000 0000 0000 1093 2840 814 P2",
            "AL47 2121 1009 0000 0002 3569 8741",
            "BA39 1290 0794 0102 8494",
            "BG80 BNBG 9661 1020 3456 78",
            "HR12 1001 0051 8630 0016 0",
            "MK07 2501 2000 0058 984",
            "RO49 AAAA 1B31 0075 9384 0000",
            "RS35 2600 0560 1001 6113 79",
            "LT12 1000 0111 0100 1000",
            "EE38 2200 2210 2014 5685",
            "IS14 0159 2600 7654 5510 7303 39",
            "MD24 AG00 0225 1000 1310 4168",
            "GE29 NB00 0000 0101 9049 17",
            "AZ21 NABZ 0000 0000 1370 1000 1944",
            "KZ86 125K ZT50 0410 0100",
            "BY13 NBRB 3600 9000 0000 2Z00 AB00",
            "UA21 3223 1300 0002 6007 2335 6600 1",
            "JO94 CBJO 0010 0000 0000 0131 0003 02",
            "KW81 CBKU 0000 0000 0000 1234 5601 01",
            "PK36 SCBL 0000 0011 2345 6702",
            "QA58 DOHB 0000 1234 5678 90AB CDEF G",
            "CR05 0152 0200 1026 2840 66",
            "VA59 0011 2300 0012 3456 78",
            "SM86 U032 2509 8000 0000 0270 100",
            "MU17 BOMM 0101 1010 3030 0200 000M UR",
            "SC18 SSCB 1101 0000 0000 0000 1497 USD",
            "TL38 0080 0123 4567 8910 157",
            "XK05 1212 0123 4567 8906",
        ] {
            assert!(iban_mod97(ok), "{ok} should validate");
        }
        assert!(iban_mod97("DE89370400440532013000"));
        // A bad check pair, an unregistered country, the wrong length for
        // the country, lowercase, and a longer alnum run.
        for bad in [
            "DE89 3704 0044 0532 0130 01",
            "ZZ89 3704 0044 0532 0130 00",
            "DE89 3704 0044 0532 0130",
            "de89 3704 0044 0532 0130 00",
            "D E89 3704 0044 0532 0130 00",
            "DE89 3704 0044 0532 0130 00 11",
            "DE89  3704 0044 0532 0130 00",
        ] {
            assert!(!iban_mod97(bad), "{bad} should not validate");
        }
    }

    #[test]
    fn ipv4_validates_the_dotted_quad_only() {
        for ok in [
            "0.0.0.0",
            "255.255.255.255",
            "192.168.0.1",
            "10.0.0.1",
            "01.2.3.4",
            "8.8.8.8",
        ] {
            assert!(ipv4(ok), "{ok}");
        }
        for bad in [
            "256.0.0.1",
            "1.2.3",
            "1.2.3.4.5",
            "1..3.4",
            "1.2.3.",
            ".1.2.3",
            "1.2.3.-4",
            " 1.2.3.4",
            "1.2.3.4 ",
            "\u{0661}.2.3.4",
            "1e.2.3.4",
        ] {
            assert!(!ipv4(bad), "{bad}");
        }
    }

    #[test]
    fn us_ssn_applies_the_ssa_assignment_rules() {
        for ok in ["123-45-6789", "001-01-0001", "899-99-9999", "219-08-1234"] {
            assert!(us_ssn(ok), "{ok}");
        }
        for bad in [
            "000-12-3456",
            "666-12-3456",
            "900-12-3456",
            "123-00-6789",
            "123-45-0000",
            "123456789",
            "123-456-789",
            "123-45-678",
            "123-45-678a",
        ] {
            assert!(!us_ssn(bad), "{bad}");
        }
    }

    #[test]
    fn credit_card_fires_at_clean_boundaries_with_its_own_spelling() {
        let rules = structured_only(StructuredRule::CreditCard);
        for card in [
            "4111-1111-1111-1111",
            "4111 1111 1111 1111",
            "4111111111111111",
            "4111-1111 1111-1111",
        ] {
            let token = format!("cc~{}", digest("", card));
            assert_eq!(scrub(card, rules, ""), token, "{card}");
            assert_eq!(
                scrub(&format!("card {card} exp"), rules, ""),
                format!("card {token} exp"),
                "{card}"
            );
        }
        // A card glued to a following number still matches the card (the
        // digit-group re-scan): the maximal run is 20 digits, the longest
        // valid group end inside it is the card.
        let card = "4111-1111-1111-1111";
        assert_eq!(
            scrub(&format!("{card} 2025"), rules, ""),
            format!("cc~{} 2025", digest("", card))
        );
        // Luhn failures, over-long runs and non-boundary digits are the
        // identity, never a partial redaction.
        for text in [
            "4111-1111-1111-1112",
            "41111111111111110000",
            "411111111111",
            "4111-1111-1111",
        ] {
            assert!(
                matches!(scrub_pii(text, rules, ""), Cow::Borrowed(_)),
                "{text} should be the identity"
            );
        }
        // Deliberate corner: an all-zero run is vacuously Luhn-valid, so
        // the spec'd grammar (digits + Luhn only) matches it. Redacting a
        // placeholder is the safe direction, and adding a first-digit
        // rule would be grammar the ticket does not ask for.
        let zeros = "0000 0000 0000 0000";
        assert_eq!(scrub(zeros, rules, ""), format!("cc~{}", digest("", zeros)));
    }

    #[test]
    fn credit_card_enforces_non_alphanumeric_boundaries() {
        let rules = structured_only(StructuredRule::CreditCard);
        // Single-token embedded hex/alphanumeric runs (commit SHAs, directly
        // letter-glued cards, and 19-digit Luhn runs followed by a letter)
        // must stay untouched.
        for text in [
            "commit 0f9a4111111111111111b2 merged",
            "VISA4111111111111111",
            "x4111111111111111",
            "4111111111111111a",
            "4111-1111-1111-1111abc",
            "sk-4111-1111-1111-1111x",
            "4111111111111111110a",
        ] {
            assert!(
                matches!(scrub_pii(text, rules, ""), Cow::Borrowed(_)),
                "{text:?} must stay untouched"
            );
            let rep = scrub_pii_report(text, rules, "");
            assert_eq!(rep.text, text);
            assert!(
                rep.spans.is_empty(),
                "{text:?} should emit no spans, got {}",
                rep.spans.len()
            );
        }
        // The 19-digit Luhn card itself still scrubs when bounded cleanly.
        let card19 = "4111111111111111110";
        assert_eq!(
            scrub(card19, rules, ""),
            format!("cc~{}", digest("", card19))
        );

        // Longest cleanly bounded candidate wins: clean 19-digit spaced card
        // redacts whole as one token, while adding a glued letter to the final
        // group falls back to the 16-digit prefix and leaves `" 003a"` verbatim.
        let spaced = "4111 1111 1111 1111";
        let spaced19 = "4111 1111 1111 1111 003";
        let dashed = "4111-1111-1111-1111";
        let compact = "4111111111111111";
        let amex = "3782 822463 10005";
        let spaced_tok = format!("cc~{}", digest("", spaced));
        let spaced19_tok = format!("cc~{}", digest("", spaced19));
        let dashed_tok = format!("cc~{}", digest("", dashed));
        let compact_tok = format!("cc~{}", digest("", compact));
        let amex_tok = format!("cc~{}", digest("", amex));

        let clean19_rep = scrub_pii_report(spaced19, rules, "");
        assert_eq!(clean19_rep.text, spaced19_tok);
        assert_eq!(clean19_rep.spans.len(), 1);
        assert_eq!(
            &spaced19[clean19_rep.spans[0].start..clean19_rep.spans[0].end],
            spaced19
        );

        let glued19 = format!("{spaced} 003a");
        let glued19_rep = scrub_pii_report(&glued19, rules, "");
        assert_eq!(glued19_rep.text, format!("{spaced_tok} 003a"));
        assert_eq!(glued19_rep.spans.len(), 1);
        assert_eq!(
            &glued19[glued19_rep.spans[0].start..glued19_rep.spans[0].end],
            spaced
        );
        assert_ne!(clean19_rep.text, spaced_tok);

        // Delimiter-separated groups (spaces, hyphens, underscores, non-ASCII
        // neighbors) still redact their cleanly bounded group(s), including a
        // real card after an alphanumeric token or a cleanly space-bounded
        // 13-19 digit Luhn-valid suffix.
        for (input, expected) in [
            (
                format!("Order A123 {spaced}"),
                format!("Order A123 {spaced_tok}"),
            ),
            (format!("VISA4102 {amex}"), format!("VISA4102 {amex_tok}")),
            (
                format!("deadbeef-{dashed}-cafe"),
                format!("deadbeef-{dashed_tok}-cafe"),
            ),
            (format!("{spaced} 003a"), format!("{spaced_tok} 003a")),
            (format!("{spaced} 00px"), format!("{spaced_tok} 00px")),
            (format!("{spaced} 2025"), format!("{spaced_tok} 2025")),
            (format!("_{compact}_bar"), format!("_{compact_tok}_bar")),
            (
                format!("card_{dashed}_bar"),
                format!("card_{dashed_tok}_bar"),
            ),
            (format!("卡{dashed}元"), format!("卡{dashed_tok}元")),
            (format!("{dashed}-abc"), format!("{dashed_tok}-abc")),
            (format!("sk-{dashed}-x"), format!("sk-{dashed_tok}-x")),
        ] {
            let once = scrub(&input, rules, "");
            assert_eq!(once, expected, "{input:?}");
            assert!(
                matches!(scrub_pii(&once, rules, ""), Cow::Borrowed(_)),
                "{input:?} -> {once:?} must converge in one pass"
            );
        }
    }

    #[test]
    fn credit_card_preserves_bounded_canonical_uuids() {
        let rules = structured_only(StructuredRule::CreditCard);
        for text in [
            // Leading groups form a 16-digit Luhn-valid prefix before hex letters.
            "41111111-1111-1111-a000-000000000000",
            "run_id=41111111-1111-1111-a000-000000000000",
            "id: 41111111-1111-1111-A000-000000000000,",
            // Nil UUID is all zeros (vacuously Luhn-valid over its leading 16 digits).
            "00000000-0000-0000-0000-000000000000",
            // Trailing groups (`4111-111111111111`) form a cleanly bounded 16-digit
            // Luhn-valid card that would redact without canonical-UUID step-over.
            "deadbeef-cafe-babe-4111-111111111111",
            // 12-digit non-card whose `002a` prefix never bridges in
            // `credit_card_match_at`: `structured_pass`'s pass-level
            // canonical-UUID skip keeps the UUID's trailing 16-zero run
            // (`0000-000000000000`) from firing.
            "4111-1111-1111 002a0000-0000-0000-0000-000000000000",
            // `credit_card_match_at`'s `may_hold_uuid` bridge guard: without
            // it, `444 41111111-1111` forms a 15-digit Luhn-valid candidate
            // before the pass-level UUID skip is reached.
            "444 41111111-1111-1111-a000-000000000000",
        ] {
            assert!(
                matches!(scrub_pii(text, rules, ""), Cow::Borrowed(_)),
                "{text:?} must stay untouched"
            );
        }
        // Breaking the canonical-UUID framing restores redaction of the trailing
        // 16-digit card, confirming the exclusion above relies on UUID step-over.
        let unframed_uuid = "deadbeef0-cafe-babe-4111-111111111111";
        assert_eq!(
            scrub(unframed_uuid, rules, ""),
            format!("deadbeef0-cafe-babe-cc~{}", digest("", "4111-111111111111"))
        );
        // A real card adjacent to a canonical UUID scrubs only the card and
        // never swallows the UUID's leading decimal digits.
        let card = "4111-1111-1111-1111";
        let uuid = "002a0000-0000-0000-0000-000000000000";
        let adjacent = format!("{card} {uuid}");
        let expected = format!("cc~{} {uuid}", digest("", card));
        assert_eq!(scrub(&adjacent, rules, ""), expected);
        assert_eq!(scrub(&expected, rules, ""), expected);
        // Same in reverse order (UUID before card).
        let reverse = format!("41111111-1111-1111-a000-000000000000 {card}");
        assert_eq!(
            scrub(&reverse, rules, ""),
            format!(
                "41111111-1111-1111-a000-000000000000 cc~{}",
                digest("", card)
            )
        );
        // With both `iban` and `credit_card` active, an IBAN prefix separated
        // by a space from a canonical UUID must not bridge into the UUID's head
        // (nor leave the UUID's trailing card digits exposed to `credit_card`).
        let both = PiiRules {
            email: false,
            phone: false,
            keys: false,
            key_families: 0,
            structured: StructuredRules::NONE
                .with(StructuredRule::Iban)
                .with(StructuredRule::CreditCard),
        };
        let iban_uuid_bridge = "DE89 3704 0044 05 32013000-cafe-babe-4111-111111111111";
        assert!(
            matches!(scrub_pii(iban_uuid_bridge, both, ""), Cow::Borrowed(_)),
            "IBAN prefix must not bridge into a canonical UUID"
        );
        // A complete valid IBAN immediately before a canonical UUID still scrubs
        // the IBAN cleanly and leaves the UUID untouched.
        let valid_iban = "DE89 3704 0044 0532 0130 00";
        let uuid_with_card_tail = "32013000-cafe-babe-4111-111111111111";
        let iban_then_uuid = format!("{valid_iban} {uuid_with_card_tail}");
        assert_eq!(
            scrub(&iban_then_uuid, both, ""),
            format!("iban~{} {uuid_with_card_tail}", digest("", valid_iban))
        );
    }

    #[test]
    fn us_ssn_fires_at_clean_boundaries_only() {
        let rules = structured_only(StructuredRule::UsSsn);
        let ssn = "123-45-6789";
        let token = format!("ssn~{}", digest("", ssn));
        assert_eq!(scrub(ssn, rules, ""), token);
        assert_eq!(
            scrub(&format!("ssn {ssn} ok"), rules, ""),
            format!("ssn {token} ok")
        );
        for text in [
            "000-12-3456",
            "666-12-3456",
            "900-12-3456",
            "123-00-6789",
            "123-45-0000",
            "4123-45-6789",
            "123-45-67890",
            "123-45-6789-01",
            "123-45-678",
        ] {
            assert!(
                matches!(scrub_pii(text, rules, ""), Cow::Borrowed(_)),
                "{text} should be the identity"
            );
        }
    }

    #[test]
    fn ipv4_fires_at_clean_boundaries_only() {
        let rules = structured_only(StructuredRule::Ipv4);
        let addr = "192.168.0.1";
        let token = format!("ipv4~{}", digest("", addr));
        assert_eq!(scrub(addr, rules, ""), token);
        assert_eq!(
            scrub(&format!("connect to {addr}. done"), rules, ""),
            format!("connect to {token}. done")
        );
        for text in [
            "256.0.0.1",
            "1.2.3",
            "x256.0.0.1",
            "999.1.2.3.4",
            ".1.2.3.4",
        ] {
            assert!(
                matches!(scrub_pii(text, rules, ""), Cow::Borrowed(_)),
                "{text} should be the identity"
            );
        }
        // A quad inside a longer dotted numeral is a complete address:
        // over-redaction in the safe direction, and the reason the pass
        // needs no chain lookahead (see the scanner's doc).
        assert_eq!(
            scrub("1.2.3.4.5", rules, ""),
            format!("ipv4~{}.5", digest("", "1.2.3.4"))
        );
    }

    #[test]
    fn iban_fires_at_clean_boundaries_only() {
        let rules = structured_only(StructuredRule::Iban);
        let iban = "DE89 3704 0044 0532 0130 00";
        let token = format!("iban~{}", digest("", iban));
        assert_eq!(scrub(iban, rules, ""), token);
        assert_eq!(
            scrub(&format!("pay to {iban} now"), rules, ""),
            format!("pay to {token} now")
        );
        // A bad check pair, an unregistered country, a wrong length, a
        // glued word and a lowercase spelling all stay verbatim.
        for text in [
            "DE89 3704 0044 0532 0130 01",
            "ZZ89 3704 0044 0532 0130 00",
            "DE89 3704 0044 0532 0130",
            "xDE89 3704 0044 0532 0130 00",
            "de89 3704 0044 0532 0130 00",
        ] {
            assert!(
                matches!(scrub_pii(text, rules, ""), Cow::Borrowed(_)),
                "{text} should be the identity"
            );
        }
    }

    #[test]
    fn structured_tokens_outrank_the_phone_pass_at_a_shared_span() {
        // What this cell pins, stated exactly: enabling the structured
        // rules alongside the phone rule yields the structured tokens
        // and nothing phone-shaped, and those tokens are phone breakers.
        //
        // Note what it does NOT claim: a dash-separated card and a
        // dashed SSN are not domestic phone shapes (that grammar wants
        // ten or eleven digits), so phone-only leaves them alone — the
        // run-order dependence that is load-bearing is the SPACED-IBAN
        // one (`an_iban_outranks_the_domestic_phone_shape_inside_it`),
        // where the domestic re-cut would otherwise rewrite a digit
        // window inside the candidate.
        let rules = everything();
        let card = "4111-1111-1111-1111";
        let ssn = "123-45-6789";
        let phone_only = PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        assert_eq!(scrub(card, phone_only, ""), card);
        assert_eq!(scrub(ssn, phone_only, ""), ssn);
        assert_eq!(
            scrub(&format!("{card} {ssn}"), rules, ""),
            format!("cc~{} ssn~{}", digest("", card), digest("", ssn))
        );
        // The structured tokens are the phone pass's breakers: a second
        // pass over them is the identity.
        let once = scrub(&format!("{card} {ssn} +14155552671"), rules, "");
        assert!(matches!(scrub_pii(&once, rules, ""), Cow::Borrowed(_)));
    }

    #[test]
    fn a_candidate_inside_a_token_digest_is_a_breaker() {
        // A token's `~<12hex>` tail is derived material: the last digest
        // char here is a digit, and without the breaker `5.168.0.1` — a
        // complete quad — would open inside the digest and fire, breaking
        // the fixed point (`cc~<12hex>.168.0.1` is the realistic shape:
        // a redacted card immediately followed by an address). The
        // breaker steps over the span, so the pass leaves it alone.
        let rules = everything();
        for text in ["~0123456789a5.168.0.1", "x~0123456789a5.168.0.1"] {
            assert!(
                matches!(scrub_pii(text, rules, ""), Cow::Borrowed(_)),
                "{text} must not fire inside a token's digest"
            );
        }
        // A candidate that starts AFTER the digest is its own word and
        // still fires (the breaker is one token wide, not one word).
        let addr = "5.168.0.1";
        assert_eq!(
            scrub(&format!("~0123456789af{addr}"), rules, ""),
            format!("~0123456789afipv4~{}", digest("", addr))
        );
    }

    #[test]
    fn the_structured_pass_is_strictly_idempotent() {
        let rules = everything();
        for text in [
            "4111-1111-1111-1111",
            "123-45-6789",
            "DE89 3704 0044 0532 0130 00",
            "192.168.0.1",
            "a@b.co 4111-1111-1111-1111",
            "123-45-6789 123-45-6789",
            // The glued shapes a neighbouring redaction rewrites: the
            // tokens must not change any later boundary decision.
            "192.168.0.1.123-45-6789",
            "WD4111-1111-1111-1111192.168.0.1ND",
            "4111-1111-1111-1111.192.168.0.1",
            "192.168.0.1.192.168.0.1",
        ] {
            let once = scrub(text, rules, "");
            assert_ne!(once, text, "{text}");
            assert!(
                matches!(scrub_pii(&once, rules, ""), Cow::Borrowed(_)),
                "{text} -> {once} did not converge in one pass"
            );
        }
    }

    #[test]
    fn default_rules_leave_the_structured_shapes_alone() {
        // The domain boundary: these rules are opt-in, so `rules=None`
        // (the `PII_RULES_DEFAULT` preset) never redacts a card, an SSN
        // or an address. The phone rule is exactly why the boundary
        // matters: it is recall-biased and must not start eating build
        // ids, and the structured rules must not fire without the
        // caller asking for them.
        for text in ["4111-1111-1111-1111", "123-45-6789", "192.168.0.1"] {
            assert!(
                matches!(scrub_pii(text, PiiRules::BOTH, ""), Cow::Borrowed(_)),
                "{text} should need an opt-in"
            );
        }
    }

    #[test]
    fn an_iban_outranks_the_domestic_phone_shape_inside_it() {
        // A spaced IBAN carries space-bridged 10-digit windows the
        // pre-existing domestic phone matcher treats as numbers; with the
        // structured pass enabled the IBAN is ONE token, taken before the
        // phone pass can see it. This is what the canonical pass order
        // buys, and why the structured rules exist at all.
        let iban = "DE89 3704 0044 0532 0130 00";
        assert_eq!(
            scrub(iban, everything(), ""),
            format!("iban~{}", digest("", iban))
        );
        // The default lanes are unchanged: the phone matcher still
        // tokenizes the windows it always has, so the default output is
        // neither the identity nor the IBAN token (the pre-existing
        // behaviour this opt-in rule is for).
        let defaulted = scrub(iban, PiiRules::BOTH, "");
        assert_ne!(defaulted, iban);
        assert!(!defaulted.contains("3704"), "{defaulted}");
        assert!(!defaulted.contains("iban~"), "{defaulted}");
    }

    #[test]
    fn the_report_counts_and_maps_structured_spans() {
        let text = "card 4111-1111-1111-1111 ssn 123-45-6789 iban DE89 3704 0044 0532 0130 00 ip 192.168.0.1";
        let rep = scrub_pii_report(text, everything(), "");
        assert_eq!(rep.text, scrub(text, everything(), ""));
        assert_eq!(
            rep.structured_counts,
            [1usize, 1, 1, 1],
            "counts are in StructuredRule::ALL order"
        );
        let spans: Vec<(SpanKind, usize, usize)> =
            rep.spans.iter().map(|s| (s.kind, s.start, s.end)).collect();
        let located = |needle: &str| {
            let start = text.find(needle).expect("needle in the input");
            (start, start + needle.len())
        };
        for (kind, needle) in [
            (StructuredRule::CreditCard, "4111-1111-1111-1111"),
            (StructuredRule::UsSsn, "123-45-6789"),
            (StructuredRule::Iban, "DE89 3704 0044 0532 0130 00"),
            (StructuredRule::Ipv4, "192.168.0.1"),
        ] {
            let (start, end) = located(needle);
            assert!(
                spans.contains(&(SpanKind::Structured(kind), start, end)),
                "{kind:?} span {start}..{end} missing from {spans:?}"
            );
        }
        // The report's spans reconstruct the text byte-exactly: every
        // structured token is `<prefix>~<digest of its own input span>`.
        let mut rebuilt = String::new();
        let mut frontier = 0;
        for span in &rep.spans {
            rebuilt.push_str(&text[frontier..span.start]);
            let matched = &text[span.start..span.end];
            match span.kind {
                SpanKind::Structured(r) => {
                    rebuilt.push_str(&format!("{}~{}", r.token_prefix(), digest("", matched)));
                }
                other => panic!("unexpected span kind {other:?}"),
            }
            frontier = span.end;
        }
        rebuilt.push_str(&text[frontier..]);
        assert_eq!(rebuilt, rep.text);
    }

    #[test]
    fn a_structured_span_maps_back_through_the_email_pass() {
        // The structured pass runs on the email pass's output, so its
        // spans need the same two-hop map back the phone pass has: an
        // email ahead of a card shifts every later span.
        let text = "a@b.co then 4111-1111-1111-1111";
        let rep = scrub_pii_report(text, everything(), "");
        let card_start = text.find("4111").expect("card in the input");
        let card = &text[card_start..];
        assert_eq!(
            rep.spans
                .iter()
                .filter(|s| matches!(s.kind, SpanKind::Structured(StructuredRule::CreditCard)))
                .map(|s| (s.start, s.end))
                .collect::<Vec<_>>(),
            vec![(card_start, card_start + card.len())]
        );
        assert_eq!(rep.text, scrub(text, everything(), ""));
    }

    #[test]
    fn the_preset_names_agree_with_the_rules() {
        for (i, name) in PII_RULES_STRUCTURED_NAMES.iter().enumerate() {
            assert_eq!(*name, StructuredRule::ALL[i].name());
        }
        assert_eq!(
            PII_RULES_DEFAULT_NAMES,
            ["contact_email", "contact_phone", "api_keys"]
        );
        assert_eq!(
            PII_RULES_ALL_NAMES,
            [
                "api_keys",
                "contact_email",
                "iban",
                "credit_card",
                "us_ssn",
                "ipv4",
                "contact_phone"
            ]
        );
        // The accepted set prints exactly what parses: every name in the
        // ALL tuple is a rule the parse knows.
        for name in PII_RULES_ALL_NAMES {
            assert!(
                PII_RULES_DEFAULT_NAMES.contains(&name)
                    || PII_RULES_STRUCTURED_NAMES.contains(&name),
                "{name} is in no preset"
            );
        }
        let merged = |names: &[&str]| {
            names.iter().fold(PiiRules::NONE, |rules, name| {
                rules.merge(rules_from_name(name).expect("a known PII rule"))
            })
        };
        assert_eq!(merged(&PII_RULES_DEFAULT_NAMES), PiiRules::BOTH);
        assert_eq!(merged(&PII_RULES_STRUCTURED_NAMES), PiiRules::STRUCTURED);
        assert_eq!(merged(&PII_RULES_ALL_NAMES), PiiRules::ALL);
        assert_eq!(rules_from_name("not_a_rule"), None);
    }

    #[test]
    fn a_dash_chained_id_after_a_short_prefix_is_not_sliced_mid_token() {
        // Unspaced overshoot advances past the whole dash-chained token rather
        // than re-anchoring mid-token: this 25-digit run is neither a valid
        // phone nor a Luhn credit card, so it stays untouched (strictly
        // idempotent) instead of slicing out a tail and exposing a spurious
        // second-pass credit-card fragment.
        let rules = everything();
        let text = "3704 004474111-1111-1111-1111IW2=Oa";
        assert!(matches!(scrub_pii(text, rules, ""), Cow::Borrowed(_)));
    }

    #[test]
    fn hard_negative_floods_stay_identity() {
        // Every scanner draws from a bounded window (a 19-digit run, a dot
        // chain's four octets, a 4-character IBAN head, an 11-byte SSN),
        // so a flood of near-miss candidate starts is rejected after
        // constant work each instead of walking an unbounded run. These
        // shapes are hard negatives — nothing may fire — at 160-340 KiB,
        // far past the point where a quadratic run walk would crawl.
        let rules = everything();
        for flood in [
            // A run longer than 19 digits has no digit-group end inside
            // the window: the credit-card arm must walk 19 bytes and give
            // up, every time.
            "12345678901234567890".repeat(15_000),
            // A dotted numeral chain whose first octet is out of range:
            // every start inside it is glued to a digit or a dot, so the
            // address arm rejects each one after constant work.
            "999.1.2.3.4.".repeat(20_000),
            // An unregistered IBAN country: the length table answers
            // before any tail is walked.
            "AB12 ".repeat(20_000),
            // Structural SSN placeholders, comma-separated so no
            // adjacent run can spell a card: the 11-byte shape is read
            // and rejected at the first violated assignment rule.
            "000-00-0000,".repeat(20_000),
            // A list of all-digit canonical UUIDs: nothing to fire on, and no
            // hex letter to break the phone-class run, so the whole list is one
            // run. The phone pass steps over each UUID as it reaches it in one
            // linear pass instead of re-walking the remaining run per UUID.
            "12345678-9012-3456-7890-123456789012 ".repeat(15_000),
        ] {
            assert!(
                matches!(scrub_pii(&flood, rules, ""), Cow::Borrowed(_)),
                "a hard-negative flood matched: {:?}",
                &flood[..flood.len().min(48)]
            );
        }
    }

    #[test]
    fn domestic_phone_preserves_timestamps_ipv4_netmasks_and_ip_port_pairs() {
        let phone_only = PiiRules {
            email: false,
            phone: true,
            keys: false,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        let cases = [
            "2024-01-15 12:34:56",
            "2024-01-15 12:34:56,789",
            "2024-01-15 12:34:56.789",
            "2024-01-15 12:34:56+00:00",
            "2024-01-15 12:34",
            "2024-01-15 12",
            "2023-12-31 23:59:59",
            "2025-06-30 00:00:00",
            "[2024-01-15 12:34:56]",
            "(2024-01-15 12:34:56)",
            "1 2024-01-15 12:34:56",
            "127.0.0.1 8080",
            "INFO connect 127.0.0.1 8080 failed",
            "192.168.1.1 443",
            "255.255.255.0",
            "config netmask=255.255.255.0 gateway=10.0.0.1",
            "192.168.100.10",
        ];
        for text in cases {
            assert!(
                matches!(scrub_pii(text, phone_only, ""), Cow::Borrowed(_)),
                "phone-only misclassified {text:?}"
            );
            assert!(
                matches!(scrub_pii(text, PiiRules::BOTH, ""), Cow::Borrowed(_)),
                "default rules misclassified {text:?}"
            );
        }
        // A real phone adjacent to a timestamp still redacts while the
        // technical prefix survives byte-for-byte.
        let bridged = "2024-01-15 12 415-555-2671";
        let out = scrub(bridged, phone_only, "");
        assert_eq!(
            out,
            format!("2024-01-15 12 ~{}", token_digest("", "415-555-2671"))
        );
        assert!(matches!(scrub_pii(&out, phone_only, ""), Cow::Borrowed(_)));

        // A leading-`1` ip+port bridged to ONE more digit is still a
        // non-phone shape at eleven digits (`192.168.100.1 0` remains
        // ipv4+port): the grown group is spent rejected, the pair
        // survives, and only the following phone scrubs.
        let ip_port = "192.168.100.1 0 415-555-2671";
        let out = scrub(ip_port, phone_only, "");
        assert_eq!(
            out,
            format!("192.168.100.1 0 ~{}", token_digest("", "415-555-2671"))
        );
        assert!(matches!(scrub_pii(&out, phone_only, ""), Cow::Borrowed(_)));

        let log_line = "2024-01-15 12:34:56,789 INFO login user=alice@example.com ok";
        let scrubbed_log = scrub(log_line, PiiRules::BOTH, "");
        assert!(scrubbed_log.starts_with("2024-01-15 12:34:56,789 INFO login user=@example.com~"));
    }

    #[test]
    fn domestic_phone_preserves_canonical_uuids() {
        let phone = phone_only();
        let preserved_cases = [
            "96964210-92db-4a47-b4e4-861204680757",
            "96964210-92DB-4A47-B4E4-861204680757",
            "16964210-923b-4a47-b4e4-861204680757",
            "DEADBEEF-1234-5678-90AB-CDEF12345678",
            "ABCDEF12-3456-7890-ABCD-EF1234567890",
            "00000000-AB12-3456-7890-ABCDEF123456",
            "(96964210-92db-4a47-b4e4-861204680757)",
            "run_id=96964210-92db-4a47-b4e4-861204680757",
            "1 96964210-92db-4a47-b4e4-861204680757",
            "9 96964210-92db-4a47-b4e4-861204680757",
            "96964210-92DB-4A47-B4E4-ABCDEF012345 6789",
        ];
        for text in preserved_cases {
            let out = scrub_pii(text, phone, "");
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "phone-only corrupted UUID in {text:?}: got {out:?}"
            );
            let default_out = scrub_pii(text, PiiRules::BOTH, "");
            assert!(
                matches!(default_out, Cow::Borrowed(_)),
                "default rules corrupted UUID in {text:?}: got {default_out:?}"
            );
            let rep = scrub_pii_report(text, phone, "");
            assert_eq!(rep.phone_count, 0, "report counted phone in {text:?}");
            assert!(rep.spans.is_empty(), "report emitted spans for {text:?}");
        }
    }

    #[test]
    fn the_uuid_guard_sees_every_spelling_it_must_and_nothing_else() {
        // `may_hold_canonical_uuid` decides whether the pass probes for
        // canonical UUIDs at all. Both directions are load-bearing: a
        // spelling it misses loses the UUID exclusion (its head scrubs), and
        // the shapes below it must reject are the contact-free text a
        // phone-only caller actually hands the pass — answering `true` there
        // reintroduces the per-digit probe this guard exists to remove.
        for text in [
            "96964210-92db-4a47-b4e4-861204680757",
            "96964210-92DB-4A47-B4E4-861204680757",
            "00000000-AB12-3456-7890-ABCDEF123456",
            "\u{661}96964210-92db-4a47-b4e4-861204680757",
            "415-555-2671 96964210-92db-4a47-b4e4-861204680757",
        ] {
            assert!(
                may_hold_canonical_uuid(text.as_bytes()),
                "guard missed the UUID in {text:?}"
            );
        }
        for text in [
            "2026-12-04T23:50:31Z INFO request id=abc123 status=200 latency=12ms",
            "The intake desk rang +1 (415) 555-2671 twice about ticket 4096.",
            "well-known - state-of-the-art - up-to-date",
            "96964210:92db:4a47:b4e4:861204680757",
        ] {
            assert!(
                !may_hold_canonical_uuid(text.as_bytes()),
                "guard over-reported UUID material in {text:?}"
            );
        }
    }

    #[test]
    fn domestic_phone_redacts_phones_adjacent_to_canonical_uuids() {
        let phone = phone_only();
        // Adjacent real domestic phones beside a canonical UUID must still
        // redact while the UUID survives byte-for-byte, including when the
        // UUID tail ends in decimal digits before a space-separated phone
        // (which otherwise swallows the phone into an overshooting run).
        let adjacent_cases = [
            (
                "deadbeef-92db-4a47-b4e4-abcdef012345 415 555-2671",
                format!(
                    "deadbeef-92db-4a47-b4e4-abcdef012345 ~{}",
                    token_digest("", "415 555-2671")
                ),
            ),
            (
                "415-555-2671 96964210-92db-4a47-b4e4-861204680757",
                format!(
                    "~{} 96964210-92db-4a47-b4e4-861204680757",
                    token_digest("", "415-555-2671")
                ),
            ),
            (
                "96964210-92db-4a47-b4e4-861204680757 415-555-2671",
                format!(
                    "96964210-92db-4a47-b4e4-861204680757 ~{}",
                    token_digest("", "415-555-2671")
                ),
            ),
            (
                "96964210-92db-4a47-b4e4-abcdef012345 415 555-2671",
                format!(
                    "96964210-92db-4a47-b4e4-abcdef012345 ~{}",
                    token_digest("", "415 555-2671")
                ),
            ),
            (
                // A space-bridged pair whose run is CUT at the chained UUID:
                // the bridged group still scrubs, the chained prefix does
                // not (the residual), and the UUID survives whole.
                "415-555-2671 415-555-2672-96964210-92db-4a47-b4e4-861204680757",
                format!(
                    "~{} 415-555-2672-96964210-92db-4a47-b4e4-861204680757",
                    token_digest("", "415-555-2671")
                ),
            ),
        ];
        // A prefix CHAINED to a UUID (no intervening phone separator other
        // than a space) is identifier material, not a number: the whole
        // spelling stays. The `-` spelling rides the space-bridged case
        // above; these pin the other three separators the phone class
        // admits, which only the `chained_to_canonical_uuid` space test
        // separates from a match.
        for text in [
            "415.555.2671.96964210-92db-4a47-b4e4-861204680757",
            "415 555 2671(96964210-92db-4a47-b4e4-861204680757",
            "415-555-2671)96964210-92db-4a47-b4e4-861204680757",
        ] {
            assert_eq!(scrub(text, phone, ""), text, "chained prefix redacted");
        }
        for (text, expected) in adjacent_cases {
            let out = scrub(text, phone, "");
            assert_eq!(out, expected, "adjacent phone/UUID mismatch for {text:?}");
            assert!(
                matches!(scrub_pii(&out, phone, ""), Cow::Borrowed(_)),
                "scrubbed output not idempotent for {text:?}: {out:?}"
            );
        }
    }

    #[test]
    fn domestic_phone_uuid_breaker_keeps_its_boundaries() {
        let phone = phone_only();
        // A UUID is opaque only when it is INTACT and BOUNDED: no ASCII
        // alphanumeric glued to either edge. The near-misses stay ordinary
        // digit runs, so the head run still scrubs where the spelling
        // presents one — exactly the ten-digit head, never the UUID tail.
        for (text, head) in [
            ("96964210-92dbb-4a47-b4e4-861204680757", "96964210-92"), // 5-char second group
            ("96964210-92db-4a47-b4e4-861204680757x", "96964210-92"), // glued right
            ("x96964210-92db-4a47-b4e4-861204680757", "96964210-92"), // glued left
        ] {
            let out = scrub(text, phone, "");
            assert_eq!(
                out,
                text.replacen(head, &format!("~{}", token_digest("", head)), 1),
                "unbounded UUID-shaped run must match exactly its head: {text:?}"
            );
        }
        // … and a spelling whose digit run the non-hex char splits stays the
        // identity, exactly as it did before the breaker existed.
        let split = "9696421g-92db-4a47-b4e4-861204680757";
        assert!(matches!(scrub_pii(split, phone, ""), Cow::Borrowed(_)));
        // The boundary test is ASCII-only: a multi-byte letter or another
        // script's Nd digit beside a UUID is not an ASCII alphanumeric, so
        // the UUID stays bounded and opaque.
        for text in [
            "é96964210-92db-4a47-b4e4-861204680757",
            "96964210-92db-4a47-b4e4-861204680757١",
        ] {
            assert!(
                matches!(scrub_pii(text, phone, ""), Cow::Borrowed(_)),
                "a non-ASCII neighbour unbounded the UUID: {text:?}"
            );
        }
        // A `+`-led run stays international territory: the breaker is
        // domestic-only, so the quoted-pin prefix still tokenizes — the
        // three kept code points, then the digest of the whole match.
        for (text, matched) in [
            ("+96964210-92db-4a47-b4e4-861204680757", "+96964210-92"),
            ("+1 96964210-92db-4a47-b4e4-861204680757", "+1 96964210-92"),
        ] {
            let out = scrub(text, phone, "");
            let prefix: String = matched.chars().take(3).collect();
            assert_eq!(
                out,
                text.replacen(
                    matched,
                    &format!("{prefix}~{}", token_digest("", matched)),
                    1
                ),
                "`+`-led run lost its match: {text:?}"
            );
        }
        // An all-digit UUID beside a phone: the UUID survives whole and the
        // phone after it still scrubs (its digit tail is not a number's
        // head).
        let text = "(10000000-0000-1000-0000-000012345678 415 555-2671";
        assert_eq!(
            scrub(text, phone, ""),
            format!(
                "(10000000-0000-1000-0000-000012345678 ~{}",
                token_digest("", "415 555-2671")
            )
        );
    }

    #[test]
    fn domestic_phone_uuid_breaker_blocks_entry_from_a_unicode_digit() {
        // The ASCII-only boundary admits a non-ASCII Nd digit immediately
        // before a UUID. That digit is phone-class, so the UUID can open in
        // the middle of a class run even without a separator; its nine-digit
        // head must not complete a ten-digit phone with the neighbour.
        let text = "\u{0661}96964210-9bdb-4a47-b4e4-861204680757";
        assert!(
            matches!(scrub_pii(text, phone_only(), ""), Cow::Borrowed(_)),
            "a Unicode digit entered the bounded UUID: {text:?}"
        );
        let with_phone = format!("{text} 415 555-2671");
        assert_eq!(
            scrub(&with_phone, phone_only(), ""),
            format!("{text} ~{}", token_digest("", "415 555-2671"))
        );
    }

    #[test]
    fn domestic_phone_uuid_corners_stay_strictly_idempotent() {
        let phone = phone_only();
        // The two shapes where an emitted match rewrites the boundary of a
        // later UUID-shaped window: the frontier (`emitted`) and the chained
        // rejection are what keep the second pass off them.
        for text in [
            // A `+`-led match consumes the UUID's opening groups …
            "+12345678-12AB-1234-5678-90CDEF123456",
            // … and a following phone's token newly bounds the UUID.
            "415-555-2671-00000000-0000-0000-0000-00000000000A415-555-2671",
        ] {
            let once = scrub(text, phone, "");
            assert_ne!(once, text, "the phone pass must still fire: {text:?}");
            assert!(
                matches!(scrub_pii(&once, phone, ""), Cow::Borrowed(_)),
                "phone-only re-fired on its own output: {text:?} -> {once:?}"
            );
        }
    }

    #[test]
    fn jwt_marker_accepts_case_insensitive_bearer_and_whitespace() {
        let keys_only = PiiRules {
            email: false,
            phone: false,
            keys: true,
            key_families: KEY_FAMILY_MASK_ALL,
            structured: StructuredRules::NONE,
        };
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc";
        let cases = [
            ("Bearer", format!("Bearer {jwt}")),
            ("bearer", format!("bearer {jwt}")),
            ("BEARER", format!("BEARER {jwt}")),
            ("bEaReR", format!("bEaReR {jwt}")),
            ("Bearer", format!("Bearer\t{jwt}")),
            ("Bearer", format!("Bearer  {jwt}")),
            ("Bearer", format!("Bearer\n{jwt}")),
            ("Bearer", format!("Bearer\r\n{jwt}")),
        ];
        for (scheme, text) in cases {
            let out = scrub(&text, keys_only, "");
            assert_eq!(
                out,
                format!("{scheme}~{}", token_digest("", &text)),
                "{text:?}"
            );
            assert!(
                matches!(scrub_pii(&out, keys_only, ""), Cow::Borrowed(_)),
                "JWT token must be a fixed point: {out:?}"
            );
        }
        // Glued without whitespace or behind a word character must not fire.
        for non_match in [
            format!("bearer{jwt}"),
            format!("xbearer {jwt}"),
            "bearer eyJ.a.b".to_owned(),
        ] {
            assert!(
                matches!(scrub_pii(&non_match, keys_only, ""), Cow::Borrowed(_)),
                "unexpected JWT match on {non_match:?}"
            );
        }
    }

    #[test]
    fn report_span_names_match_the_static_report_contract() {
        assert_eq!(SpanKind::Email.report_name(), "contact_email");
        assert_eq!(SpanKind::Phone.report_name(), "contact_phone");
        for (family, name) in KeyFamily::ALL.iter().zip(KEY_FAMILY_NAMES) {
            assert_eq!(family.report_name(), format!("api_keys:{}", family.name()));
            assert_eq!(family.report_name(), format!("api_keys:{name}"));
        }
        for rule in StructuredRule::ALL {
            assert_eq!(SpanKind::Structured(rule).report_name(), rule.name());
        }
    }
}
