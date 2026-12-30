//! Zero-regex RFC 3986 ASCII URL detection behind the declarative redactor's
//! `url` rule.
//!
//! A `url` rule names the schemes it accepts and, optionally, hosts whose
//! whole URL tokens are exempt. Detection is one forward walk per scan with
//! no regex engine or automaton, and every byte is examined a bounded number
//! of times whatever the input's shape.
//!
//! # Why this is not an existing URL library
//!
//! The ecosystem autolinkers were assessed and rejected for this job, not
//! missed: the closest candidate (`linkify 0.12.0`) drops `#` fragments on a
//! bare fragment, swallows the backslash of a JSON escape, accepts an empty
//! host and `http://[:::]`, and has no scheme filter, and its isolated WASM
//! cost was about 30 KB. A redactor needs the opposite trade on every one of
//! those: a missed URL is a secret left in the clear, and a false positive
//! only redacts too much. The grammar here is therefore a strict subset of RFC
//! 3986 (ASCII only, configured schemes only, `std::net` for address literals)
//! with the fail-closed choices the rest of the redaction family makes.
//!
//! # What counts as a URL
//!
//! A candidate is anchored on the literal `://`, and the scheme behind it is
//! read backwards over at most [`MAX_SCHEME_BYTES`] bytes of the RFC 3986
//! scheme grammar (`[A-Za-z0-9+.-]`, so a prefix like `foo-https://x` reads as
//! the longer scheme `foo-https`). The run must start with an ASCII letter,
//! must be one of the configured schemes (ASCII-case-insensitively), and must
//! not be preceded by a Python word character, so `_https://x` or `éhttps://x`
//! is a longer token rather than a URL. Nothing here is IRI aware: a non-ASCII
//! scalar ends the URL at the last ASCII byte, and a percent-encoded UTF-8
//! sequence stays inside it.
//!
//! The authority is read forwards to the first `/`, `?`, `#`, ASCII
//! whitespace, control byte, non-ASCII byte, or framing byte (the quotes, the
//! angle brackets, the backtick, and the backslash a JSON or log escape
//! leaves in place). A `@` in the authority is userinfo and the last one wins,
//! so a credentialed URL is one whole token. The host after it is a bracketed
//! IPv6 literal parsed by `std::net::Ipv6Addr`, a canonical registered name
//! over `[A-Za-z0-9._-]` with at least one alphanumeric, no leading dot, and
//! no empty label, or a non-canonical ASCII host carrying percent-escapes or
//! non-delimiter sub-delims (`%`, `~`, `$`, `!`, `*`, `+`, still requiring at
//! least one alphanumeric, no leading dot, and no empty label, and never
//! eligible for `allow_hosts`). Log and key-value delimiters (`&`, `,`, `;`,
//! `=`, brackets, parens, braces) stay outside the host and authority-residue
//! classes so surrounding framing survives intact. A port is the RFC 3986
//! `*DIGIT` spelling, including an empty port before `/`, `?`, or `#` (which
//! redacts the whole URL and fails closed on `allow_hosts`); non-framing
//! authority residue after a host or port (such as `:8080%2f/path`,
//! `:8080O?token=…`, or `|x?token=…`) stays inside the token so trailing
//! components cannot leak in the clear, while failing closed on `allow_hosts`.
//! Trailing prose punctuation (`.`, `!`, `:`) not followed by a component, or
//! a colon before non-digit text without a following component, ends the URL
//! before it.
//!
//! Rejected authority shapes fail closed when a URL component or non-framing
//! authority residue follows: a registered name that fails the label-shape
//! check (such as `https://a..b/?token=…` or `https://.example.com/?token=…`),
//! a closed bracketed literal that fails `Ipv6Addr` parsing (such as
//! `https://[:::]/?token=…`), or an empty host followed by a non-empty path,
//! query, or fragment (such as `file:///etc/passwd`, `https:///?token=…`, or
//! `https://?token=…`) redacts the whole URL token and is never eligible for
//! `allow_hosts`. Bare or prose spellings without a component or non-framing
//! residue (`https://`, `https://, next`, `https://.`, `https://)`,
//! `https://.invalid`, `https://[:::]`, `file:///`) remain unmatched. A path,
//! query, or fragment is read to the byte that ends the URL,
//! keeping balanced `()`, `[]`, and `{}` pairs inside it (a Wikipedia article
//! title, an IPv6 literal in a query) and stopping at an unmatched closing
//! delimiter. Trailing prose punctuation (`.`, `,`, `;`, `:`, `!`, `?`) is
//! trimmed, which is also what normalizes a trailing FQDN dot.
//!
//! # Why the walk is linear
//!
//! The anchor search is `memchr::memmem` from the scan cursor, and every
//! accepted URL advances the cursor past its own end, whatever the caller
//! does with it. A rejected candidate resumes the anchor search at the byte
//! its authority scan stopped on, rewinding one byte when that stop is the
//! first slash of a nested `://`. Failed authority intervals stay disjoint
//! apart from that one byte, and no anchor is hidden behind bytes already
//! walked. The remaining overlap is the bounded backward scheme walk at each
//! anchor, a constant.
//!
//! # Host exemptions
//!
//! `allow_hosts` is a safety boundary, so it fails closed on every ambiguity:
//!
//! - a URL carrying userinfo is never exempt, because the credentials are the
//!   part the operator cannot see in a host list;
//! - the exemption is decided by parsing the ORIGINAL text's URL, never a
//!   folded or compatibility spelling of it, so an invisible or lookalike
//!   character inside a host cannot forge an allowlisted one;
//! - a percent-encoded or otherwise non-canonical authority is never exempt,
//!   even when the candidate's prefix is a valid allowlisted host;
//! - matching is ASCII-case-insensitive by DNS semantics, independent of
//!   `allow_case_insensitive`, and recognizes an IPv4 or IPv6 literal by
//!   address value rather than by spelling;
//! - a `*.domain` entry matches one or more subdomain labels and never the
//!   bare domain, so suffix spoofing (`docs.example.com.evil.com`,
//!   `evil-example.com`) cannot match;
//! - the exemption covers the whole matched URL token, leftmost and
//!   non-overlapping, so allowlisting an outer URL also covers anything
//!   spelled inside its own path or query.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::ControlFlow;

use memchr::memmem;

use crate::char_class_impl::{is_python_word, is_scheme_byte};
use crate::redactor_error::{RedactorError, Result};
use crate::scrub_impl::{is_host_byte, is_valid_host_prefix};

/// The most schemes one `url` rule may accept.
pub const MAX_SCHEMES: usize = 32;

/// The longest scheme one `url` rule may accept, in bytes. RFC 3986 puts no
/// bound on a scheme spelling; this is the scanner's bounded backward walk,
/// and a longer run is read as part of a longer token.
pub const MAX_SCHEME_BYTES: usize = 64;

/// The most `allow_hosts` entries one `url` rule may carry: the same cap the
/// redactor's other allowlists use.
pub const MAX_ALLOW_HOSTS: usize = 128;

/// The literal every candidate hangs on.
const ANCHOR: &[u8] = b"://";

/// One detected URL, in the scanned text's byte coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UrlSpan {
    /// The scheme's first byte.
    pub start: usize,
    /// One past the last byte of the URL.
    pub end: usize,
}

/// One compiled `url` rule: the accepted schemes, ASCII-lowercased,
/// deduplicated, and sorted so a candidate costs one binary search, plus the
/// compiled host exemptions.
pub struct UrlScanner {
    schemes: Vec<Box<str>>,
    hosts: HostAllowList,
}

impl UrlScanner {
    /// Compile a scheme list and a host exemption list, returning the scanner
    /// and the spec bytes it charges against the redactor's budget.
    ///
    /// `schemes` is `1..=`[`MAX_SCHEMES`] RFC 3986 scheme spellings, each
    /// `1..=`[`MAX_SCHEME_BYTES`] ASCII bytes long. `allow_hosts` is at most
    /// [`MAX_ALLOW_HOSTS`] host spellings (exact ASCII hostname, IPv4/IPv6
    /// address, or leading `*.domain` wildcard).
    pub fn compile(schemes: &[String], allow_hosts: &[String]) -> Result<(Self, usize)> {
        if schemes.is_empty() {
            return Err(RedactorError::new("schemes must be non-empty"));
        }
        if schemes.len() > MAX_SCHEMES {
            return Err(RedactorError::new(format!(
                "schemes has {} entries (maximum {MAX_SCHEMES})",
                schemes.len()
            )));
        }
        let mut spec_bytes = 0usize;
        let mut compiled: Vec<Box<str>> = Vec::with_capacity(schemes.len());
        for scheme in schemes {
            if scheme.is_empty() {
                return Err(RedactorError::new("scheme entries must be non-empty"));
            }
            if scheme.len() > MAX_SCHEME_BYTES {
                return Err(RedactorError::new(format!(
                    "scheme {scheme:?} is longer than {MAX_SCHEME_BYTES} bytes"
                )));
            }
            if !is_scheme(scheme) {
                return Err(RedactorError::new(format!(
                    "scheme {scheme:?} is not an RFC 3986 scheme ([A-Za-z][A-Za-z0-9+.-]*)"
                )));
            }
            // Charged as written, before lowercasing and deduplication: the
            // budget bounds what the caller configured.
            spec_bytes += scheme.len();
            compiled.push(scheme.to_ascii_lowercase().into_boxed_str());
        }
        compiled.sort_unstable();
        compiled.dedup();
        let (hosts, host_bytes) = compile_hosts(allow_hosts)?;
        Ok((
            Self {
                schemes: compiled,
                hosts,
            },
            spec_bytes + host_bytes,
        ))
    }

    /// Does this scanner carry host exemptions? Callers use it to skip the
    /// projection an exemption check needs.
    pub fn has_allow_hosts(&self) -> bool {
        !self.hosts.is_empty()
    }

    /// Report every URL in `text`, leftmost and non-overlapping, until
    /// `visit` asks to stop.
    pub fn find_spans(&self, text: &str, mut visit: impl FnMut(UrlSpan) -> ControlFlow<()>) {
        let bytes = text.as_bytes();
        let mut cursor = 0usize;
        while cursor + ANCHOR.len() <= bytes.len() {
            let Some(offset) = memmem::find(&bytes[cursor..], ANCHOR) else {
                charge(bytes.len() - cursor);
                return;
            };
            charge(offset + ANCHOR.len());
            let anchor = cursor + offset;
            cursor = match self.scheme_before(text, bytes, anchor) {
                Some((scheme, start)) => match self.parse(text, start, anchor, scheme) {
                    ParseOutcome::Url(url) => {
                        let span = UrlSpan {
                            start: url.start,
                            end: url.end,
                        };
                        if visit(span).is_break() {
                            return;
                        }
                        url.end
                    }
                    ParseOutcome::Rejected(at) => {
                        // An authority can stop on the first slash of a
                        // nested `://` after scanning its colon. Rewind that
                        // one byte so the rejection cannot hide the nested
                        // URL; the bounded overlap keeps the walk linear.
                        if at > 0 && bytes[at - 1] == b':' && bytes.get(at) == Some(&b'/') {
                            at - 1
                        } else {
                            at
                        }
                    }
                },
                None => anchor + 1,
            };
        }
    }

    /// Is `candidate` in the full stage `original` an exempt URL?
    ///
    /// The full stage matters when the scanner ended a candidate inside a
    /// non-canonical authority. The candidate's own prefix can look like an
    /// allowlisted host, but the authority it came from must not be exempt.
    pub(crate) fn exempts_candidate(&self, original: &str, candidate: UrlSpan) -> bool {
        if self.hosts.is_empty()
            || candidate.start >= candidate.end
            || candidate.end > original.len()
        {
            return false;
        }
        let bytes = original.as_bytes();
        let Some(offset) = memmem::find(&bytes[candidate.start..candidate.end], ANCHOR) else {
            return false;
        };
        let anchor = candidate.start + offset;
        let Some((scheme, start)) = self.scheme_before(original, bytes, anchor) else {
            return false;
        };
        if start != candidate.start {
            return false;
        }
        match self.parse(original, start, anchor, scheme) {
            ParseOutcome::Url(url) => {
                url.end == candidate.end
                    && !url.userinfo
                    && !url.authority_has_noncanonical
                    && !url.authority_has_non_ascii
                    && url
                        .host
                        .as_ref()
                        .and_then(|host| host.id(original))
                        .is_some_and(|host| self.hosts.allows(&host))
            }
            ParseOutcome::Rejected(_) => false,
        }
    }

    /// The accepted scheme ending at `anchor` (the `:` of `://`) and where it
    /// starts, or `None` when the run behind the anchor is not one of this
    /// scanner's schemes.
    fn scheme_before(&self, text: &str, bytes: &[u8], anchor: usize) -> Option<(&str, usize)> {
        let mut start = anchor;
        while start > 0 && anchor - start <= MAX_SCHEME_BYTES {
            if !is_scheme_byte(bytes[start - 1]) {
                break;
            }
            start -= 1;
        }
        charge(anchor - start);
        if anchor - start > MAX_SCHEME_BYTES
            || start == anchor
            || !bytes[start].is_ascii_alphabetic()
        {
            return None;
        }
        // A scheme run that continues a longer token is not a scheme. The
        // backward walk crossed only ASCII scheme bytes, so `start` is a char
        // boundary and the scalar before it decides.
        if start > 0
            && text[..start]
                .chars()
                .next_back()
                .is_some_and(is_python_word)
        {
            return None;
        }
        let mut lowered = [0u8; MAX_SCHEME_BYTES];
        for (slot, &byte) in lowered.iter_mut().zip(&bytes[start..anchor]) {
            *slot = byte.to_ascii_lowercase();
        }
        let lowered = &lowered[..anchor - start];
        let index = self
            .schemes
            .binary_search_by(|entry| entry.as_bytes().cmp(lowered))
            .ok()?;
        Some((&self.schemes[index], start))
    }

    /// Parse the URL whose scheme starts at `start` and whose `://` anchor is
    /// at `anchor`.
    fn parse(&self, text: &str, start: usize, anchor: usize, scheme: &str) -> ParseOutcome {
        let bytes = text.as_bytes();
        let auth_start = anchor + ANCHOR.len();
        // One forward pass over the authority finds its end and the last `@`,
        // so a credentialed URL costs one walk and the userinfo split is the
        // RFC 3986 one.
        let mut auth_end = auth_start;
        let mut last_at = None;
        while auth_end < bytes.len() {
            let byte = bytes[auth_end];
            if ends_authority(byte) {
                break;
            }
            if byte == b'@' {
                last_at = Some(auth_end);
            }
            auth_end += 1;
        }
        charge(auth_end - auth_start);
        let userinfo = last_at.is_some();
        let host_start = last_at.map_or(auth_start, |at| at + 1);
        if host_start == auth_end {
            // An empty host (either an empty authority such as
            // `file:///etc/passwd` or `https://?token=...`, or userinfo with no
            // host such as `https://user:pass@/?token=...`). Bare or prose
            // spellings without a non-empty component payload (`https://`,
            // `https:///`, `https://?`, `file:///`, `https://example.com@`) stay
            // unmatched; a following path, query, or fragment redacts the whole
            // token fail-closed with no host exemption.
            if !bytes
                .get(auth_end)
                .is_some_and(|&byte| is_component_start(byte))
            {
                return ParseOutcome::Rejected(auth_end);
            }
            let raw_end = balanced_end(bytes, auth_end);
            let end = strip_prose(bytes, raw_end, auth_end);
            if !has_component_payload(&bytes[auth_end..end]) {
                return ParseOutcome::Rejected(raw_end);
            }
            return ParseOutcome::Url(ParsedUrl {
                start,
                end,
                host: None,
                userinfo,
                authority_has_noncanonical: scheme != "file" || userinfo,
                authority_has_non_ascii: false,
            });
        }
        let (host_end, floor, host, host_noncanonical, host_shape_rejected, host_reject_at) =
            if bytes[host_start] == b'[' {
                // Scan inside the authority for the closing `]` so invalid
                // bracketed literals such as `[:::]` or `[fe80::1%25eth0]` stay
                // recognized as closed brackets while an unclosed `[` stops at
                // `auth_end` (or a nested `[`) and never swallows a later anchor.
                let mut close = host_start + 1;
                while close < auth_end && bytes[close] != b']' && bytes[close] != b'[' {
                    close += 1;
                }
                charge(close - host_start);
                if close >= auth_end || bytes[close] != b']' {
                    return ParseOutcome::Rejected(close);
                }
                if text[host_start + 1..close].parse::<Ipv6Addr>().is_ok() {
                    (
                        close + 1,
                        close + 1,
                        Some(HostSpan {
                            start: host_start + 1,
                            end: close,
                            bracketed: true,
                        }),
                        false,
                        false,
                        close + 1,
                    )
                } else {
                    (close + 1, close + 1, None, true, true, close + 1)
                }
            } else {
                let mut scan_end = host_start;
                while scan_end < auth_end && is_extended_host_byte(bytes[scan_end]) {
                    scan_end += 1;
                }
                charge(scan_end - host_start);
                let mut host_end = scan_end;
                let followed_by_port_or_component = (scan_end < auth_end
                    && bytes[scan_end] == b':')
                    || (scan_end == auth_end
                        && bytes
                            .get(auth_end)
                            .is_some_and(|&byte| is_component_start(byte)));
                if !followed_by_port_or_component {
                    while host_end > host_start && bytes[host_end - 1] == b'!' {
                        host_end -= 1;
                    }
                    charge(scan_end - host_end);
                }
                let raw_host = &bytes[host_start..host_end];
                if let Some(trimmed) = trim_host_shape(raw_host) {
                    if raw_host.iter().all(|&byte| is_host_byte(byte)) {
                        (
                            host_end,
                            host_start + trimmed.len(),
                            Some(HostSpan {
                                start: host_start,
                                end: host_end,
                                bracketed: false,
                            }),
                            false,
                            false,
                            scan_end,
                        )
                    } else {
                        (
                            host_end,
                            host_start + trimmed.len(),
                            None,
                            true,
                            false,
                            scan_end,
                        )
                    }
                } else {
                    (host_end, host_end, None, true, true, scan_end)
                }
            };
        // A framing byte outside the host grammar ends the URL so log and prose
        // delimiters survive intact (`https://x.test, next`,
        // `url=https://x.test&k=v`). A colon starts a digit port or an empty
        // RFC 3986 port before `/`, `?`, or `#`; non-framing authority residue
        // after a host or port stays inside the token so trailing paths,
        // queries, and fragments redact whole while failing closed on
        // `allow_hosts`.
        let mut end = host_end;
        let mut empty_port = false;
        let mut has_port = false;
        if host_end < auth_end && bytes[host_end] == b':' {
            let mut port_end = host_end + 1;
            while port_end < auth_end && bytes[port_end].is_ascii_digit() {
                port_end += 1;
            }
            charge(port_end - host_end);
            if port_end > host_end + 1 {
                end = port_end;
                has_port = true;
            } else if port_end == auth_end
                && bytes
                    .get(auth_end)
                    .is_some_and(|&byte| is_component_start(byte))
            {
                end = port_end;
                empty_port = true;
            }
        }
        let mut has_authority_residue = false;
        let mut raw_residue_end = end;
        if end < auth_end {
            let mut residue_end = end;
            while residue_end < auth_end && !is_authority_framing(bytes[residue_end]) {
                residue_end += 1;
            }
            charge(residue_end - end);
            raw_residue_end = residue_end;
            let followed_by_component = residue_end == auth_end
                && bytes
                    .get(auth_end)
                    .is_some_and(|&byte| is_component_start(byte));
            let non_digit_colon = !has_port && !empty_port && bytes[end] == b':';
            if non_digit_colon {
                // A colon with no digits is prose unless non-framing residue
                // carries straight into a path, query, or fragment
                // (`https://x.test:pass` ends before `:`, while
                // `https://x.test:%2f/path?token=SECRET` redacts whole).
                if followed_by_component {
                    end = residue_end;
                    has_authority_residue = true;
                }
            } else {
                let trimmed_from = residue_end;
                if !followed_by_component {
                    while residue_end > end && is_prose_punctuation(bytes[residue_end - 1]) {
                        residue_end -= 1;
                    }
                    charge(trimmed_from - residue_end);
                }
                if residue_end > end {
                    end = residue_end;
                    has_authority_residue = true;
                }
            }
        }
        // Non-canonical hosts, empty RFC 3986 ports, residual non-framing
        // authority bytes, and non-framing bytes left inside the authority make
        // the authority ineligible for host exemptions. Ordinary prose
        // punctuation and unmatched closing delimiters remain framing.
        let authority_has_noncanonical = host_noncanonical
            || empty_port
            || has_authority_residue
            || bytes[end..auth_end]
                .iter()
                .any(|&byte| !is_prose_punctuation(byte) && !matches!(byte, b')' | b']' | b'}'));
        let component_start = end == auth_end
            && bytes
                .get(auth_end)
                .is_some_and(|&byte| is_component_start(byte));
        let raw_end = if component_start {
            balanced_end(bytes, auth_end)
        } else {
            end
        };
        let end = strip_prose(bytes, raw_end, floor);
        if host_shape_rejected && !has_port && !has_authority_residue && end <= host_end {
            return ParseOutcome::Rejected(host_reject_at.max(raw_residue_end).max(raw_end));
        }
        ParseOutcome::Url(ParsedUrl {
            start,
            end,
            host,
            userinfo,
            authority_has_noncanonical,
            authority_has_non_ascii: auth_end < bytes.len() && !bytes[auth_end].is_ascii(),
        })
    }
}

/// One parsed URL: its byte span, its host when it has one, and whether it
/// carried userinfo.
struct ParsedUrl {
    start: usize,
    end: usize,
    host: Option<HostSpan>,
    userinfo: bool,
    /// The host/port parser left non-framing bytes inside the authority.
    authority_has_noncanonical: bool,
    /// A non-ASCII scalar inside the authority ended the ASCII-only token.
    /// The prefix before it is not a complete canonical host to exempt.
    authority_has_non_ascii: bool,
}

/// Where a URL's host sits, and whether it was spelled `[...]`.
struct HostSpan {
    start: usize,
    end: usize,
    bracketed: bool,
}

impl HostSpan {
    /// The canonical identity of this host in `text`, or `None` when the text
    /// does not spell a host this scanner accepts.
    fn id(&self, text: &str) -> Option<HostId> {
        let host = &text[self.start..self.end];
        if self.bracketed {
            host.parse::<Ipv6Addr>().ok().map(HostId::V6)
        } else {
            canonical_host(host)
        }
    }
}

/// The two outcomes of a parse. `Rejected` carries the byte the authority
/// scan stopped on, which is always strictly past the anchor, so the caller's
/// anchor search always advances.
enum ParseOutcome {
    Url(ParsedUrl),
    Rejected(usize),
}

/// One canonical host identity: the value `allow_hosts` compares, so a
/// spelling difference (case, a trailing FQDN dot, a compressed or expanded
/// IPv6 literal) can never decide an exemption.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum HostId {
    /// A DNS name, ASCII-lowercased, with one optional FQDN dot removed.
    Name(Box<str>),
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

/// The compiled `allow_hosts` lists.
struct HostAllowList {
    /// Whole-host identities, sorted for one binary search per candidate.
    exact: Vec<HostId>,
    /// `*.domain` entries, stored as the bare `domain`, sorted for one binary
    /// search per label boundary of a candidate host.
    wildcards: Vec<Box<str>>,
}

impl HostAllowList {
    fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.wildcards.is_empty()
    }

    /// Is `host` exempt?
    fn allows(&self, host: &HostId) -> bool {
        if self.exact.binary_search(host).is_ok() {
            return true;
        }
        let HostId::Name(name) = host else {
            // A wildcard is a domain suffix, and an address literal is not a
            // domain.
            return false;
        };
        // Every label boundary asks about one suffix, so `*.example.com`
        // matches `a.example.com` and `a.b.example.com`, never `example.com`
        // itself, and never a host that only ends with the same letters.
        name.match_indices('.').any(|(dot, _)| {
            let suffix = &name[dot + 1..];
            self.wildcards
                .binary_search_by(|entry| entry.as_bytes().cmp(suffix.as_bytes()))
                .is_ok()
        })
    }
}

/// The compiled `allow_hosts` list and the bytes it charges.
fn compile_hosts(entries: &[String]) -> Result<(HostAllowList, usize)> {
    if entries.len() > MAX_ALLOW_HOSTS {
        return Err(RedactorError::new(format!(
            "allow_hosts has {} entries (maximum {MAX_ALLOW_HOSTS})",
            entries.len()
        )));
    }
    let mut exact: Vec<HostId> = Vec::with_capacity(entries.len());
    let mut wildcards: Vec<Box<str>> = Vec::new();
    let mut spec_bytes = 0usize;
    for entry in entries {
        spec_bytes += entry.len();
        match parse_allow_host(entry)? {
            HostEntry::Exact(host) => exact.push(host),
            HostEntry::Wildcard(domain) => wildcards.push(domain),
        }
    }
    exact.sort_unstable();
    exact.dedup();
    wildcards.sort_unstable();
    wildcards.dedup();
    Ok((HostAllowList { exact, wildcards }, spec_bytes))
}

/// One accepted `allow_hosts` entry before the lists are sorted.
enum HostEntry {
    Exact(HostId),
    Wildcard(Box<str>),
}

/// Parse one `allow_hosts` entry: an exact host, or a leading `*.` wildcard
/// over a domain.
fn parse_allow_host(entry: &str) -> Result<HostEntry> {
    let refuse = || {
        RedactorError::new(format!(
            "allow_hosts entry {entry:?} is not an ASCII host name, IPv4 address, \
             IPv6 literal, or leading \"*.\" wildcard"
        ))
    };
    // An entry is a host, never a URL, a port, or a credential: every byte
    // outside the host grammar is refused here rather than left to never
    // match. A non-ASCII entry could not appear in an ASCII URL at all.
    if entry.is_empty()
        || !entry.is_ascii()
        || entry
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'/' | b'?' | b'#' | b'@'))
    {
        return Err(refuse());
    }
    if let Some(domain) = entry.strip_prefix("*.") {
        let Some(HostId::Name(domain)) = canonical_host(domain) else {
            return Err(refuse());
        };
        return Ok(HostEntry::Wildcard(domain));
    }
    if entry.contains('*') {
        return Err(refuse());
    }
    let host = if let Some(literal) = entry.strip_prefix('[') {
        let literal = literal.strip_suffix(']').ok_or_else(refuse)?;
        HostId::V6(literal.parse::<Ipv6Addr>().map_err(|_| refuse())?)
    } else {
        canonical_host(entry).ok_or_else(refuse)?
    };
    Ok(HostEntry::Exact(host))
}

/// The canonical identity of a host spelling, or `None` when it is not one.
///
/// One function decides both what `allow_hosts` accepts at compile time and
/// what the scanner accepts in a URL, so an entry can never describe a host
/// the scanner would refuse, and the two sides of a comparison are always
/// built the same way.
fn canonical_host(host: &str) -> Option<HostId> {
    let host = host.strip_suffix('.').unwrap_or(host);
    // One trailing dot marks an absolute DNS name. More than one is not a
    // canonical host and must never borrow that name's exemption.
    if host.is_empty() || host.ends_with('.') {
        return None;
    }
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Some(HostId::V4(address));
    }
    if let Ok(address) = host.parse::<Ipv6Addr>() {
        return Some(HostId::V6(address));
    }
    if !is_reg_name(host.as_bytes()) {
        return None;
    }
    Some(HostId::Name(host.to_ascii_lowercase().into_boxed_str()))
}

/// Strip trailing FQDN dots and validate the host label shape shared by
/// canonical and non-canonical registered names: non-empty, at least one ASCII
/// alphanumeric, no leading dot, and no empty label (`..`).
fn trim_host_shape(bytes: &[u8]) -> Option<&[u8]> {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'.' {
        end -= 1;
    }
    let name = &bytes[..end];
    is_valid_host_shape(name).then_some(name)
}

/// Shared label-shape predicate for canonical and non-canonical hosts:
/// non-empty, no leading dot, no empty label (`..`), and at least one ASCII
/// alphanumeric.
fn is_valid_host_shape(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes[0] != b'.'
        && !bytes.windows(2).any(|label_gap| label_gap == b"..")
        && bytes.iter().any(u8::is_ascii_alphanumeric)
}

/// Is this a registered name: the host byte class the userinfo scrubber also
/// reads, spelled as RFC 3986 requires (no leading dot, no empty label)?
fn is_reg_name(bytes: &[u8]) -> bool {
    is_valid_host_prefix(bytes) && is_valid_host_shape(bytes)
}

/// Log, key-value, and bracket delimiters that terminate authority residue so
/// surrounding framing survives intact.
#[inline]
fn is_authority_framing(byte: u8) -> bool {
    matches!(
        byte,
        b'&' | b',' | b';' | b'=' | b'(' | b')' | b'[' | b']' | b'{' | b'}'
    )
}

/// The canonical host class plus the non-canonical ASCII sub-delims and
/// percent escapes that can appear inside an authority (`%`, `~`, `$`, `!`,
/// `*`, `+`). Log and key-value delimiters (`&`, `,`, `;`, `=`, `(`, `)`,
/// `[`, `]`, `{`, `}`) stay excluded so surrounding framing is preserved.
#[inline]
fn is_extended_host_byte(byte: u8) -> bool {
    is_host_byte(byte) || matches!(byte, b'%' | b'~' | b'$' | b'!' | b'*' | b'+')
}

/// Does a component slice following an empty host carry a real path, query, or
/// fragment payload rather than only bare slashes or a bare `?`/`#` introducer?
fn has_component_payload(component: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos < component.len() && component[pos] == b'/' {
        pos += 1;
    }
    charge(pos);
    let tail = &component[pos..];
    match tail.first() {
        None => false,
        Some(b'?' | b'#') => tail.len() > 1,
        Some(_) => true,
    }
}

/// The byte that ends every component scan: ASCII whitespace, another C0
/// control, DEL, any non-ASCII byte, and the framing bytes an escaped or
/// quoted log line leaves around a URL. `\` is the important one: it keeps
/// JSON's `\"`, `\n`, `\r`, `\t`, and `\\` escapes out of the URL.
#[inline]
fn ends_url(byte: u8) -> bool {
    byte <= b' '
        || byte == 0x7f
        || !byte.is_ascii()
        || matches!(byte, b'"' | b'\'' | b'<' | b'>' | b'`' | b'\\')
}

/// [`ends_url`] plus the path, query, and fragment introducers: the authority
/// ends at them, and the component scan resumes there so a URL keeps them.
#[inline]
fn ends_authority(byte: u8) -> bool {
    ends_url(byte) || is_component_start(byte)
}

/// A byte that starts the path, query, or fragment component.
#[inline]
fn is_component_start(byte: u8) -> bool {
    matches!(byte, b'/' | b'?' | b'#')
}

/// The prose punctuation a URL can end with by accident.
#[inline]
fn is_prose_punctuation(byte: u8) -> bool {
    matches!(byte, b'.' | b',' | b';' | b':' | b'!' | b'?')
}

/// The end of the path, query, and fragment bytes from `from`: balanced
/// `()`, `[]`, and `{}` pairs stay inside the URL, and an unmatched closing
/// delimiter ends it.
fn balanced_end(bytes: &[u8], from: usize) -> usize {
    let mut parens = 0usize;
    let mut brackets = 0usize;
    let mut braces = 0usize;
    let mut pos = from;
    while pos < bytes.len() {
        let byte = bytes[pos];
        if ends_url(byte) {
            break;
        }
        match byte {
            b'(' => parens += 1,
            b'[' => brackets += 1,
            b'{' => braces += 1,
            b')' if parens > 0 => parens -= 1,
            b']' if brackets > 0 => brackets -= 1,
            b'}' if braces > 0 => braces -= 1,
            b')' | b']' | b'}' => break,
            _ => {}
        }
        pos += 1;
    }
    charge(pos - from);
    pos
}

/// Trim the prose punctuation that ends a URL in running text, never cutting
/// below `floor`, the end of the scheme, authority, and host the URL needs.
fn strip_prose(bytes: &[u8], end: usize, floor: usize) -> usize {
    let mut trimmed = end;
    while trimmed > floor && is_prose_punctuation(bytes[trimmed - 1]) {
        trimmed -= 1;
    }
    charge(end - trimmed);
    trimmed
}

/// Is this a scheme spelling: `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`?
fn is_scheme(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    bytes.split_first().is_some_and(|(&first, rest)| {
        first.is_ascii_alphabetic() && rest.iter().all(|&byte| is_scheme_byte(byte))
    })
}

/// Charge `bytes` of scan work to the deterministic counter the linearity
/// tests read. Compiled out of every other build, where it is an empty
/// inlined function.
#[inline(always)]
fn charge(_bytes: usize) {
    #[cfg(test)]
    work::charge(_bytes);
}

/// The test-only byte-work counter: how many bytes the scanner examined,
/// counted across re-examinations, so an input that makes the walk rescan
/// shows up as superlinear work instead of a wall-clock flake. A thread-local
/// keeps the tests independent under the parallel test runner.
#[cfg(test)]
mod work {
    use std::cell::Cell;

    thread_local! {
        static BYTES: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn charge(bytes: usize) {
        BYTES.with(|counter| counter.set(counter.get() + bytes));
    }

    pub(super) fn reset() {
        BYTES.with(|counter| counter.set(0));
    }

    pub(super) fn bytes() -> usize {
        BYTES.with(Cell::get)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scanner(schemes: &[&str], allow_hosts: &[&str]) -> UrlScanner {
        let schemes: Vec<String> = schemes.iter().map(|scheme| (*scheme).to_owned()).collect();
        let hosts: Vec<String> = allow_hosts.iter().map(|host| (*host).to_owned()).collect();
        UrlScanner::compile(&schemes, &hosts)
            .expect("the scanner compiles")
            .0
    }

    fn web() -> UrlScanner {
        scanner(&["http", "https"], &[])
    }

    /// The URL tokens of `text`, as the text of each span.
    fn tokens<'t>(scan: &UrlScanner, text: &'t str) -> Vec<&'t str> {
        let mut out = Vec::new();
        scan.find_spans(text, |span| {
            out.push(&text[span.start..span.end]);
            ControlFlow::Continue(())
        });
        out
    }

    /// The URL tokens of `text` and the byte work the scan spent.
    fn measured(scan: &UrlScanner, text: &str) -> (Vec<(usize, usize)>, usize) {
        work::reset();
        let mut spans = Vec::new();
        scan.find_spans(text, |span| {
            spans.push((span.start, span.end));
            ControlFlow::Continue(())
        });
        (spans, work::bytes())
    }

    fn refused(schemes: &[&str], allow_hosts: &[&str]) -> String {
        let schemes: Vec<String> = schemes.iter().map(|scheme| (*scheme).to_owned()).collect();
        let hosts: Vec<String> = allow_hosts.iter().map(|host| (*host).to_owned()).collect();
        UrlScanner::compile(&schemes, &hosts)
            .err()
            .expect("the scanner refuses the spec")
            .message()
            .to_owned()
    }

    // --- URL grammar ------------------------------------------------------

    #[test]
    fn a_plain_url_is_one_whole_token() {
        for text in [
            "see https://example.com now",
            "https://example.com",
            "(https://example.com)",
            "[https://example.com]",
            "<https://example.com>",
            "url=https://example.com",
        ] {
            assert_eq!(tokens(&web(), text), ["https://example.com"], "{text}");
        }
    }

    #[test]
    fn the_scheme_is_matched_case_insensitively_and_only_from_the_scheme_list() {
        assert_eq!(
            tokens(&web(), "HTTPS://Example.COM/Path"),
            ["HTTPS://Example.COM/Path"]
        );
        assert_eq!(tokens(&web(), "ftp://example.com"), Vec::<&str>::new());
        assert_eq!(
            tokens(&scanner(&["FTP"], &[]), "ftp://example.com"),
            ["ftp://example.com"],
            "the configured spelling is lowercased"
        );
        assert_eq!(
            tokens(&web(), "HTTPS://example.com"),
            ["HTTPS://example.com"],
            "a scheme is case-insensitive, so the run is lowered before the search"
        );
        // A scheme run that continues a longer token is not a scheme.
        for text in [
            "xhttps://example.com",
            "foo-https://example.com",
            "_https://example.com",
            "\u{e9}https://example.com",
        ] {
            assert_eq!(tokens(&web(), text), Vec::<&str>::new(), "{text}");
        }
    }

    #[test]
    fn an_unsupported_outer_scheme_does_not_hide_a_nested_url() {
        assert_eq!(
            tokens(&web(), "custom://open?u=https://secret.test"),
            ["https://secret.test"]
        );
        // A supported outer scheme with a bare rejected authority leaves a
        // later anchor reachable.
        assert_eq!(
            tokens(&web(), "https://.invalid,https://secret.test"),
            ["https://secret.test"]
        );
        // An empty-authority URL carrying a path/query redacts whole, including
        // any URL embedded inside its query.
        assert_eq!(
            tokens(&web(), "http:///next?u=https://secret.test"),
            ["http:///next?u=https://secret.test"]
        );
    }

    #[test]
    fn a_scheme_longer_than_the_bound_is_not_a_scheme() {
        // 64 scheme bytes is the cap; the same run spelled 65 bytes long is a
        // longer token, not a URL.
        let longest = "a".repeat(MAX_SCHEME_BYTES);
        let scan = scanner(&[longest.as_str()], &[]);
        let fits = format!("{longest}://example.com");
        assert_eq!(tokens(&scan, &fits), [fits.as_str()]);
        let longer = format!("a{longest}://example.com");
        assert_eq!(tokens(&scan, &longer), Vec::<&str>::new());
    }

    #[test]
    fn the_authority_ends_at_every_framing_byte() {
        for (text, want) in [
            ("https://example.com/path\nnext", "https://example.com/path"),
            ("https://example.com/path\tnext", "https://example.com/path"),
            ("https://example.com/path\"next", "https://example.com/path"),
            ("https://example.com/path'next", "https://example.com/path"),
            ("https://example.com/path<next", "https://example.com/path"),
            ("https://example.com/path>next", "https://example.com/path"),
            ("https://example.com/path`next", "https://example.com/path"),
            ("https://example.com/a\\\"b", "https://example.com/a"),
            ("https://example.com/a\\nb", "https://example.com/a"),
            ("https://example.com/a\u{7f}b", "https://example.com/a"),
        ] {
            assert_eq!(tokens(&web(), text), [want], "{text:?}");
        }
    }

    #[test]
    fn a_non_ascii_scalar_ends_the_url_and_percent_encoding_survives() {
        assert_eq!(
            tokens(&web(), "https://example.com/caf\u{e9} rest"),
            ["https://example.com/caf"]
        );
        assert_eq!(
            tokens(&web(), "https://example.com/caf%C3%A9 rest"),
            ["https://example.com/caf%C3%A9"]
        );
        // A stray raw percent is kept, so an exfiltration query cannot slip
        // past the redaction by being malformed.
        assert_eq!(
            tokens(&web(), "https://evil.com/exfil?token=secret%ZZ"),
            ["https://evil.com/exfil?token=secret%ZZ"]
        );
    }

    #[test]
    fn the_path_query_and_fragment_stay_inside_the_token() {
        assert_eq!(
            tokens(&web(), "https://example.com/a/b?q=1&r=2#access_token=xyz"),
            ["https://example.com/a/b?q=1&r=2#access_token=xyz"]
        );
        assert_eq!(
            tokens(&web(), "https://example.com#access_token=xyz"),
            ["https://example.com#access_token=xyz"]
        );
        assert_eq!(
            tokens(
                &web(),
                "https://en.wikipedia.org/wiki/Rust_(programming_language)"
            ),
            ["https://en.wikipedia.org/wiki/Rust_(programming_language)"]
        );
        assert_eq!(
            tokens(&web(), "https://example.com/a[0]?b={c}"),
            ["https://example.com/a[0]?b={c}"]
        );
    }

    #[test]
    fn an_unmatched_closing_delimiter_ends_the_token() {
        assert_eq!(
            tokens(&web(), "https://example.com/a) next"),
            ["https://example.com/a"]
        );
        assert_eq!(
            tokens(&web(), "https://example.com/a] next"),
            ["https://example.com/a"]
        );
        assert_eq!(
            tokens(&web(), "https://example.com/a(b"),
            ["https://example.com/a(b"],
            "an unmatched opening delimiter stays inside the URL"
        );
    }

    #[test]
    fn trailing_prose_punctuation_is_trimmed() {
        for (text, want) in [
            ("https://example.com.", "https://example.com"),
            ("https://example.com,", "https://example.com"),
            ("https://example.com;", "https://example.com"),
            ("https://example.com:", "https://example.com"),
            ("https://example.com!", "https://example.com"),
            ("https://example.com?", "https://example.com"),
            ("https://example.com!!!", "https://example.com"),
            ("see https://example.com, then this", "https://example.com"),
            ("https://example.com..., really", "https://example.com"),
            ("https://example.com/a.,;:!?", "https://example.com/a"),
        ] {
            assert_eq!(tokens(&web(), text), [want], "{text:?}");
        }
    }

    #[test]
    fn a_registered_name_must_be_usable() {
        // Pure prose and bare rejected authorities with no component or
        // non-framing residue remain unmatched.
        for text in [
            "https://",
            "https://.",
            "https://...",
            "https://.invalid",
            "https://.invalid?",
            "https://example..com",
            "https://a..b?",
            "https://a..b:?",
            "https://, next",
            "https://)",
            "https://example.com@",
            "https://!",
            "https://$",
            "https://~",
            "https://%",
            "https://.foo%20",
            "https://a..b%20",
        ] {
            assert_eq!(tokens(&web(), text), Vec::<&str>::new(), "{text:?}");
        }
        // Non-canonical ASCII authorities and rejected host shapes followed by
        // a URL component or non-framing residue redact as one whole URL token
        // so trailing paths, queries, and fragments cannot leak in the clear,
        // and never qualify for host exemptions.
        let allowed = scanner(&["https"], &["example.com", "docs.example.com"]);
        for url in [
            "https://exa%6dple.com/a",
            "https://%65xample.com/?token=SECRET123",
            "https://admin:hunter2@%65xample.com/x",
            "https://example.test$/?token=SECRET123",
            "https://docs.example.com!/secret",
            "https://docs.example.com!:8080/secret",
            "https://docs.example.com!evil.test/secret",
            "https://docs.example.com!evil.test",
            "https://.invalid/a",
            "https://example..com/a",
            "https://a..b/?token=SECRET123",
            "https://.example.com/?token=SECRET123",
            "https://.example.com?token=SECRET123",
            "https://.example.com#token=SECRET123",
            "https://.example.com:8080/x?token=SECRET123",
            "https://a..b|x?token=SECRET123",
            "https://|x?token=SECRET123",
        ] {
            assert_eq!(tokens(&web(), url), [url], "{url:?}");
            assert!(!exempts_url(&allowed, url), "{url:?}");
        }
        // Log and key-value delimiters stay outside the host class so framing
        // around the URL survives intact.
        assert_eq!(
            tokens(&web(), "url=https://example.com&status=500"),
            ["https://example.com"]
        );
        assert_eq!(
            tokens(&web(), "https://a.com,https://b.com"),
            ["https://a.com", "https://b.com"]
        );
        assert_eq!(tokens(&web(), "https://a.com;x=1"), ["https://a.com"]);
        assert_eq!(tokens(&web(), "(https://a.com)"), ["https://a.com"]);
        // A single trailing FQDN dot is a real host spelling.
        assert_eq!(
            tokens(&web(), "https://example.com./a"),
            ["https://example.com./a"]
        );
        // An underscore and a hyphen are registered-name bytes.
        assert_eq!(
            tokens(&web(), "https://a_b-c.example/a"),
            ["https://a_b-c.example/a"]
        );
    }

    #[test]
    fn userinfo_is_part_of_the_whole_token() {
        assert_eq!(
            tokens(&web(), "https://admin:hunter2@example.com/path"),
            ["https://admin:hunter2@example.com/path"]
        );
        assert_eq!(
            tokens(&web(), "https://user@host.test"),
            ["https://user@host.test"],
            "the last @ splits userinfo, so the host follows it"
        );
        // The last `@` wins, so a password carrying one keeps the host after
        // the final separator.
        assert_eq!(
            tokens(&web(), "https://u:p@ss@host.test"),
            ["https://u:p@ss@host.test"]
        );
    }

    #[test]
    fn a_port_is_the_lexical_digit_spelling() {
        assert_eq!(
            tokens(&web(), "https://example.com:8080/a"),
            ["https://example.com:8080/a"]
        );
        // A colon no digit follows is prose when not followed by a component
        // introducer: the URL ends before it.
        assert_eq!(
            tokens(&web(), "https://example.com:pass"),
            ["https://example.com"]
        );
        assert_eq!(
            tokens(&web(), "https://example.com: next"),
            ["https://example.com"]
        );
        assert_eq!(
            tokens(&web(), "https://example.com:"),
            ["https://example.com"]
        );
        // An empty RFC 3986 port directly before `/`, `?`, or `#` stays inside
        // the whole URL token so trailing path/query/fragment secrets redact,
        // and fails closed on `allow_hosts`.
        let allowed = scanner(&["https"], &["example.com"]);
        for text in [
            "https://example.com:/path",
            "https://example.com:/path?token=SECRET123",
            "https://example.com:?query=1",
            "https://example.com:#fragment",
            "https://example.com:8080%2f/path?token=SECRET123",
            "https://example.com:8080O?token=SECRET123",
            "https://example.com:%2f/path?token=SECRET123",
            "https://example.com:8080./path?token=SECRET123",
            "https://example.com:8080!/path?token=SECRET123",
            "https://a%61.com|x?token=SECRET123",
            "https://example.com|x?token=SECRET123",
            "https://example.com^x?token=SECRET123",
            "https://[2001:db8::1]:8080%2f/path?token=SECRET123",
            "https://[2001:db8::1]|x?token=SECRET123",
        ] {
            assert_eq!(tokens(&web(), text), [text], "{text:?}");
            assert!(!exempts_url(&allowed, text), "{text:?}");
        }
        // Framing delimiters and trailing prose punctuation after a port stay
        // outside the URL token.
        for (text, want) in [
            ("https://example.com:8080,", "https://example.com:8080"),
            ("https://example.com:8080.", "https://example.com:8080"),
            ("https://example.com:8080!", "https://example.com:8080"),
            ("(https://example.com:8080!)", "https://example.com:8080"),
            (
                "url=https://example.com:8080&status=500",
                "https://example.com:8080",
            ),
            ("https://example.com:8080;x=1", "https://example.com:8080"),
        ] {
            assert_eq!(tokens(&web(), text), [want], "{text:?}");
        }
        assert_eq!(
            tokens(&web(), "https://a.com:8080,https://b.com"),
            ["https://a.com:8080", "https://b.com"]
        );
    }

    #[test]
    fn a_bracketed_ipv6_literal_needs_a_valid_address_and_its_bracket() {
        assert_eq!(
            tokens(&web(), "https://[2001:db8::1]:8443/a"),
            ["https://[2001:db8::1]:8443/a"]
        );
        // Bare invalid or unclosed bracketed literals with no component remain
        // unmatched.
        for text in [
            "https://[:::]",
            "https://[:::]?",
            "https://[:::], next",
            "https://[::1",
        ] {
            assert_eq!(tokens(&web(), text), Vec::<&str>::new(), "{text:?}");
        }
        // A closed invalid bracketed literal followed by a component, port, or
        // non-framing residue redacts whole fail-closed and is never exempt.
        let allowed = scanner(&["https"], &["::1", "[2001:db8::1]"]);
        for url in [
            "https://[:::]/?token=SECRET123",
            "https://[:::]?token=SECRET123",
            "https://[:::]#token=SECRET123",
            "https://[:::]:8080/path?token=SECRET123",
            "https://[fe80::1%25eth0]/?token=SECRET123",
            "https://[:::]|x?token=SECRET123",
        ] {
            assert_eq!(tokens(&web(), url), [url], "{url:?}");
            assert!(!exempts_url(&allowed, url), "{url:?}");
        }
        // An unclosed literal does not swallow a later anchor, whether the
        // authority ends at whitespace or at a path separator.
        assert_eq!(
            tokens(&web(), "https://[::1 https://secret.test"),
            ["https://secret.test"]
        );
        assert_eq!(
            tokens(&web(), "https://[::1/https://secret.test"),
            ["https://secret.test"]
        );
        assert_eq!(
            tokens(
                &scanner(&["https", "abc"], &[]),
                "https://[::abc://secret.test"
            ),
            ["abc://secret.test"],
            "the rejected literal must not consume the nested anchor's colon"
        );
    }

    #[test]
    fn an_empty_authority_requires_a_component_payload_and_is_never_exempt() {
        let file = scanner(&["file"], &[]);
        assert_eq!(
            tokens(&file, "file:///etc/passwd and more"),
            ["file:///etc/passwd"]
        );
        for text in [
            "file://",
            "file:///",
            "file:////",
            "file://?",
            "file:///?",
            "file://#",
            "file:///#",
            "file:///.",
        ] {
            assert_eq!(tokens(&file, text), Vec::<&str>::new(), "{text:?}");
        }
        for text in [
            "https://",
            "https:///",
            "https:////",
            "https://?",
            "https:///?",
            "https://#",
            "https:///#",
            "https:///. next",
        ] {
            assert_eq!(tokens(&web(), text), Vec::<&str>::new(), "{text:?}");
        }
        for url in [
            "file:///etc/passwd",
            "file://?x=1",
            "file:///?x=1",
            "file:///#fragment",
            "file:////?x=1",
            "file:////#fragment",
        ] {
            assert_eq!(tokens(&file, url), [url], "{url:?}");
        }
        let web_with_hosts = scanner(&["http", "https"], &["example.com", "localhost"]);
        for url in [
            "http:///etc/passwd",
            "https:///?token=SECRET123",
            "https://?token=SECRET123",
            "https://#access_token=xyz",
            "https://user:pass@/?token=SECRET123",
        ] {
            assert_eq!(tokens(&web(), url), [url], "{url:?}");
            assert!(!exempts_url(&web_with_hosts, url), "{url:?}");
        }
        // An empty-authority URL carries no host, so no host list can exempt it.
        let file_with_hosts = scanner(&["file"], &["etc", "localhost", "example.com"]);
        assert!(!exempts_url(&file_with_hosts, "file:///etc/passwd"));
    }

    #[test]
    fn adjacent_urls_are_separate_tokens() {
        assert_eq!(
            tokens(&web(), "https://a.test and https://b.test"),
            ["https://a.test", "https://b.test"]
        );
        // A secret behind a bare rejected authority stays reachable.
        assert_eq!(
            tokens(&web(), "https://,https://b.test"),
            ["https://b.test"]
        );
        // An empty authority followed by a query redacts whole, including the
        // embedded URL inside the query.
        assert_eq!(
            tokens(&web(), "https://?u=https://b.test"),
            ["https://?u=https://b.test"]
        );
    }

    // --- host exemptions --------------------------------------------------

    fn exempts_url(scan: &UrlScanner, original: &str) -> bool {
        scan.exempts_candidate(
            original,
            UrlSpan {
                start: 0,
                end: original.len(),
            },
        )
    }

    fn exempt(scan: &UrlScanner, url: &str) -> bool {
        assert!(
            tokens(scan, url).contains(&url),
            "{url:?} must be one whole URL token"
        );
        exempts_url(scan, url)
    }

    #[test]
    fn an_exact_host_exemption_ignores_case_and_a_trailing_fqdn_dot() {
        let scan = scanner(&["https"], &["Docs.Example.COM."]);
        assert!(exempt(&scan, "https://docs.example.com/a?b=1"));
        assert!(exempt(&scan, "https://DOCS.EXAMPLE.COM/"));
        assert!(!exempt(&scan, "https://docs.example.com.evil.com/"));
        assert!(!exempt(&scan, "https://evil-docs.example.com/"));
        assert!(!exempt(&scan, "https://example.com/"));
    }

    #[test]
    fn multiple_trailing_dots_are_not_a_canonical_host_exemption() {
        let scan = scanner(&["https"], &["docs.example.com"]);
        let url = "https://docs.example.com../secret";

        assert_eq!(tokens(&scan, url), [url]);
        assert!(!exempts_url(&scan, url));
        assert!(refused(&["https"], &["docs.example.com.."]).contains("allow_hosts entry"));
    }

    #[test]
    fn a_wildcard_exemption_needs_one_or_more_subdomain_labels() {
        let scan = scanner(&["https"], &["*.example.com"]);
        assert!(exempt(&scan, "https://a.example.com/"));
        assert!(exempt(&scan, "https://a.b.example.com/"));
        assert!(!exempt(&scan, "https://example.com/"));
        assert!(!exempt(&scan, "https://docs.example.com.evil.com/"));
        assert!(!exempt(&scan, "https://evil-example.com/"));
    }

    #[test]
    fn an_address_literal_is_compared_by_value() {
        let scan = scanner(&["http"], &["192.0.2.10", "[2001:db8::0:1]", "::1"]);
        assert!(exempt(&scan, "http://192.0.2.10/x"));
        assert!(!exempt(&scan, "http://192.0.2.11/x"));
        assert!(exempt(&scan, "http://[2001:db8::1]/x"));
        assert!(exempt(&scan, "http://[::1]:8080/x"));
        assert!(!exempt(&scan, "http://[::2]/x"));
        // An address spelling that does not parse as an address is a name,
        // and a name is not an address.
        assert!(!exempt(
            &scanner(&["http"], &["192.0.2.10"]),
            "http://192.0.2.010/"
        ));
    }

    #[test]
    fn a_url_carrying_userinfo_is_never_exempt() {
        let scan = scanner(&["https"], &["docs.example.com"]);
        assert!(!exempts_url(
            &scan,
            "https://admin:hunter2@docs.example.com/"
        ));
        assert!(!exempts_url(&scan, "https://token@docs.example.com/"));
        assert!(exempts_url(&scan, "https://docs.example.com/"));
    }

    #[test]
    fn an_unparsable_original_slice_is_not_exempt() {
        let scan = scanner(&["https"], &["docs.example.com"]);
        // Non-canonical authorities are never exempt, even when their prefix
        // spells an allowlisted host.
        for url in [
            "https://docs%2eexample.com/",
            "https://docs.example.com!evil.test/",
            "https://docs.example.com!/secret",
            "https://docs.example.com!:8080/secret",
            "https://docs.example.com:/secret",
            "https://docs.example.com:80%2fevil.test/x",
            "https://docs.example.com:80!evil.test/",
            "https://docs.example.com:8080O?token=SECRET123",
            "https://docs.example.com|x?token=SECRET123",
            "https://docs.example.com^x?token=SECRET123",
        ] {
            assert_eq!(tokens(&scan, url), [url], "{url:?}");
            assert!(!exempts_url(&scan, url), "{url:?}");
        }
        for (stage, prefix) in [
            (
                "https://docs.example.com!evil.test/",
                "https://docs.example.com",
            ),
            (
                "https://docs.example.com:80!evil.test/",
                "https://docs.example.com:80",
            ),
            ("https://docs.example.com:pass", "https://docs.example.com"),
        ] {
            assert!(
                !scan.exempts_candidate(
                    stage,
                    UrlSpan {
                        start: 0,
                        end: prefix.len(),
                    },
                ),
                "an allowlisted prefix must not exempt a non-canonical authority: {stage:?}"
            );
        }
        assert!(exempts_url(&scan, "https://docs.example.com:8080/"));
        for (stage, prefix) in [
            ("https://docs.example.com, then", "https://docs.example.com"),
            ("(https://docs.example.com)", "https://docs.example.com"),
            ("https://docs.example.com!", "https://docs.example.com"),
            ("https://docs.example.com!!", "https://docs.example.com"),
            ("(https://docs.example.com!)", "https://docs.example.com"),
            (
                "https://docs.example.com:8080,",
                "https://docs.example.com:8080",
            ),
            (
                "https://docs.example.com:8080.",
                "https://docs.example.com:8080",
            ),
            (
                "https://docs.example.com:8080!",
                "https://docs.example.com:8080",
            ),
            (
                "(https://docs.example.com:8080!)",
                "https://docs.example.com:8080",
            ),
        ] {
            let start = usize::from(stage.starts_with('('));
            assert!(
                scan.exempts_candidate(
                    stage,
                    UrlSpan {
                        start,
                        end: start + prefix.len(),
                    },
                ),
                "ordinary prose framing does not make the authority non-canonical: {stage:?}"
            );
        }
        // A slice that does not start with the URL is not the URL.
        assert!(!exempts_url(&scan, "x https://docs.example.com/"));
        assert!(!exempts_url(&scan, "https://docs.exa\u{200b}mple.com/"));
        assert!(!exempts_url(&scan, ""));
    }

    #[test]
    fn a_scanner_without_allow_hosts_exempts_nothing() {
        assert!(!exempts_url(&web(), "https://example.com/"));
        assert!(!web().has_allow_hosts());
        assert!(scanner(&["https"], &["example.com"]).has_allow_hosts());
    }

    // --- spec validation --------------------------------------------------

    #[test]
    fn the_scheme_list_is_validated() {
        assert!(refused(&[], &[]).contains("schemes must be non-empty"));
        assert!(refused(&[""], &[]).contains("scheme entries must be non-empty"));
        let many: Vec<String> = (0..=MAX_SCHEMES).map(|index| format!("s{index}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(refused(&many, &[]).contains("maximum 32"));
        let long = "a".repeat(MAX_SCHEME_BYTES + 1);
        assert!(refused(&[long.as_str()], &[]).contains("longer than 64 bytes"));
        for scheme in ["1http", "ht_tps", "ht tps", "ht\u{e9}ps", "ht/tps"] {
            assert!(
                refused(&[scheme], &[]).contains("not an RFC 3986 scheme"),
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn the_host_list_is_validated() {
        for entry in [
            "",
            " example.com",
            "example.com ",
            "https://example.com",
            "example.com/x",
            "example.com?x",
            "example.com#x",
            "user@example.com",
            "example.com:8080",
            "[::1]:8080",
            "*.",
            "*.*.example.com",
            "a.*.example.com",
            "example.*.com",
            "*.127.0.0.1",
            "*.example.com.evil.com/x",
            "ex\u{e4}mple.com",
        ] {
            assert!(
                refused(&["https"], &[entry]).contains("allow_hosts entry"),
                "{entry:?}"
            );
        }
        let many: Vec<String> = (0..=MAX_ALLOW_HOSTS)
            .map(|index| format!("h{index}.test"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(refused(&["https"], &many).contains("maximum 128"));
    }

    #[test]
    fn the_scheme_and_host_spellings_are_charged_before_deduplication() {
        // Both spellings are charged even though they compile to one scheme.
        let (_, bytes) = UrlScanner::compile(
            &["http".to_owned(), "HTTP".to_owned()],
            &["example.com".to_owned(), "example.com".to_owned()],
        )
        .expect("compiles");
        assert_eq!(bytes, 4 + 4 + 11 + 11);
    }

    // --- linearity --------------------------------------------------------

    /// Every adversarial shape the walk must survive: each one is a spelling
    /// a careless scanner rescans.
    const ADVERSARIAL_SHAPES: [&str; 17] = [
        "nested-authorities",
        "nested-anchors",
        "percent-flood",
        "unclosed-ipv6",
        "near-miss-schemes",
        "rejected-hosts",
        "prose-authorities",
        "userinfo-flood",
        "percent-only-hosts",
        "bang-only-hosts",
        "noncanonical-hosts",
        "port-residue",
        "host-residue",
        "rejected-host-with-component",
        "empty-label-with-component",
        "invalid-ipv6-with-component",
        "empty-authority-with-component",
    ];

    /// One adversarial shape, repeated `n` times, paired with the exact number
    /// of spans the scanner must emit so a shape cannot silently collapse to a
    /// single whole-text token.
    fn adversarial_shape(name: &str, n: usize) -> (String, usize) {
        match name {
            "nested-authorities" => ("http://a,".repeat(n), n),
            "nested-anchors" => ("a://".repeat(n), 0),
            "percent-flood" => (format!("https://a.test/{}", "%".repeat(n)), 1),
            "unclosed-ipv6" => (format!("https://[{} ", "a:".repeat(n)), 0),
            "near-miss-schemes" => (
                format!("{}://x ", "a".repeat(MAX_SCHEME_BYTES)).repeat(n),
                0,
            ),
            "rejected-hosts" => ("https://. ".repeat(n), 0),
            "prose-authorities" => ("http://a,a=x ".repeat(n), n),
            "userinfo-flood" => (format!("https://{}@a.test ", "@".repeat(n)), 1),
            "percent-only-hosts" => ("https://% ".repeat(n), 0),
            "bang-only-hosts" => ("https://! ".repeat(n), 0),
            "noncanonical-hosts" => ("https://a%61 ".repeat(n), n),
            "port-residue" => ("https://a:80%2f ".repeat(n), n),
            "host-residue" => ("https://a|x ".repeat(n), n),
            "rejected-host-with-component" => ("https://.a/?x=1 ".repeat(n), n),
            "empty-label-with-component" => ("https://a..b/?x=1 ".repeat(n), n),
            "invalid-ipv6-with-component" => ("https://[:::]/?x=1 ".repeat(n), n),
            "empty-authority-with-component" => ("https:///?x=1 ".repeat(n), n),
            other => panic!("unknown adversarial shape {other:?}"),
        }
    }

    #[test]
    fn every_adversarial_shape_does_linear_work() {
        for name in ADVERSARIAL_SHAPES {
            let (small, expected_small) = adversarial_shape(name, 200);
            let (large, expected_large) = adversarial_shape(name, 2_000);
            let (small_spans, small_work) = measured(&web(), &small);
            let (large_spans, large_work) = measured(&web(), &large);
            assert_eq!(
                small_spans.len(),
                expected_small,
                "{name}: small input emitted {} spans, expected {expected_small}",
                small_spans.len()
            );
            assert_eq!(
                large_spans.len(),
                expected_large,
                "{name}: large input emitted {} spans, expected {expected_large}",
                large_spans.len()
            );
            assert!(
                small_work <= 16 * small.len(),
                "{name}: {} bytes of work over {} bytes",
                small_work,
                small.len()
            );
            assert!(
                large_work <= 12 * small_work,
                "{name}: {large_work} bytes of work at ten times the size of \
                 the {small_work}-byte walk (a rescanning walk shows a \
                 hundredfold jump)"
            );
        }
    }

    #[test]
    fn a_dense_url_stream_stays_linear_and_complete() {
        let text = "https://a.test/x ".repeat(500);
        let (spans, work) = measured(&web(), &text);
        assert_eq!(spans.len(), 500);
        assert!(work <= 16 * text.len(), "{work} over {} bytes", text.len());
    }

    #[test]
    fn the_walk_stops_when_the_visitor_asks() {
        let mut seen = 0usize;
        web().find_spans("https://a.test https://b.test", |_| {
            seen += 1;
            ControlFlow::Break(())
        });
        assert_eq!(seen, 1);
    }
}
