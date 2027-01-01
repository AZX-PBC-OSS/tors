use super::*;

#[test]
fn userinfo_full_masks_the_whole_userinfo_segment() {
    // The widest mode: every userinfo shape masks whole, `@host` kept.
    for (text, want) in [
        // Passwordless: the token `uri_userinfo` leaves alone.
        ("https://token@host", "https://***@host"),
        ("postgres://user:pass@host", "postgres://***@host"),
        ("https://user:@host", "https://***@host"),
        ("https://:pass@host", "https://***@host"),
        // The last `@` in the authority ends the userinfo (RFC 3986
        // §3.2.1), so an unencoded `@` inside a password masks whole.
        ("https://user@contoso.com:p@ss@host", "https://***@host"),
        (
            "postgresql://worker:hunter2@db/prod",
            "postgresql://***@db/prod",
        ),
        (
            "http://u:p@192.168.1.1:8080/x",
            "http://***@192.168.1.1:8080/x",
        ),
        // The scheme grammar and the `\b` before it are `uri_userinfo`'s.
        ("-st://u:pw@h", "-st://***@h"),
        ("DB+sql-x.9://u:pw@h", "DB+sql-x.9://***@h"),
    ] {
        let masked = scrub(text, RuleSet::URI_USERINFO_FULL);
        assert_eq!(masked, want, "{text:?}");
        assert_eq!(
            scrub(&masked, RuleSet::URI_USERINFO_FULL),
            masked,
            "{text:?} is a fixed point"
        );
    }
}

#[test]
fn userinfo_full_leaves_authorities_without_userinfo_bytes_alone() {
    // Empty and colon-only userinfo carry no credential bytes; a text
    // with no `@` in its authority is a host (or `host:port`), never
    // userinfo; `@` in a path, query, or fragment is not authority text.
    for text in [
        "https://@host",
        "https://:@host",
        "https://example.com",
        "https://example.com:8080/api",
        "mailto:a@b",
        "https://host/path/alice@example.com",
        "https://host?email=alice@example.com",
        "https://host#section@2",
        "a://u/v:pw@h",
        "http://a?b:c@d",
        "http://a#b:c@d",
        "a://u:pw host",
        "a://u:p/q@h",
        "1st://u:pw@h",
        "0https://u:pw@h",
        "_https://u:pw@h",
        "plain text",
    ] {
        assert!(
            matches!(
                scrub_log_text(text, RuleSet::URI_USERINFO_FULL),
                Cow::Borrowed(_)
            ),
            "{text:?}"
        );
    }
}

#[test]
fn userinfo_full_fails_closed_on_authority_inline_escaped_detail() {
    // The marker is never an independent match anchor: it truncates the
    // mask only after a real candidate, and the mask then runs THROUGH
    // it (fail-closed: text after an `@` may be a password tail).
    for (text, want) in [
        (
            "postgres://user:secret\\nDETAIL:connection refused",
            "postgres://***\\nDETAIL:connection refused",
        ),
        ("https://u:p@ss\\nDETAIL:x@h", "https://***\\nDETAIL:x@h"),
        ("https://token@h\\nDETAIL:x@h", "https://***\\nDETAIL:x@h"),
        ("https://:pass\\r\\nDETAIL:x", "https://***\\r\\nDETAIL:x"),
        (
            "https://u:p\\n    +   | DETAIL:x",
            "https://***\\n    +   | DETAIL:x",
        ),
    ] {
        let masked = scrub(text, RuleSet::URI_USERINFO_FULL);
        assert_eq!(masked, want, "{text:?}");
        assert_eq!(
            scrub(&masked, RuleSet::URI_USERINFO_FULL),
            masked,
            "{text:?}"
        );
    }
    // No candidate before the marker: a host, an empty userinfo, and an
    // empty username plus password are not credentials, so the marker
    // cannot create a mask out of them.
    for text in [
        "https://example.com\\nDETAIL:x",
        "https://@host\\nDETAIL:x",
        "https://:\\nDETAIL:x",
        "https://::\\nDETAIL:x",
        "https://:@host\\nDETAIL:x",
        "https://example.com:8080/api\\nDETAIL:x",
    ] {
        assert_eq!(scrub(text, RuleSet::URI_USERINFO_FULL), text, "{text:?}");
    }
}

#[test]
fn userinfo_full_and_userinfo_fuse_into_one_widest_mode_pass() {
    let text = "https://token@h postgres://u:pw@db/x";
    let widest = scrub(text, RuleSet::URI_USERINFO_FULL);
    assert_eq!(widest, "https://***@h postgres://***@db/x");
    assert_eq!(
        scrub(text, RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL),
        widest,
        "the password-only rule does not narrow the widest mode"
    );
    assert_eq!(
        LogRule::UriUserinfoFull.spans(text),
        vec![(8, 13), (27, 31)],
        "the per-rule spans agree with the chain"
    );
    // Order-independent, and byte-identical to the file's own output.
    for rules in [
        RuleSet::URI_USERINFO_FULL | RuleSet::URI_USERINFO,
        RuleSet::URI_USERINFO_FULL | RuleSet::ALL,
    ] {
        assert_eq!(scrub(text, rules), widest);
    }
}

#[test]
fn userinfo_full_pinned_edges() {
    assert_eq!(
        scrub(
            "redact https://user:hunter2@db/app now",
            RuleSet::URI_USERINFO_FULL
        ),
        "redact https://***@db/app now"
    );
    assert_eq!(
        scrub("a://u:p@h://u2:p2@h2", RuleSet::URI_USERINFO_FULL),
        "a://***@h://***@h2"
    );
    assert_eq!(
        scrub("a://u:abc://u2:p2@h2", RuleSet::URI_USERINFO_FULL),
        "a://u:abc://***@h2"
    );
    // A nested `scheme://userinfo@host` inside the first authority is
    // its own scheme: the full mode masks its userinfo too, where the
    // password-only mode needs a `:` before the terminator.
    assert_eq!(
        scrub("a://u:p://q@h", RuleSet::URI_USERINFO_FULL),
        "a://u:p://***@h"
    );
    assert_eq!(
        scrub("\u{093e}https://u:pw@h", RuleSet::URI_USERINFO_FULL),
        "\u{093e}https://***@h"
    );
    // The `@` flood stays linear and converges in one round.
    let flood = format!("postgresql://{}@host/db", "@".repeat(4_000));
    assert_eq!(
        scrub(&flood, RuleSet::URI_USERINFO_FULL),
        "postgresql://***@host/db"
    );
}

#[test]
fn userinfo_pinned_edges() {
    assert_eq!(
        scrub("postgresql://worker:hunter2@db/prod", RuleSet::URI_USERINFO),
        "postgresql://worker:***@db/prod"
    );
    assert_eq!(
        scrub("postgresql://:SECRET@host/db", RuleSet::URI_USERINFO),
        "postgresql://:***@host/db"
    );
    assert_eq!(scrub("a://u:p@ss@h", RuleSet::URI_USERINFO), "a://u:***@h");
    assert_eq!(
        scrub("postgresql://user:p@ss@host/db", RuleSet::URI_USERINFO),
        "postgresql://user:***@host/db"
    );
    assert_eq!(
        scrub("postgresql://user:@hunter2@host/db", RuleSet::URI_USERINFO),
        "postgresql://user:***@host/db"
    );
    assert_eq!(
        scrub("postgresql://user:@@host/db", RuleSet::URI_USERINFO),
        "postgresql://user:***@host/db"
    );
    assert_eq!(
        scrub("postgresql://:@SECRET@host/db", RuleSet::URI_USERINFO),
        "postgresql://:***@host/db"
    );
    // Authority terminators (`/`, `?`, `#`, whitespace) keep path/query/
    // fragment `@` outside userinfo.
    assert_eq!(
        scrub(
            "postgresql://user:pass@host/path/alice@example.com",
            RuleSet::URI_USERINFO
        ),
        "postgresql://user:***@host/path/alice@example.com"
    );
    assert_eq!(
        scrub(
            "postgresql://user:pass@host?email=alice@example.com",
            RuleSet::URI_USERINFO
        ),
        "postgresql://user:***@host?email=alice@example.com"
    );
    assert_eq!(
        scrub(
            "postgresql://user:pass@host#section@2",
            RuleSet::URI_USERINFO
        ),
        "postgresql://user:***@host#section@2"
    );
    assert_eq!(
        scrub("a://u:p@h://u2:p2@h2", RuleSet::URI_USERINFO),
        "a://u:***@h://u2:***@h2"
    );
    assert_eq!(
        scrub("a://u:abc://u2:p2@h2", RuleSet::URI_USERINFO),
        "a://u:abc://u2:***@h2"
    );
    assert_eq!(scrub("a://u:p:q@h", RuleSet::URI_USERINFO), "a://u:***@h");
    assert_eq!(
        scrub("postgresql://user:p@ss:word@host", RuleSet::URI_USERINFO),
        "postgresql://user:***@host"
    );
    // Email-shaped usernames (`@` inside the username before `:`).
    assert_eq!(
        scrub(
            "postgresql://user@contoso.com:pass@host/db",
            RuleSet::URI_USERINFO
        ),
        "postgresql://user@contoso.com:***@host/db"
    );
    assert_eq!(
        scrub(
            "postgresql://user@tenant:p@ss@host/db",
            RuleSet::URI_USERINFO
        ),
        "postgresql://user@tenant:***@host/db"
    );
    assert_eq!(
        scrub("-st://u:pw@h", RuleSet::URI_USERINFO),
        "-st://u:***@h"
    );
    // No matches: empty password, digit-led run, word char before,
    // email-shaped user without password (`user@host:port`), or authority
    // terminator (`/`, `?`, `#`) before `:` or `@`.
    for text in [
        "postgresql://user:@host/db",
        "https://user@example.com:443",
        "1st://u:pw@h",
        "0https://u:pw@h",
        "éhttps://u:pw@h",
        "_https://u:pw@h",
        "a://u/v:pw@h",
        "http://a?b:c@d",
        "http://a#b:c@d",
        "a://u\u{a0}v:pw@h",
        "a://u\x1cv:pw@h",
        "a://u:pw host",
        "a://u:p://q@h",
        "a://u:p/q@h",
        "a://u:p?q@h",
        "a://u:p#q@h",
    ] {
        assert_eq!(scrub(text, RuleSet::URI_USERINFO), text, "{text:?}");
    }
    // The demote seam: a mark before the scheme IS a boundary.
    assert_eq!(
        scrub("\u{093e}https://u:pw@h", RuleSet::URI_USERINFO),
        "\u{093e}https://u:***@h"
    );
    // Uppercase/IP/port shape: host grammar is untouched by the mask.
    assert_eq!(
        scrub("http://u:p@192.168.1.1:8080/x", RuleSet::URI_USERINFO),
        "http://u:***@192.168.1.1:8080/x"
    );
    // Adversarial `@` flood stays linear and converges in one round.
    let flood = format!("postgresql://u:{}host/db", "@".repeat(4_000));
    let masked = scrub(&flood, RuleSet::URI_USERINFO);
    assert_eq!(masked, "postgresql://u:***@host/db");
    assert_eq!(scrub(&masked, RuleSet::URI_USERINFO), masked);
}

/// Log-line shapes a bare origin leaves untouched under the password and
/// widest userinfo modes: with no `:` before a log delimiter, or with a
/// hard terminator at the frame boundary, there is no userinfo candidate.
const AUTHORITY_DELIMITER_UNCHANGED: &[&str] = &[
    "url=https://example.test&email=ada@example.test",
    "url=https://example.test;email=ada@example.test",
    "url=https://example.test,email=ada@example.test",
    "https://example.test&email=ada@example.test",
    "url=https://example.test&ts=10:00:00&email=ada@example.test",
    "url=https://example.test;ts=10:00:00;email=ada@example.test",
    "{\"url\":\"https://example.test\",\"email\":\"ada@example.test\"}",
    "{\"url\":\"https://example.test:8080\",\"email\":\"ada@example.test\"}",
    "{'url':'https://example.test','email':'ada@example.test'}",
    "https://[::1]:8080\\nDETAIL:x",
    "https://token&x@host",
    "a://user&name:pass@host",
    "a://user;name:pass@host",
    "a://user,name:pass@host",
    "a://u'x:y@h",
    "a://u(x:y@h",
    "a://u)x:y@h",
    "pg://u&x:hunter2\\nDETAIL:y@h",
];

/// The delimiter matrix's selected-mode outcomes: password sub-delimiters
/// and unencoded `@` mask whole, the full and passwordless tokens mask
/// before a log field, and the passwordless lane spares a passworded IPv6
/// authority.
const AUTHORITY_DELIMITER_OUTCOMES: &[(RuleSet, &str, &str)] = &[
    (
        RuleSet::URI_USERINFO,
        "postgres://user:p&ss;w=d@host",
        "postgres://user:***@host",
    ),
    (
        RuleSet::URI_USERINFO,
        "postgres://user:p@ss&word@host",
        "postgres://user:***@host",
    ),
    (
        RuleSet::URI_USERINFO,
        "postgresql://user@contoso.com:p&ss@host",
        "postgresql://user@contoso.com:***@host",
    ),
    (
        RuleSet::URI_USERINFO,
        "postgres://user:p'q,r(s)t@host",
        "postgres://user:***@host",
    ),
    (
        RuleSet::URI_USERINFO,
        "http://u:p@[::1]:8080/x",
        "http://u:***@[::1]:8080/x",
    ),
    (
        RuleSet::URI_USERINFO,
        "{\"dsn\":\"postgres://u:pw@db\",\"email\":\"ada@example.test\"}",
        "{\"dsn\":\"postgres://u:***@db\",\"email\":\"ada@example.test\"}",
    ),
    (
        RuleSet::URI_USERINFO,
        "<https://u:pw@h> <mailto:ada@example.test>",
        "<https://u:***@h> <mailto:ada@example.test>",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "postgres://user:p&ss;w=d@host",
        "postgres://***@host",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "postgres://user:p@ss&word@host",
        "postgres://***@host",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "https://token@host&email=ada@example.test",
        "https://***@host&email=ada@example.test",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "http://u:p@[::1]:8080/x",
        "http://***@[::1]:8080/x",
    ),
    (
        RuleSet::URI_USERINFO_PASSWORDLESS,
        "https://token@host&email=ada@example.test",
        "https://***@host&email=ada@example.test",
    ),
    (
        RuleSet::URI_USERINFO_PASSWORDLESS,
        "http://u:p@[::1]:8080/x",
        "http://u:p@[::1]:8080/x",
    ),
    // Earlier `@` before an unencoded Tier 1 framing character: the scan
    // stops at `[`, so only the prefix before the earlier `@` masks.
    (
        RuleSet::URI_USERINFO,
        "postgres://svc:Xk9@m2[Qz@db.internal/prod",
        "postgres://svc:***@m2[Qz@db.internal/prod",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "postgres://svc:Xk9@m2[Qz@db.internal/prod",
        "postgres://***@m2[Qz@db.internal/prod",
    ),
    (
        RuleSet::DEFAULT,
        "postgres://svc:Xk9@m2[Qz@db.internal/prod",
        "postgres://svc:***@m2[Qz@db.internal/prod",
    ),
    // Pre-colon log delimiter preempts an escaped `DETAIL:` boundary;
    // post-colon log delimiter stays inside the password and does not.
    (
        RuleSet::URI_USERINFO,
        "pg://u&x:hunter2\\nDETAIL:y@h",
        "pg://u&x:hunter2\\nDETAIL:y@h",
    ),
    (
        RuleSet::DEFAULT,
        "pg://u&x:hunter2\\nDETAIL:y@h",
        "pg://u&x:hunter2",
    ),
    (
        RuleSet::ALL,
        "pg://u&x:hunter2\\nDETAIL:y@h",
        "pg://u&x:hunter2",
    ),
    (
        RuleSet::URI_USERINFO,
        "pg://u:hunter2&x\\nDETAIL:y@h",
        "pg://u:***\\nDETAIL:y@h",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "pg://u:hunter2&x\\nDETAIL:y@h",
        "pg://***\\nDETAIL:y@h",
    ),
    (
        RuleSet::DEFAULT,
        "pg://u:hunter2&x\\nDETAIL:y@h",
        "pg://u:***",
    ),
    (RuleSet::ALL, "pg://u:hunter2&x\\nDETAIL:y@h", "pg://***"),
];

/// The shapes a bare ported origin can carry and still stop at the glued
/// `key=` log field: the host forms the canonical-port boundary accepts
/// (dotted name, IPv4, single label, underscore), every post-port
/// delimiter, a timestamped middle field, an empty value, a doubled `=`,
/// and a key body carrying every accepted key character.
const AUTHORITY_PORT_BOUNDARY_UNCHANGED: &[&str] = &[
    "url=https://example.test:8080&email=ada@example.test",
    "url=https://example.test:8080;email=ada@example.test",
    "url=https://example.test:8080,email=ada@example.test",
    "url=https://127.0.0.1:8080&email=ada@example.test",
    "url=https://localhost:8080;email=ada@example.test",
    "url=https://pg_primary:5432,email=ada@example.test",
    "url=https://example.test:8080&ts=10:00:00&email=ada@example.test",
    "url=https://example.test:8080&a=&email=ada@example.test",
    "url=https://example.test:8080&op==1&email=ada@example.test",
    "url=https://example.test:8080&_x=1&email=ada@example.test",
    "url=https://example.test:8080&a.b-c_d=1&email=ada@example.test",
];

/// Port spellings the boundary reads as a canonical port.
const AUTHORITY_PORT_BOUNDARY_PORTS: &[&str] = &["1", "80", "443", "5432", "65535"];

/// Port spellings that are password bytes, not a canonical port: zero,
/// leading zeros, out-of-range values, and a too-long digit run. They keep
/// the fail-closed whole mask.
const PASSWORD_SHAPED_PORTS: &[&str] = &["0", "00", "007", "08080", "65536", "99999", "100000"];

/// Near-miss and disclosed-ambiguity outcomes: invalid hosts and tails,
/// ported passworded DSNs, and passwords carrying `@` keep their whole
/// mask; the two ambiguities keep their specified per-mode outcomes; and
/// percent-encoding the delimiter restores the credential reading.
const AUTHORITY_PORT_BOUNDARY_NEAR_MISS_OUTCOMES: &[(RuleSet, &str, &str)] = &[
    (
        RuleSet::URI_USERINFO,
        "url=https://:8080&email=ada@example.test",
        "url=https://:***@example.test",
    ),
    (
        RuleSet::URI_USERINFO,
        "url=https://user@:8080&email=ada@example.test",
        "url=https://user@:***@example.test",
    ),
    (
        RuleSet::URI_USERINFO,
        "url=https://.:8080&email=ada@example.test",
        "url=https://.:***@example.test",
    ),
    (
        RuleSet::URI_USERINFO,
        "url=https://-:8080&email=ada@example.test",
        "url=https://-:***@example.test",
    ),
    (
        RuleSet::URI_USERINFO,
        "url=https://user+tag:8080&email=ada@example.test",
        "url=https://user+tag:***@example.test",
    ),
    (
        RuleSet::URI_USERINFO,
        "url=https://a$b:8080&email=ada@example.test",
        "url=https://a$b:***@example.test",
    ),
    (
        RuleSet::URI_USERINFO,
        "url=https://example.test:8080&=ada@example.test",
        "url=https://example.test:***@example.test",
    ),
    (
        RuleSet::URI_USERINFO,
        "url=https://example.test:8080&1=2@host",
        "url=https://example.test:***@host",
    ),
    (
        RuleSet::URI_USERINFO,
        "url=https://example.test:8080&ada@example.test",
        "url=https://example.test:***@example.test",
    ),
    (
        RuleSet::URI_USERINFO,
        "dsn=postgres://user:pass@db.internal:5432&email=ada@example.test",
        "dsn=postgres://user:***@example.test",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "dsn=postgres://user:pass@db.internal:5432&email=ada@example.test",
        "dsn=postgres://***@example.test",
    ),
    // A password carrying `@` keeps the whole mask: the authority's first
    // colon is followed by `p`, so the canonical-port rule never arms.
    (
        RuleSet::URI_USERINFO,
        "https://u:p@ss:8080&k=v@host",
        "https://u:***@host",
    ),
    (
        RuleSet::URI_USERINFO,
        "https://user:p@S3CRET:8080&k=v@host",
        "https://user:***@host",
    ),
    (
        RuleSet::URI_USERINFO,
        "https://user:8080@host",
        "https://user:***@host",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "https://user:8080@host",
        "https://***@host",
    ),
    // Disclosed ambiguity: a port-shaped password before a `key=` field
    // reads as a bare origin, so every userinfo mode leaves it alone.
    (
        RuleSet::URI_USERINFO,
        "https://user:8080&email=ada@example.test",
        "https://user:8080&email=ada@example.test",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "https://user:8080&email=ada@example.test",
        "https://user:8080&email=ada@example.test",
    ),
    // Percent-encoding the delimiter restores the mask in both ambiguities.
    (
        RuleSet::URI_USERINFO,
        "https://user:8080%26email=ada@example.test",
        "https://user:***@example.test",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "https://user@contoso.com:8080%26email=ada@example.test",
        "https://***@example.test",
    ),
];

/// A ported passwordless authority: the password-only lane spares it, the
/// wider lanes mask the token and keep `@host:port` plus the log field.
const AUTHORITY_PORTED_USERINFO_OUTCOMES: &[(RuleSet, &str, &str)] = &[
    (
        RuleSet::URI_USERINFO,
        "https://token@host:8080&email=ada@example.test",
        "https://token@host:8080&email=ada@example.test",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "https://token@host:8080&email=ada@example.test",
        "https://***@host:8080&email=ada@example.test",
    ),
    (
        RuleSet::URI_USERINFO_PASSWORDLESS,
        "https://token@host:8080&email=ada@example.test",
        "https://***@host:8080&email=ada@example.test",
    ),
    (
        RuleSet::DEFAULT,
        "https://token@host:8080&email=ada@example.test",
        "https://token@host:8080&email=ada@example.test",
    ),
    (
        RuleSet::ALL,
        "https://token@host:8080&email=ada@example.test",
        "https://***@host:8080&email=ada@example.test",
    ),
    // The boundary leaves a `key=` field to the conninfo lane, so the
    // presets still mask a credential-shaped value after the port.
    (
        RuleSet::DEFAULT,
        "https://example.test:8080&key=1@h",
        "https://example.test:8080&key=***",
    ),
    (
        RuleSet::ALL,
        "https://example.test:8080&key=1@h",
        "https://example.test:8080&key=***",
    ),
    // Disclosed ambiguity: an email-shaped username before a port is
    // lexically a passwordless token, so the wider lanes mask it.
    (
        RuleSet::URI_USERINFO,
        "https://user@contoso.com:8080&email=ada@example.test",
        "https://user@contoso.com:8080&email=ada@example.test",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "https://user@contoso.com:8080&email=ada@example.test",
        "https://***@contoso.com:8080&email=ada@example.test",
    ),
    (
        RuleSet::URI_USERINFO_PASSWORDLESS,
        "https://user@contoso.com:8080&email=ada@example.test",
        "https://***@contoso.com:8080&email=ada@example.test",
    ),
    // The last `@` before the first colon ends the userinfo, so a
    // multi-`@` username masks whole up to that earlier `@`.
    (
        RuleSet::URI_USERINFO_FULL,
        "https://a@b@host:8080&email=ada@example.test",
        "https://***@host:8080&email=ada@example.test",
    ),
    // Escaped `DETAIL:` retains precedence over the widened authority.
    (
        RuleSet::URI_USERINFO,
        "https://token@host:8080&email=ada@example.test\\nDETAIL:x",
        "https://token@host:***\\nDETAIL:x",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "https://token@host:8080&email=ada@example.test\\nDETAIL:x",
        "https://***\\nDETAIL:x",
    ),
];

/// The retained fail-closed shapes: a compact single-quoted repr of a
/// ported URL masks to the last `@`. Its `'` is a log delimiter only before
/// the first `:`, and the post-port delimiter set is strictly `&`, `;`, and
/// `,`, so the boundary does not arm and the tail masks whole.
const AUTHORITY_DELIMITER_FAIL_CLOSED: &[(RuleSet, &str, &str)] = &[
    (
        RuleSet::URI_USERINFO,
        "{'url':'https://example.test:8080','email':'ada@example.test'}",
        "{'url':'https://example.test:***@example.test'}",
    ),
    (
        RuleSet::URI_USERINFO_FULL,
        "{'url':'https://example.test:8080','email':'ada@example.test'}",
        "{'url':'https://***@example.test'}",
    ),
];

/// Passwords carrying an RFC 3986-illegal unencoded framing character
/// before any `@`: the authority ends at that character, so the credential
/// stays unmasked unless the character is percent-encoded (JSON escaping
/// like `\"` does not percent-encode `"` for the URI scanner). Includes
/// one unpaired row per Tier 1 framing character (`[ ] { } < > "`) so
/// every member of the framing set is individually exercised.
const FRAMING_CHARACTER_PASSWORD_TEXTS: &[&str] = &[
    "postgres://user:p[a]ss@host",
    "postgres://user:p{a}ss@host",
    "postgres://user:p\"q@host",
    "postgres://user:p<q>ss@host",
    "postgres://user:p[qss@host",
    "postgres://user:p]qss@host",
    "postgres://user:p{qss@host",
    "postgres://user:p}qss@host",
    "postgres://user:p<qss@host",
    "postgres://user:p>qss@host",
    "postgres://user:p\"qss@host",
    "{\"dsn\":\"postgres://svc:Xk9\\\"m2@db.internal/prod\"}",
];

#[test]
fn authority_log_delimiters_end_a_bare_origin_before_a_log_field() {
    // A bare URL followed by a query, semicolon, or comma field no longer
    // swallows that field's `@`, so the contact-email pass receives the
    // whole address. The `[` of an IPv6 host and the `"`/`}` of a JSON
    // frame or a portless repr stop at the frame boundary, so those shapes
    // are untouched too.
    for &text in AUTHORITY_DELIMITER_UNCHANGED {
        for rules in [RuleSet::URI_USERINFO, RuleSet::URI_USERINFO_FULL] {
            assert_eq!(scrub(text, rules), text, "{text:?} {rules:?}");
        }
    }
}

#[test]
fn authority_delimiters_hold_each_selected_modes_outcome() {
    // The password scan stops only at a hard terminator, so every RFC 3986
    // sub-delimiter, an unencoded `@`, and a framed or bracketed tail
    // redact whole with no partial password or email local part left
    // behind; the full and passwordless lanes mask their token and spare
    // what belongs to a sibling mode.
    for &(rules, text, want) in AUTHORITY_DELIMITER_OUTCOMES {
        assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
    }
}

#[test]
fn authority_grammar_fails_toward_masking_a_colon_bearing_tail() {
    // Retained disclosure: a compact single-quoted repr of a ported URL has
    // no hard terminator before the field, and its `'` is a log delimiter
    // only before the first `:`; after the canonical port the delimiter set
    // is strictly `&`, `;`, and `,`, so the boundary never arms and the
    // mask runs to the last `@` instead of leaving a partial password. The
    // double-quoted JSON frame and the portless repr in
    // `AUTHORITY_DELIMITER_UNCHANGED` carry a hard terminator or a
    // pre-colon delimiter before the field and stop cleanly.
    for &(rules, text, want) in AUTHORITY_DELIMITER_FAIL_CLOSED {
        assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
    }
}

#[test]
fn authority_port_boundary_stops_a_bare_origin_at_a_glued_log_field() {
    // A canonical port followed immediately by `&`, `;`, or `,` and a
    // `key=` field is a glued log field, not a password, so every userinfo
    // mode and the presets leave the field's `@` for the contact-email pass.
    for &text in AUTHORITY_PORT_BOUNDARY_UNCHANGED {
        for rules in [
            RuleSet::URI_USERINFO,
            RuleSet::URI_USERINFO_FULL,
            RuleSet::URI_USERINFO_PASSWORDLESS,
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS,
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL,
            RuleSet::DEFAULT,
            RuleSet::ALL,
        ] {
            assert_eq!(scrub(text, rules), text, "{text:?} {rules:?}");
        }
    }
}

#[test]
fn authority_port_boundary_accepts_only_canonical_ports() {
    for &port in AUTHORITY_PORT_BOUNDARY_PORTS {
        let text = format!("url=https://example.test:{port}&email=ada@example.test");
        for rules in [
            RuleSet::URI_USERINFO,
            RuleSet::URI_USERINFO_FULL,
            RuleSet::URI_USERINFO_PASSWORDLESS,
            RuleSet::DEFAULT,
            RuleSet::ALL,
        ] {
            assert_eq!(scrub(&text, rules), text, "{text:?} {rules:?}");
        }
    }
    // Zero, leading zeros, out-of-range values, and a too-long run are
    // password bytes, so the authority keeps the fail-closed whole mask.
    for &port in PASSWORD_SHAPED_PORTS {
        let text = format!("url=https://example.test:{port}&email=ada@example.test");
        assert_eq!(
            scrub(&text, RuleSet::URI_USERINFO),
            "url=https://example.test:***@example.test",
            "{text:?}"
        );
        assert_eq!(
            scrub(&text, RuleSet::URI_USERINFO_FULL),
            "url=https://***@example.test",
            "{text:?}"
        );
        assert_eq!(
            scrub(&text, RuleSet::DEFAULT),
            "url=https://example.test:***@example.test",
            "{text:?}"
        );
        assert_eq!(
            scrub(&text, RuleSet::ALL),
            "url=https://***@example.test",
            "{text:?}"
        );
    }
}

#[test]
fn authority_port_boundary_preserves_near_miss_and_ambiguity_outcomes() {
    // Invalid hosts and tails, a ported passworded DSN, and a password
    // carrying `@` keep the whole mask. The two disclosed ambiguities have
    // their own per-mode outcomes, and percent-encoding restores masking.
    for &(rules, text, want) in AUTHORITY_PORT_BOUNDARY_NEAR_MISS_OUTCOMES {
        assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
    }
}

#[test]
fn authority_port_boundary_masks_a_ported_passwordless_token() {
    // The password-only lane spares a passwordless authority, and the
    // wider lanes must not let the field's later `@` skip the token: the
    // boundary records the `@` before the port as the userinfo end.
    for &(rules, text, want) in AUTHORITY_PORTED_USERINFO_OUTCOMES {
        assert_eq!(scrub(text, rules), want, "{text:?} {rules:?}");
    }
    // The same across `;` and `,`, which the wider lanes must also keep out
    // of the token.
    for field in ['&', ';', ','] {
        let text = format!("https://token@host:8080{field}email=ada@example.test");
        let want = format!("https://***@host:8080{field}email=ada@example.test");
        for rules in [
            RuleSet::URI_USERINFO_FULL,
            RuleSet::URI_USERINFO_PASSWORDLESS,
            RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS,
            RuleSet::ALL,
        ] {
            assert_eq!(scrub(&text, rules), want, "{text:?} {rules:?}");
        }
    }
}

#[test]
fn an_unencoded_framing_character_in_a_password_needs_percent_encoding() {
    // The Tier 1 framing characters are RFC 3986-illegal inside userinfo,
    // so the fail-safe boundary keeps an IPv6 host from reading as
    // userinfo at the cost of leaving such a password unmasked. Encoding
    // the character restores the mask.
    for &text in FRAMING_CHARACTER_PASSWORD_TEXTS {
        for rules in [
            RuleSet::URI_USERINFO,
            RuleSet::URI_USERINFO_FULL,
            RuleSet::DEFAULT,
        ] {
            assert_eq!(scrub(text, rules), text, "{text:?} {rules:?}");
        }
    }
    assert_eq!(
        scrub("postgres://user:p%5Ba%5Dss@host", RuleSet::URI_USERINFO),
        "postgres://user:***@host"
    );
}

#[test]
fn userinfo_modes_reach_stable_public_values_over_the_delimiter_matrix() {
    // Every individual userinfo mode (`URI_USERINFO`, `URI_USERINFO_FULL`,
    // `URI_USERINFO_PASSWORDLESS`) and any widest-mode combination carrying
    // `URI_USERINFO_FULL` settles in a single round over the delimiter
    // matrix (`public == once`, and one more round is a value fixed point).
    // Only the fused password-plus-passwordless selection without
    // `URI_USERINFO_FULL` needs a second bounded round on the escaped
    // `DETAIL:` case, where round 1's password mask exposes the leading
    // token for round 2's passwordless scan.
    let fused_password_and_passwordless =
        RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS;
    let mut texts: Vec<String> = AUTHORITY_DELIMITER_UNCHANGED
        .iter()
        .map(|text| (*text).to_owned())
        .collect();
    texts.extend(
        AUTHORITY_DELIMITER_OUTCOMES
            .iter()
            .map(|&(_, text, _)| text.to_owned()),
    );
    texts.extend(
        AUTHORITY_DELIMITER_FAIL_CLOSED
            .iter()
            .map(|&(_, text, _)| text.to_owned()),
    );
    texts.extend(
        FRAMING_CHARACTER_PASSWORD_TEXTS
            .iter()
            .map(|t| (*t).to_owned()),
    );
    texts.extend(
        AUTHORITY_PORT_BOUNDARY_UNCHANGED
            .iter()
            .map(|t| (*t).to_owned()),
    );
    texts.extend(
        AUTHORITY_PORT_BOUNDARY_NEAR_MISS_OUTCOMES
            .iter()
            .map(|&(_, text, _)| text.to_owned()),
    );
    texts.extend(
        AUTHORITY_PORTED_USERINFO_OUTCOMES
            .iter()
            .map(|&(_, text, _)| text.to_owned()),
    );
    for &port in AUTHORITY_PORT_BOUNDARY_PORTS
        .iter()
        .chain(PASSWORD_SHAPED_PORTS)
    {
        texts.push(format!(
            "url=https://example.test:{port}&email=ada@example.test"
        ));
    }
    for rules in [
        RuleSet::URI_USERINFO,
        RuleSet::URI_USERINFO_FULL,
        RuleSet::URI_USERINFO_PASSWORDLESS,
        RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS,
        RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL,
        RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL | RuleSet::URI_USERINFO_PASSWORDLESS,
    ] {
        for text in &texts {
            let public = scrub_log_text(text, rules);
            assert_eq!(
                scrub_log_text(public.as_ref(), rules),
                public,
                "{text:?} {rules:?}"
            );
            if rules != fused_password_and_passwordless {
                let once = scrub_log_text_once(text, rules);
                assert_eq!(public, once, "{text:?} {rules:?}");
                assert_eq!(
                    scrub_log_text_once(once.as_ref(), rules),
                    once,
                    "{text:?} {rules:?}"
                );
            }
        }
    }
}
