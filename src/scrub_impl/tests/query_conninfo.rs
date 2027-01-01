use super::*;

#[test]
fn query_creds_pinned_edges() {
    assert_eq!(
        scrub("?password=x&passphrase=y&passwd=z&pwd=w", RuleSet::ALL),
        "?password=***&passphrase=***&passwd=***&pwd=***"
    );
    // The value class does not stop at `@` (a password may legally contain
    // an unencoded `@`), names are CASE-INSENSITIVE, and `sslpassword` is
    // part of the shared name set.
    assert_eq!(
        scrub("?password=a b?pwd=c@d&passwd=e", RuleSet::ALL),
        "?password=*** b?pwd=***&passwd=***"
    );
    assert_eq!(scrub("?password=a@b", RuleSet::ALL), "?password=***");
    assert_eq!(
        scrub("?password=a@b@c&x=1", RuleSet::ALL),
        "?password=***&x=1"
    );
    assert_eq!(
        scrub("?Password=x&PASSWORD=y&passwords=z", RuleSet::ALL),
        "?Password=***&PASSWORD=***&passwords=z"
    );
    assert_eq!(
        scrub("postgresql://h/db?sslpassword=p", RuleSet::ALL),
        "postgresql://h/db?sslpassword=***"
    );
    // `key=` is NOT one of the six shared names: the base rule (and
    // the libpq anchor) leave it alone. The FULL chain runs the
    // extended key set (`uri_query_creds_extended`, the deliberate
    // widening — see the module docs), where it masks.
    assert_eq!(
        scrub("?SSLPassword=s&key=k", RuleSet::URI_QUERY_CREDS),
        "?SSLPassword=***&key=k"
    );
    assert_eq!(
        scrub("?SSLPassword=s&key=k", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?SSLPassword=***&key=***"
    );
    assert_eq!(scrub("?password=a=b?c", RuleSet::ALL), "?password=***");
    assert_eq!(scrub("a?password=1?pwd=2", RuleSet::ALL), "a?password=***");
    assert_eq!(
        scrub("?password=a\x1cb", RuleSet::ALL),
        "?password=***\x1cb"
    );
    // The libpq conninfo keyword anchor (the named rule's
    // grammar): no `?`/`&` needed, a non-`[A-Za-z0-9_]` char (or text
    // start) before the name, single-quoted values carrying spaces,
    // `cpwd=` not mistaken for `pwd=` (a longer-word tail is not an
    // anchor).
    assert_eq!(
        scrub("host=h password=p", RuleSet::ALL),
        "host=h password=***"
    );
    assert_eq!(
        scrub("host=db PASSWORD='hun ter2'", RuleSet::ALL),
        "host=db PASSWORD=***"
    );
    assert_eq!(
        scrub("host='db host' password='p w' user=u", RuleSet::ALL),
        "host='db host' password=*** user=u"
    );
    assert_eq!(scrub("cpwd=x pwd=y", RuleSet::ALL), "cpwd=x pwd=***");
    assert_eq!(scrub("apassword=x", RuleSet::ALL), "apassword=x");
    assert_eq!(scrub("_password=x", RuleSet::ALL), "_password=x");
    // The lookbehind class is explicitly ASCII: a Unicode letter before
    // the name does NOT block the anchor.
    assert_eq!(scrub("épassword=x", RuleSet::ALL), "épassword=***");
    // Quoted values: escaped quotes and backslashes consumed whole, an
    // unterminated quote falls back to the unquoted token (which keeps
    // the leading quote in the mask), a real newline inside the quotes
    // rides along.
    assert_eq!(
        scrub("?password='a b'&x=1", RuleSet::ALL),
        "?password=***&x=1"
    );
    assert_eq!(
        scrub("?password='a\\'b'&x=1", RuleSet::ALL),
        "?password=***&x=1"
    );
    assert_eq!(
        scrub("?password='a\\\\'&x=1", RuleSet::ALL),
        "?password=***&x=1"
    );
    assert_eq!(
        scrub("?password='unterminated", RuleSet::ALL),
        "?password=***"
    );
    assert_eq!(
        scrub("?password='unterminated &password=x", RuleSet::ALL),
        "?password=*** &password=***"
    );
    assert_eq!(
        scrub("?password='multi\nline real-nl'&x=1", RuleSet::ALL),
        "?password=***&x=1"
    );
    assert_eq!(
        scrub("password='a\\'\\'' x", RuleSet::ALL),
        "password=*** x"
    );
    // Anchor-grammar selection: the keyword rule alone reaches
    // lookbehind-anchored names — and a `?` before a name is itself a
    // non-word char, so the lookbehind grammar masks that shape too;
    // the `[?&]` rule alone masks only its anchor grammar.
    assert_eq!(
        scrub(
            "host=h password=p ?password=q",
            RuleSet::LIBPQ_CONNINFO_CREDS
        ),
        "host=h password=*** ?password=***"
    );
    assert_eq!(
        scrub("host=h password=p ?password=q", RuleSet::URI_QUERY_CREDS),
        "host=h password=p ?password=***"
    );
    for text in ["?password=&x=1", "?pwd="] {
        assert_eq!(scrub(text, RuleSet::ALL), text, "{text:?}");
    }
}

#[test]
fn param_names_are_prefix_free() {
    for (i, a) in PARAM_NAMES.iter().enumerate() {
        for (j, b) in PARAM_NAMES.iter().enumerate() {
            if i != j {
                assert!(!b.starts_with(a), "{a:?} is a prefix of {b:?}");
            }
        }
    }
}

#[test]
fn extended_param_names_is_a_superset_of_shared_param_names() {
    for name in PARAM_NAMES {
        assert!(
            EXTENDED_PARAM_NAMES.contains(&name),
            "PARAM_NAMES entry {name:?} missing from EXTENDED_PARAM_NAMES"
        );
    }
}

#[test]
fn credential_name_buckets_partition_each_table_in_longest_first_order() {
    fn check(table: &[&str], lookup: impl Fn(&[u8], usize, usize) -> &'static [&'static str]) {
        for last in 0u8..=u8::MAX {
            let bytes = [b'x', last];
            let got = lookup(&bytes, bytes.len(), 0);
            if last >= 0x80 {
                assert_eq!(got, table, "non-ASCII final byte must use the full table");
            } else {
                let expected: Vec<&str> = table
                    .iter()
                    .copied()
                    .filter(|name| name.as_bytes()[name.len() - 1].eq_ignore_ascii_case(&last))
                    .collect();
                assert_eq!(got, expected.as_slice(), "final byte {last:#x}");
            }
        }
        assert!(lookup(b"x", 1, 1).is_empty());
    }
    check(&OAUTH_KEY_NAMES, oauth_key_names_ending_at);
    check(&PARAM_NAMES, shared_param_names_ending_at);
    check(&EXTENDED_PARAM_NAMES, extended_param_names_ending_at);
}

#[test]
fn extended_param_names_are_longest_first_with_documented_prefix_pairs() {
    // The scanner's first-hit-is-longest contract needs the sorted
    // order. Prefix-freedom holds for every pair but the documented
    // ones — the detect-secrets spelling `pw` inside `pwd`, `secret`
    // inside `secret_access_key`/`secret_key`, `auth` inside
    // `auth_token`, and `sig` inside `signing_secret`. The scanner
    // never confuses a prefix with its longer name (a name matches
    // only its own full text ending at the `=`), and the reference
    // regex resolves each pair because its alternation is spelled
    // longest-first too — the longer name is always tried before its
    // prefix. Both pins travel with the table.
    const PREFIX_PAIRS: [(&str, &str); 5] = [
        ("pw", "pwd"),
        ("secret", "secret_access_key"),
        ("secret", "secret_key"),
        ("auth", "auth_token"),
        ("sig", "signing_secret"),
    ];
    for (i, a) in EXTENDED_PARAM_NAMES.iter().enumerate() {
        for (j, b) in EXTENDED_PARAM_NAMES.iter().enumerate() {
            if i != j && !PREFIX_PAIRS.contains(&(*a, *b)) && !PREFIX_PAIRS.contains(&(*b, *a)) {
                assert!(!b.starts_with(a), "{a:?} is a prefix of {b:?}");
            }
        }
        for (j, b) in EXTENDED_PARAM_NAMES.iter().enumerate() {
            if i < j {
                assert!(
                    b.len() <= a.len(),
                    "{:?} (pos {i}) is shorter than {:?} (pos {j}): the table must stay longest-first",
                    a,
                    b
                );
            }
        }
    }
}

#[test]
fn extended_rule_covers_the_ops_standard_names() {
    // Per-name vectors, one per key the adoption verdict flagged and
    // its set carries (the shared six ride along as a superset).
    for name in [
        "sig",
        "api_key",
        "apikey",
        "key",
        "access_key",
        "sas_token",
        "token",
        "secret",
        "passkey",
        "auth",
        "pw",
        "password",
        "passphrase",
        "passwd",
        "pwd",
        "sslpassword",
        // The evidenced cloud, webhook, OAuth, and signing credential
        // names (the closed-set widening).
        "aws_secret_access_key",
        "aws_session_token",
        "secret_access_key",
        "client_assertion",
        "signing_secret",
        "webhook_secret",
        "client_secret",
        "session_token",
        "bearer_token",
        "private_key",
        "account_key",
        "secret_key",
        "shared_key",
        "auth_token",
    ] {
        assert_eq!(
            scrub(&format!("?{name}=v&x=1"), RuleSet::URI_QUERY_CREDS_EXTENDED),
            format!("?{name}=***&x=1"),
            "{name}"
        );
        // Case-insensitive, the shared grammar's own rule.
        let upper = name.to_ascii_uppercase();
        assert_eq!(
            scrub(&format!("?{upper}=v"), RuleSet::URI_QUERY_CREDS_EXTENDED),
            format!("?{upper}=***"),
            "{name} uppercase"
        );
    }
}

#[test]
fn extended_rule_respects_the_anchor_and_value_boundaries() {
    // The anchor: only `?`/`&` immediately before the name fires; a
    // longer name's tail does not (the longest-first resolution puts
    // the anchor check on the right char).
    assert_eq!(
        scrub("foo?key=v&next=1", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "foo?key=***&next=1"
    );
    assert_eq!(
        scrub("&&key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "&&key=***"
    );
    assert_eq!(
        scrub("??key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "??key=***"
    );
    // A word char between the anchor and the name blocks the mask.
    assert_eq!(
        scrub("?xkey=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?xkey=v"
    );
    assert_eq!(scrub("xkey=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "xkey=v");
    // Suffix discipline: the anchor sits before the WHOLE name.
    assert_eq!(
        scrub("?api_key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?api_key=***"
    );
    assert_eq!(
        scrub("?access_key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?access_key=***"
    );
    assert_eq!(
        scrub("?sas_token=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?sas_token=***"
    );
    // The documented prefix pairs: `pw` inside `pwd`, `secret`
    // inside `secret_access_key`/`secret_key`, `auth` inside
    // `auth_token`, and `sig` inside `signing_secret`. Each name
    // matches only its own full text at the `=`, so each masks as
    // itself, while a word-char tail (`pwx=`) or head (`xpw=`) is a
    // near miss, never a mask.
    assert_eq!(scrub("?pw=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "?pw=***");
    assert_eq!(
        scrub("?pwd=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?pwd=***"
    );
    assert_eq!(scrub("?pwx=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "?pwx=v");
    assert_eq!(scrub("xpw=v", RuleSet::URI_QUERY_CREDS_EXTENDED), "xpw=v");
    assert_eq!(
        scrub("?secret=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?secret=***"
    );
    assert_eq!(
        scrub("?secret_key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?secret_key=***"
    );
    assert_eq!(
        scrub("?auth=v&auth_token=w", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?auth=***&auth_token=***"
    );
    // The multi-step suffix chain `aws_secret_access_key` ->
    // `secret_access_key` -> `access_key` -> `key` resolves to the
    // longest name, whose anchor sits before the whole name.
    assert_eq!(
        scrub(
            "?aws_secret_access_key=v",
            RuleSet::URI_QUERY_CREDS_EXTENDED
        ),
        "?aws_secret_access_key=***"
    );
    assert_eq!(
        scrub(
            "?xaws_secret_access_key=v",
            RuleSet::URI_QUERY_CREDS_EXTENDED
        ),
        "?xaws_secret_access_key=v"
    );
    // POSTURE CHANGE (the closed-set widening): `oauth_token=` was
    // the documented non-masking seam; the evidenced `_token` family
    // joined the set and every member masks now.
    assert_eq!(
        scrub("?oauth_token=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?oauth_token=***"
    );
    assert_eq!(
        scrub("?auth_token=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?auth_token=***"
    );
    // The value grammar is the shared one: to whitespace or `&`, the
    // libpq quoted legs included, and a value may run to end of text.
    assert_eq!(
        scrub("?key=a b?key=c", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?key=*** b?key=***"
    );
    assert_eq!(
        scrub("?key=a=b", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?key=***"
    );
    assert_eq!(scrub("?sig=", RuleSet::URI_QUERY_CREDS_EXTENDED), "?sig=");
    assert_eq!(scrub("?sig", RuleSet::URI_QUERY_CREDS_EXTENDED), "?sig");
    assert_eq!(
        scrub("?key=v", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?key=***"
    );
    // End-of-text values (the `#` fragment case is the caller's URL
    // splitting, the grammar sees only the query string).
    assert_eq!(
        scrub("https://h/p?sig=abc", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "https://h/p?sig=***"
    );
    // Quoted values, the libpq legs.
    assert_eq!(
        scrub("?key='a b'&x=1", RuleSet::URI_QUERY_CREDS_EXTENDED),
        "?key=***&x=1"
    );
    // The extended set is a SUPERSET lane: the shared six keep their
    // exact vectors under the extended rule too, and the lookbehind
    // grammar still answers to `libpq_conninfo_creds` only.
    assert_eq!(
        scrub(
            "host=h api_key=k password=p",
            RuleSet::URI_QUERY_CREDS_EXTENDED
        ),
        "host=h api_key=k password=p"
    );
    assert_eq!(
        scrub("host=h api_key=k password=p", RuleSet::LIBPQ_CONNINFO_CREDS),
        "host=h api_key=k password=***"
    );
    // The lookbehind grammar's name set stays the SHARED six: the
    // ops-standard names are URI-query keys (`key=k` at text start is
    // a libpq keyword shape no source names), so only the query
    // anchor extends.
    assert_eq!(
        scrub(
            "key=k password=p",
            RuleSet::LIBPQ_CONNINFO_CREDS | RuleSet::URI_QUERY_CREDS_EXTENDED
        ),
        "key=k password=***"
    );
}

#[test]
fn the_six_shared_names_keep_their_vectors_under_every_lane() {
    // The byte-identity discipline, spelled: the base rule's and the
    // libpq rule's pinned vectors do not move when the extended rule
    // exists alongside them.
    for text in [
        "?password=x&passphrase=y&passwd=z&pwd=w",
        "?password=a b?pwd=c@d&passwd=e",
        "?password=a@b@c&x=1",
        "host=db PASSWORD='hun ter2'",
        "postgresql://h/db?sslpassword=p",
        "?aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY&x=1",
    ] {
        let base = scrub(
            text,
            RuleSet::URI_QUERY_CREDS | RuleSet::LIBPQ_CONNINFO_CREDS,
        );
        let extended = scrub(
            text,
            RuleSet::URI_QUERY_CREDS_EXTENDED | RuleSet::LIBPQ_CONNINFO_CREDS,
        );
        assert_eq!(base, extended, "{text:?}");
        assert_eq!(scrub(text, RuleSet::ALL), base, "{text:?}");
    }
}

#[test]
fn canonical_order_runs_userinfo_before_detail_with_escaped_detail_boundary() {
    // `uri_userinfo` runs before `pg_detail_lines` so DETAIL deletion cannot
    // eat the `@` anchor and leak the password, while the unconditional
    // fail-closed escaped-DETAIL boundary (shared with `pg_detail_lines`)
    // stops the mask before any accepted escaped `DETAIL:` marker —
    // plain, CRLF, double-`\r`, ExceptionGroup-guttered, or no-`@` — so
    // `pg_detail_lines` still drops the DETAIL payload in full.
    for (text, want_default, want_userinfo_only) in [
        (
            "pg://u:p\\nDETAIL:x@h')",
            "pg://u:***')",
            "pg://u:***\\nDETAIL:x@h')",
        ),
        (
            "pg://u:p\\r\\nDETAIL:x@h')",
            "pg://u:***')",
            "pg://u:***\\r\\nDETAIL:x@h')",
        ),
        (
            "pg://u:p\\n||+DETAIL:x@h')",
            "pg://u:***')",
            "pg://u:***\\n||+DETAIL:x@h')",
        ),
        (
            "pg://u:hunter2\\n    +   | DETAIL:x@h')",
            "pg://u:***')",
            "pg://u:***\\n    +   | DETAIL:x@h')",
        ),
        (
            "pg://u:hunter2\\n\t| DETAIL:x@h')",
            "pg://u:***')",
            "pg://u:***\\n\t| DETAIL:x@h')",
        ),
        (
            "pg://u:hunter2\\nDETAIL:no-at')",
            "pg://u:***')",
            "pg://u:***\\nDETAIL:no-at')",
        ),
        (
            "pg://u:foo\\r\\r\\nDETAIL:x@h')",
            "pg://u:***')",
            "pg://u:***\\r\\nDETAIL:x@h')",
        ),
        (
            "pg://u:foo\\r\\nbar\\r\\nDETAIL:x@h')",
            "pg://u:***')",
            "pg://u:***\\r\\nDETAIL:x@h')",
        ),
        (
            "pg://u:pw@h\\nDETAIL:email=a@b,ssn=123')",
            "pg://u:***')",
            "pg://u:***\\nDETAIL:email=a@b,ssn=123')",
        ),
        (
            "pg://u:p@ss\\nDETAIL:x@h')",
            "pg://u:***')",
            "pg://u:***\\nDETAIL:x@h')",
        ),
        (
            "pg://u:pw@h\\nDETAIL:  Key (email)=(a@b)')",
            "pg://u:***')",
            "pg://u:***\\nDETAIL:  Key (email)=(a@b)')",
        ),
        (
            "pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
            "pg://u:***@db:5432/app')",
            "pg://u:***@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
        ),
        (
            "pg://u:\\nDETAIL:x@h')",
            "pg://u:')",
            "pg://u:\\nDETAIL:x@h')",
        ),
        (
            "pg://u:\\n    +   | DETAIL:x@h')",
            "pg://u:')",
            "pg://u:\\n    +   | DETAIL:x@h')",
        ),
        // Deliberately fail-closed when pathless `host:port` is glued
        // directly to an escaped `DETAIL:` marker; a path `/` ends the
        // authority before `\nDETAIL:` and preserves host and port.
        (
            "https://example.com:8080\\nDETAIL:connection refused')",
            "https://example.com:***')",
            "https://example.com:***\\nDETAIL:connection refused')",
        ),
        (
            "https://example.com:8080/api\\nDETAIL:connection refused')",
            "https://example.com:8080/api')",
            "https://example.com:8080/api\\nDETAIL:connection refused')",
        ),
        // Authority terminators (`/`, `?`, `#`, whitespace) end the
        // authority scan before `\nDETAIL:`: masking still requires a
        // genuine `@` before the terminator, while text without `@` ends
        // cleanly at the terminator.
        (
            "pg://u:pw@db?x=1\\nDETAIL:x@h')",
            "pg://u:***@db?x=1')",
            "pg://u:***@db?x=1\\nDETAIL:x@h')",
        ),
        (
            "pg://u:pw@db#f\\nDETAIL:x@h')",
            "pg://u:***@db#f')",
            "pg://u:***@db#f\\nDETAIL:x@h')",
        ),
        (
            "pg://u:pw@h \\nDETAIL:x@h')",
            "pg://u:***@h ')",
            "pg://u:***@h \\nDETAIL:x@h')",
        ),
        (
            "pg://u:pw/app\\nDETAIL:x@h')",
            "pg://u:pw/app')",
            "pg://u:pw/app\\nDETAIL:x@h')",
        ),
        (
            "pg://u:pw?x=1\\nDETAIL:x@h')",
            "pg://u:pw?x=1')",
            "pg://u:pw?x=1\\nDETAIL:x@h')",
        ),
        (
            "pg://u:pw#f\\nDETAIL:x@h')",
            "pg://u:pw#f')",
            "pg://u:pw#f\\nDETAIL:x@h')",
        ),
        (
            "pg://u:s3cret \\nDETAIL:x@h')",
            "pg://u:s3cret ')",
            "pg://u:s3cret \\nDETAIL:x@h')",
        ),
    ] {
        // The default chain, not `LOG_RULES_ALL`: the opt-in
        // full-userinfo lane is a different (wider) userinfo mode with
        // its own pinned tests below.
        let full = scrub(text, RuleSet::DEFAULT);
        assert_eq!(full, want_default, "DEFAULT: {text:?}");
        assert_eq!(
            scrub(&full, RuleSet::DEFAULT),
            full,
            "DEFAULT idempotent: {text:?}"
        );

        let pair = scrub(text, RuleSet::URI_USERINFO | RuleSet::PG_DETAIL_LINES);
        assert_eq!(
            pair, want_default,
            "URI_USERINFO | PG_DETAIL_LINES: {text:?}"
        );
        assert_eq!(
            scrub(&pair, RuleSet::URI_USERINFO | RuleSet::PG_DETAIL_LINES),
            pair,
            "pair idempotent: {text:?}"
        );

        let uinfo = scrub(text, RuleSet::URI_USERINFO);
        assert_eq!(uinfo, want_userinfo_only, "URI_USERINFO: {text:?}");
        assert_eq!(
            scrub(&uinfo, RuleSet::URI_USERINFO),
            uinfo,
            "URI_USERINFO idempotent: {text:?}"
        );
    }
    // `pg_detail_lines` alone still drops the DETAIL run without touching userinfo.
    assert_eq!(
        scrub("pg://u:p\\nDETAIL:x@h')", RuleSet::PG_DETAIL_LINES),
        "pg://u:p')"
    );
}

#[test]
fn identity_is_borrowed_exactly_when_nothing_fires() {
    assert!(matches!(
        scrub_log_text("plain text", RuleSet::ALL),
        Cow::Borrowed(_)
    ));
    assert!(matches!(
        scrub_log_text("plain", RuleSet::EMPTY),
        Cow::Borrowed(_)
    ));
    for rules in [
        RuleSet::PG_DETAIL_LINES,
        RuleSet::URI_USERINFO,
        RuleSet::COOKIE_HEADERS,
        RuleSet::URI_QUERY_CREDS,
        RuleSet::URI_QUERY_CREDS_EXTENDED,
        RuleSet::LIBPQ_CONNINFO_CREDS,
    ] {
        assert!(matches!(
            scrub_log_text("plain text", rules),
            Cow::Borrowed(_)
        ));
    }
    // The *** fixed points fire (and allocate) even though the spliced
    // output equals the input.
    assert_eq!(
        scrub_log_text("a://u:***@h", RuleSet::DEFAULT),
        "a://u:***@h"
    );
    assert!(matches!(
        scrub_log_text("a://u:***@h", RuleSet::DEFAULT),
        Cow::Owned(_)
    ));
    // The exact fast path must preserve the same fired-is-owned rule;
    // it bypasses the outer loop that enforces ownership elsewhere.
    assert!(matches!(
        scrub_log_text("a://u:***@h", RuleSet::URI_USERINFO),
        Cow::Owned(_)
    ));
    assert!(matches!(
        scrub_log_text("a://***@h", RuleSet::URI_USERINFO_FULL),
        Cow::Owned(_)
    ));
    assert!(matches!(
        scrub_log_text("plain text", RuleSet::URI_USERINFO_FULL),
        Cow::Borrowed(_)
    ));
    let both_userinfo = RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL;
    assert!(matches!(
        scrub_log_text("a://***@h", both_userinfo),
        Cow::Owned(_)
    ));
    assert!(matches!(
        scrub_log_text("plain text", both_userinfo),
        Cow::Borrowed(_)
    ));
}

#[test]
fn conninfo_line_views_cover_supported_arities_and_refuse_deeper_escapes() {
    let text = "{\"u\":\"?password=secret\"}";
    let mut memo = ConninfoLineMemo::default();
    for arity in 0..=MAX_CONNINFO_ARITY {
        assert!(memo.view_mut(text, 0, arity).is_some(), "arity {arity}");
    }
    #[cfg(feature = "python")]
    let ((), cached_views) = crate::counting_alloc::measure_allocations(|| {
        for arity in 0..=MAX_CONNINFO_ARITY {
            assert!(
                memo.view_mut(text, 0, arity).is_some(),
                "cached arity {arity}"
            );
        }
    });
    #[cfg(not(feature = "python"))]
    for arity in 0..=MAX_CONNINFO_ARITY {
        assert!(
            memo.view_mut(text, 0, arity).is_some(),
            "cached arity {arity}"
        );
    }
    #[cfg(feature = "python")]
    assert_eq!(
        cached_views.calls, 0,
        "cached conninfo views were rebuilt: {cached_views:?}"
    );
    assert!(memo.view_mut(text, 0, MAX_CONNINFO_ARITY + 1).is_none());
    for arity in 0..=MAX_CONNINFO_ARITY {
        assert!(
            memo.view_mut(text, 0, arity).is_some(),
            "arity {arity} after refusal"
        );
    }
}

#[test]
fn conninfo_sibling_validation_finalizes_inner_container_before_outer_error() {
    let text = r#"["ok", ["x"], broken]"#;
    let outer_tail = text.find(',').expect("outer tail comma");
    let outer_close = text.rfind(']').expect("outer closer");
    let inner_after_x = text.find("\"x\"").expect("inner value") + 3;
    assert_eq!(text.as_bytes()[inner_after_x], b']');
    let mut memo = AnchorScanMemo::default();

    assert!(!memo.conninfo_sibling_tail_valid(text, outer_tail, outer_close, false));
    assert!(memo.conninfo_sibling_tail_valid(text, inner_after_x, inner_after_x, false));
    assert!(!memo.conninfo_sibling_tail_valid(text, outer_tail, outer_close, false));
}

#[test]
fn conninfo_line_and_wrapper_credential_key_scans_stay_isolated() {
    let text = "{\"password\": \"outer\", \"nested\": \
                '{\"msg\": \"password=secret\", \"password\": \"sibling\"}'}";
    let wrapper_opener = text.find('\'').expect("wrapper opener");
    let closer_start = text.rfind('\'').expect("wrapper closer");
    let child_key = text.find("\"password\": \"sibling\"").expect("child key");
    let tail_start = text[..child_key].rfind(',').expect("tail comma");
    let mut memo = ConninfoLineMemo::default();

    for _ in 0..2 {
        assert!(memo.has_credential_key_in_range(
            text,
            wrapper_opener + 1,
            closer_start,
            tail_start,
            closer_start - 1,
            true
        ));
        assert!(!memo.has_credential_key_in(text, tail_start, closer_start - 1));
    }
    let mut fresh = ConninfoLineMemo::default();
    assert!(fresh.has_credential_key_in_range(
        text,
        wrapper_opener + 1,
        closer_start,
        tail_start,
        closer_start - 1,
        true
    ));
    assert!(!fresh.has_credential_key_in(text, tail_start, closer_start - 1));
}

#[test]
fn uri_query_header_values_stop_at_query_boundaries_for_every_name() {
    let api_rules = RuleSet::API_KEY_HEADERS;
    for name in API_KEY_HEADER_NAMES {
        for prefix in ["?", "&"] {
            let text = format!("GET https://x/v1{prefix}{name}=tok_secret rejected");
            let expected = format!("GET https://x/v1{prefix}{name}=*** rejected");
            let out = scrub_log_text(&text, api_rules);
            assert_eq!(out, expected, "{text:?}");
            assert_eq!(scrub_log_text(out.as_ref(), api_rules), out);
        }
    }
    let auth_rules = RuleSet::AUTH_HEADERS_STRICT;
    for name in AUTH_HEADER_NAMES {
        for prefix in ["?", "&"] {
            let text = format!("GET https://x/v1{prefix}{name}=tok_secret rejected");
            let expected = format!("GET https://x/v1{prefix}{name}=***");
            let out = scrub_log_text(&text, auth_rules);
            assert_eq!(out, expected, "{text:?}");
            assert_eq!(scrub_log_text(out.as_ref(), auth_rules), out);
            let known = format!("GET https://x/v1{prefix}{name}=Bearer tok123 rejected");
            let known_expected = format!("GET https://x/v1{prefix}{name}=Bearer *** rejected");
            let known_out = scrub_log_text(&known, auth_rules);
            assert_eq!(known_out, known_expected, "{known:?}");
            assert_eq!(scrub_log_text(known_out.as_ref(), auth_rules), known_out);
        }
    }
    for (text, want) in [
        (
            "GET https://x/v1?api_key=tok_secret (401 Unauthorized)",
            "GET https://x/v1?api_key=*** (401 Unauthorized)",
        ),
        (
            "GET https://x/v1?api_key=S \"401 Unauthorized\"",
            "GET https://x/v1?api_key=*** \"401 Unauthorized\"",
        ),
        (
            "GET https://x/v1?authorization=Bearer%20tok_secret rejected",
            "GET https://x/v1?authorization=***",
        ),
        (
            "GET https://x/v1?authorization=Bearer tok123 rejected",
            "GET https://x/v1?authorization=Bearer *** rejected",
        ),
        (
            r"GET https://x/v1?authorization=Bearer tok123\trejected",
            r"GET https://x/v1?authorization=Bearer ***\trejected",
        ),
        (
            r"GET https://x/v1?authorization=Bearer tok123 :: 401\trejected",
            r"GET https://x/v1?authorization=Bearer *** :: 401\trejected",
        ),
        (
            r#"GET https://x/v1?authorization=Bearer "tok123" :: 401\trejected"#,
            r#"GET https://x/v1?authorization=Bearer *** :: 401\trejected"#,
        ),
        (
            r#"GET https://x/v1?authorization="Bearer tok123" :: 401\trejected"#,
            r#"GET https://x/v1?authorization="Bearer ***" :: 401\trejected"#,
        ),
        (
            r#"curl -H 'GET https://x/v1?authorization=Bearer tok123 :: 401'\trejected"#,
            r#"curl -H 'GET https://x/v1?authorization=Bearer *** :: 401'\trejected"#,
        ),
        (
            "GET https://x?api_key=tok, retrying",
            "GET https://x?api_key=***, retrying",
        ),
        (
            "GET https://x?api_key=tok; retrying",
            "GET https://x?api_key=***; retrying",
        ),
        (
            "GET https://x?api_key=tok1,tok2 rejected",
            "GET https://x?api_key=*** rejected",
        ),
        ("(...?api_key=tok) rejected", "(...?api_key=***) rejected"),
        (
            "?api_key=\u{00a0}secret trailing",
            "?api_key=\u{00a0}*** trailing",
        ),
        (
            "?authorization=\u{00a0}Bearer tok123 rejected",
            "?authorization=\u{00a0}Bearer *** rejected",
        ),
        (
            "GET https://x?api_key=\u{00a0}\"secret\" rejected",
            "GET https://x?api_key=\u{00a0}\"***\" rejected",
        ),
        (
            "curl -H 'GET https://x?api_key=\u{00a0}secret' https://y",
            "curl -H 'GET https://x?api_key=\u{00a0}***' https://y",
        ),
        ("?api_key=)secret rejected", "?api_key=*** rejected"),
        ("?api_key=;secret rejected", "?api_key=*** rejected"),
        ("?api_key=***,secret rejected", "?api_key=***,*** rejected"),
        ("?api_key=***)secret rejected", "?api_key=***)*** rejected"),
        ("?api_key=*** rejected", "?api_key=*** rejected"),
        ("?api_key=&next=1", "?api_key=&next=1"),
        ("?api_key=) rejected", "?api_key=) rejected"),
        ("?api_key=; rejected", "?api_key=; rejected"),
        ("?api_key=, rejected", "?api_key=, rejected"),
        ("?api_key=***\"secret\" rejected", "?api_key=*** rejected"),
    ] {
        let out = scrub_log_text(text, RuleSet::ALL);
        assert_eq!(out, want, "{text:?}");
        assert_eq!(scrub_log_text(out.as_ref(), RuleSet::ALL), out);
    }
}

#[test]
fn strict_auth_query_spelled_unknown_scheme_and_punctuation_fail_closed() {
    for (text, want_strict, want_all) in [
        (
            "X-Api-Key=k1&Authorization=CustomScheme SECRETVALUE",
            "X-Api-Key=k1&Authorization=***",
            "X-Api-Key=***&Authorization=***",
        ),
        (
            "GET /v1/x?api_key=k1&Authorization=CustomScheme SECRETVALUE HTTP/1.1",
            "GET /v1/x?api_key=k1&Authorization=***",
            "GET /v1/x?api_key=***&Authorization=***",
        ),
        (
            "upstream 401: X-Api-Key=k1&Authorization=;Custom SECRETVALUE",
            "upstream 401: X-Api-Key=k1&Authorization=***",
            "upstream 401: X-Api-Key=***&Authorization=***",
        ),
        (
            "X-Api-Key=k1&Proxy-Authorization=CustomScheme SECRETVALUE",
            "X-Api-Key=k1&Proxy-Authorization=***",
            "X-Api-Key=***&Proxy-Authorization=***",
        ),
        (
            "X-Api-Key=k1&Authorization=CustomScheme SECRETVALUE&next=safe",
            "X-Api-Key=k1&Authorization=***&next=safe",
            "X-Api-Key=***&Authorization=***&next=safe",
        ),
        (
            "X-Api-Key=k1&proxy_authorization=CustomScheme SECRETVALUE",
            "X-Api-Key=k1&proxy_authorization=***",
            "X-Api-Key=***&proxy_authorization=***",
        ),
        (
            r#"X-Api-Key=k1&Authorization=CustomScheme key=SECRETVALUE, realm="x""#,
            "X-Api-Key=k1&Authorization=***",
            "X-Api-Key=***&Authorization=***",
        ),
        (
            "X-Api-Key=k1&Authorization=(Custom SECRETVALUE",
            "X-Api-Key=k1&Authorization=***",
            "X-Api-Key=***&Authorization=***",
        ),
        (
            "X-Api-Key=k1&Authorization=[Custom SECRETVALUE",
            "X-Api-Key=k1&Authorization=***",
            "X-Api-Key=***&Authorization=***",
        ),
        (
            "X-Api-Key=k1&Authorization=)Custom SECRETVALUE",
            "X-Api-Key=k1&Authorization=***",
            "X-Api-Key=***&Authorization=***",
        ),
        (
            "X-Api-Key=k1&Authorization=,Custom SECRETVALUE",
            "X-Api-Key=k1&Authorization=***",
            "X-Api-Key=***&Authorization=***",
        ),
        (
            "X-Api-Key=k1&Authorization=\"tok1\", tok2",
            "X-Api-Key=k1&Authorization=***",
            "X-Api-Key=***&Authorization=***",
        ),
        (
            "X-Api-Key=k1&Authorization=\"tok1\"SECRETVALUE MORE",
            "X-Api-Key=k1&Authorization=***",
            "X-Api-Key=***&Authorization=***",
        ),
    ] {
        let strict_out = scrub_log_text(text, RuleSet::AUTH_HEADERS_STRICT);
        assert_eq!(strict_out, want_strict, "strict: {text:?}");
        assert!(
            !strict_out.contains("SECRETVALUE"),
            "strict leaked: {text:?}"
        );
        assert_eq!(
            scrub_log_text(strict_out.as_ref(), RuleSet::AUTH_HEADERS_STRICT),
            strict_out
        );

        let all_out = scrub_log_text(text, RuleSet::ALL);
        assert_eq!(all_out, want_all, "all: {text:?}");
        assert!(!all_out.contains("SECRETVALUE"), "all leaked: {text:?}");
        assert_eq!(scrub_log_text(all_out.as_ref(), RuleSet::ALL), all_out);
    }
}

#[test]
fn uri_query_api_key_ownership_borrows_and_preserves_json_framing() {
    for text in [
        "?api_key=***",
        "?api_key=*** rejected",
        "{\"url\":\"https://x?api_key=***\"}",
        r#"{"msg":"{\"url\":\"https://x?api_key=***\",\"ok\":1}"}"#,
    ] {
        for rules in [
            RuleSet::API_KEY_HEADERS,
            RuleSet::API_KEY_HEADERS | RuleSet::URI_QUERY_CREDS_EXTENDED,
            RuleSet::ALL,
        ] {
            let out = scrub_log_text(text, rules);
            assert_eq!(out, text);
            assert!(
                matches!(out, Cow::Borrowed(_)),
                "owned {text:?} under {rules:?}"
            );
        }
    }
    assert!(matches!(
        scrub_log_text("?api_key=***", RuleSet::DEFAULT),
        Cow::Owned(_)
    ));
    assert!(matches!(
        scrub_log_text("?api_key=***", RuleSet::URI_QUERY_CREDS_EXTENDED),
        Cow::Owned(_)
    ));
    assert!(matches!(
        scrub_log_text("?api_key=***", RuleSet::URI_QUERY_CREDS_BARE),
        Cow::Owned(_)
    ));
    assert!(matches!(
        scrub_log_text("?password=***", RuleSet::ALL),
        Cow::Owned(_)
    ));
    assert!(matches!(
        scrub_log_text("a://u:***@h", RuleSet::ALL),
        Cow::Owned(_)
    ));
    for (text, want) in [
        (
            "{\"url\": \"https://x?api_key=tok\", \"status\": 401}",
            "{\"url\": \"https://x?api_key=***\", \"status\": 401}",
        ),
        (
            "{\"url\":\"https://x?api_key=tok\",\"next\":\"https://y?token=secret&ok=1\"}",
            "{\"url\":\"https://x?api_key=***\",\"next\":\"https://y?token=***&ok=1\"}",
        ),
        (
            r#"{"msg":"{\"url\":\"https://x?api_key=tok\",\"next\":\"https://y?token=secret&ok=1\"}"}"#,
            r#"{"msg":"{\"url\":\"https://x?api_key=***\",\"next\":\"https://y?token=***&ok=1\"}"}"#,
        ),
        (
            "{\"url\":\"https://x?api_key=abc;password=secret\", \"status\": 401}",
            "{\"url\":\"https://x?api_key=***\", \"status\": 401}",
        ),
        (
            "curl -H 'GET https://x/v1?api_key=tok_secret' https://y",
            "curl -H 'GET https://x/v1?api_key=***' https://y",
        ),
        (
            "GET https://x?api_key=\"tok_secret\" rejected",
            "GET https://x?api_key=\"***\" rejected",
        ),
        (
            "GET https://x?api_key=\"a&token=secret\" rejected",
            "GET https://x?api_key=\"***\" rejected",
        ),
        (
            "GET https://x?api_key=\"tok_secret\"SECRETMARK rejected",
            "GET https://x?api_key=*** rejected",
        ),
        (
            "GET https://x?api_key=\"a\"SECRETMARK;password=secret\", \"status\": 401",
            "GET https://x?api_key=***\", \"status\": 401",
        ),
        (
            "Authorization: &api_key=secret1 secret2",
            "Authorization: ***",
        ),
        (
            "x-api-key: k1&api_key=secret1 status=200",
            "x-api-key: ***&api_key=*** status=200",
        ),
        (
            "x-api-key: k1, api_key=secret1 secret2",
            "x-api-key: ***, api_key=***",
        ),
    ] {
        let out = scrub_log_text(text, RuleSet::ALL);
        assert_eq!(out, want, "{text:?}");
        assert_eq!(scrub_log_text(out.as_ref(), RuleSet::ALL), out);
    }
}
