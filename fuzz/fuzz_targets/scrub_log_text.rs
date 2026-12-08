//! `scrub_log_text` never panics, is a ONE-CALL FIXED POINT on the full
//! chain and on every single-rule lane (a second public call returns the
//! same value: the call itself runs the bounded whole-chain rounds, so a
//! cross-rule interaction that arms a later round's anchor is absorbed
//! inside it), the borrowed (identity) lane never lies,
//! and the redaction-completeness invariant holds: a payload legal for the
//! password/value classes, planted in the userinfo, query-param, and
//! DETAIL-line shapes, never survives the scrub — asserted by absence from
//! the output, the Rust twin of the battery's hypothesis
//! invariants, over raw fuzzer strings. The DETAIL shape has both
//! spellings of the segmenter: the real-newline line template and the
//! repr-flattened escaped-run template (`\nDETAIL:...`), the two passes
//! the one rule name routes to.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::scrub_impl::{RuleSet, scrub_log_text};

fuzz_target!(|s: &str| {
    // One-call fixed point — the public contract on raw inputs, on the full
    // chain and on every single-rule lane. Cross-rule interactions are real
    // (a param replacement can delete a `/` and arm a userinfo match; the
    // conninfo grammar's quoted alternative can leave a tail the unquoted
    // one consumes), but the call runs the bounded rounds internally, so a
    // second call must be value-equal — never merely eventually convergent.
    let once = scrub_log_text(s, RuleSet::ALL);
    let twice = scrub_log_text(once.as_ref(), RuleSet::ALL);
    assert_eq!(
        twice.as_ref(),
        once.as_ref(),
        "the full chain is not a one-call fixed point: s={s:?} once={once:?} twice={twice:?}"
    );
    for rule in [
        RuleSet::PG_DETAIL_LINES,
        RuleSet::URI_USERINFO,
        RuleSet::URI_QUERY_CREDS,
        RuleSet::URI_QUERY_CREDS_EXTENDED,
        RuleSet::LIBPQ_CONNINFO_CREDS,
        RuleSet::SECRET_TOKENS,
        RuleSet::AUTH_HEADERS,
        RuleSet::COOKIE_HEADERS,
        RuleSet::OAUTH_TOKENS,
        RuleSet::JWT_TOKENS,
        RuleSet::PRESIGNED_URL_SIGS,
        RuleSet::PEM_KEY_TRUNCATED,
    ] {
        let once = scrub_log_text(s, rule);
        let twice = scrub_log_text(once.as_ref(), rule);
        assert_eq!(
            twice.as_ref(),
            once.as_ref(),
            "single-rule lane is not a one-call fixed point: rule={rule:?} s={s:?} once={once:?} twice={twice:?}"
        );
    }

    // The identity lane never lies: a borrowed return is byte-identical.
    if let std::borrow::Cow::Borrowed(clean) = scrub_log_text(s, RuleSet::ALL) {
        assert_eq!(clean, s, "identity path borrowed a changed value");
    }

    // Redaction completeness, model-free: an alphanumeric credential value
    // planted in each template shape must be GONE from the output. The
    // exact masked SHAPE is not asserted here on purpose: the chain is an
    // ordered multi-rule pipeline (DETAIL deletions eat later passes'
    // anchors; a masked value's tail can arm a later occurrence), so an
    // exact-shape twin is a second full implementation of the chain — the
    // thing that breaks as the fuzzer explores. The shape contract is the
    // pytest battery's differential against tests/reference.py's chain
    // model; THIS lane asserts what needs no model: a plain credential
    // value never survives, under every template spelling, whatever the
    // passes do to the surrounding text.
    let secret = format!(
        "{}{}",
        "s3cret",
        s.chars()
            .filter(char::is_ascii_alphanumeric)
            .take(24)
            .collect::<String>()
    );
    // (alnum-only secret: no rule's own grammar can interact with it —
    // every rule's value/token class accepts it whole, so a surviving
    // secret is unambiguously a miss, and no pass can eat an anchor that
    // is not there.)
    for planted in [
        format!("a://u:{secret}@h"),
        format!("?password={secret}&x=1"),
        format!("?passphrase={secret}&x=1"),
        format!("?passwd={secret}&x=1"),
        format!("?pwd={secret}&x=1"),
        format!("?sslpassword={secret}&x=1"),
        // The extended key set's shapes (the default chain runs the
        // widest key set): an alnum value behind an ops-standard key
        // never survives either.
        format!("?sig={secret}&x=1"),
        format!("?api_key={secret}&x=1"),
        format!("?apikey={secret}&x=1"),
        format!("?key={secret}&x=1"),
        format!("?access_key={secret}&x=1"),
        format!("?sas_token={secret}&x=1"),
        format!("?token={secret}&x=1"),
        format!("?secret={secret}&x=1"),
        format!("?passkey={secret}&x=1"),
        format!("?auth={secret}&x=1"),
        // The evidenced cloud, webhook, OAuth, and signing names (the
        // closed-set widening): the multi-step suffix chain's longest
        // name and a prefix-pair member included, plus the rest of the
        // 14 added names so every widened key is fuzz-covered.
        format!("?aws_secret_access_key={secret}&x=1"),
        format!("?client_secret={secret}&x=1"),
        format!("?client_assertion={secret}&x=1"),
        format!("?auth_token={secret}&x=1"),
        format!("?session_token={secret}&x=1"),
        format!("?aws_session_token={secret}&x=1"),
        format!("?secret_access_key={secret}&x=1"),
        format!("?signing_secret={secret}&x=1"),
        format!("?webhook_secret={secret}&x=1"),
        format!("?bearer_token={secret}&x=1"),
        format!("?private_key={secret}&x=1"),
        format!("?account_key={secret}&x=1"),
        format!("?secret_key={secret}&x=1"),
        format!("?shared_key={secret}&x=1"),
        format!("x\nDETAIL:{secret}\ny"),
        format!("x\n| | DETAIL:{secret}\ny"),
        format!("E('x\\nDETAIL:{secret}')"),
        format!("E('x\\n+ DETAIL:{secret}')"),
        // Combined userinfo + escaped-DETAIL shapes: neither a password nor a
        // DETAIL payload may survive under plain, CRLF, double-\r, guttered,
        // or no-`@` spellings.
        format!("pg://u:{secret}\\nDETAIL:x@h')"),
        format!("pg://u:{secret}\\r\\nDETAIL:x@h')"),
        format!("pg://u:{secret}\\n    +   | DETAIL:x@h')"),
        format!("pg://u:{secret}\\n\t| DETAIL:x@h')"),
        format!("pg://u:{secret}\\nDETAIL:no-at')"),
        format!("pg://u:{secret}\\r\\r\\nDETAIL:x@h')"),
        format!("pg://u:p@h\\nDETAIL:{secret}')"),
        format!("pg://u:p\\n    +   | DETAIL:{secret}')"),
        // The protocol rules' shapes: the value classes all accept an
        // alnum-only secret whole, so a survivor is unambiguously a miss.
        format!("Authorization: Bearer {secret}"),
        format!("Authorization: Basic {secret}"),
        format!("Cookie: sid={secret}; theme=dark"),
        format!(
            "Set-Cookie: sid={secret}; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly"
        ),
        format!(r#"{{"Cookie": "sid={secret}; b=2"}}"#),
        format!(r#"{{"msg":"request had cookie: sid={secret}; theme=dark","level":"INFO"}}"#),
        format!("'Set-Cookie': 'sid={secret}'"),
        format!(r#"\"Cookie\": \"sid={secret}\""#),
        format!("curl -H 'Cookie: sid={secret}; b=2' https://example.com"),
        format!("AWS_SECRET_ACCESS_KEY={secret}/a+b="),
        format!("access_token={secret}&x=1"),
        format!("refreshToken: {secret}"),
        // Backslash escapes are credential content in every OAuth frame,
        // not a truncation point that can leave the planted suffix behind:
        // the four framings (unquoted, quoted, escaped-JSON, repr) over the
        // escape spellings the value grammar must consume (\uXXXX, \/, \\,
        // a trailing \\ before the closing quote) and the RFC 6749/7523
        // names in their snake_case and camelCase JSON spellings.
        format!(r#""access_token": "\u005a{secret}""#),
        format!(r#""access_token": "abc\/def\u002f{secret}""#),
        format!(r#""access_token": "{secret}\\""#),
        format!(r#""client_secret": "abc\\{secret}""#),
        format!(r#"\"client_secret\": \"\u005a{secret}\""#),
        format!(r#"\"client_secret\": \"abc\\def{secret}\""#),
        format!(r"\'refresh_token\': \'abc\/def{secret}\'"),
        format!(r"refresh_token=abc\\def{secret}&expires_in=3600"),
        format!(r#""clientSecret": "{secret}""#),
        format!(r#"\"clientAssertion\": \"\u005a{secret}\""#),
        format!(r#""client_assertion": "abc\/def{secret}""#),
        format!(r"client_assertion=abc\/def{secret}&expires_in=3600"),
        format!("sig={secret}"),
        format!("eyJaaaaaaaaaa.eyJbbbbbbbbbb.{secret}{secret}"),
        format!("-----BEGIN RSA PRIVATE KEY-----\n{secret}"),
        // The libpq conninfo value grammar's quoted and spaced legs.
        format!("password = '{secret}'"),
        format!("password=\"{secret}\""),
        format!("pwd = '{secret}''tail'"),
    ] {
        let out = scrub_log_text(&planted, RuleSet::ALL);
        assert!(
            !out.contains(&secret),
            "credential value survived the scrub: secret={secret:?} shape={planted:?} out={out:?}"
        );
    }

    // Fixed convergence regression cases (input-independent):
    // both convergence corners the scrub chain must absorb in ONE call: a
    // param mask that deletes the `/` capping a userinfo user run (two
    // value-changing rounds), and the quoted conninfo alternative whose tail
    // the unquoted alternative then consumes (three).
    assert_eq!(
        scrub_log_text("x://u&pwd=a/b&:pw@h", RuleSet::ALL).as_ref(),
        "x://u&pwd=***&:***@h"
    );
    assert_eq!(
        scrub_log_text("x://u&pwd='a'/b&:pw@h", RuleSet::ALL).as_ref(),
        "x://u&pwd=***&:***@h"
    );
    // Email-shaped usernames and query/fragment near-misses.
    assert_eq!(
        scrub_log_text("postgresql://user@contoso.com:pass@host/db", RuleSet::ALL).as_ref(),
        "postgresql://user@contoso.com:***@host/db"
    );
    assert_eq!(
        scrub_log_text("https://user@example.com:443", RuleSet::ALL).as_ref(),
        "https://user@example.com:443"
    );
    assert_eq!(
        scrub_log_text("http://a?b:c@d", RuleSet::ALL).as_ref(),
        "http://a?b:c@d"
    );
    assert_eq!(
        scrub_log_text("http://a#b:c@d", RuleSet::ALL).as_ref(),
        "http://a#b:c@d"
    );
    // \b demote-mark: an Other_Alphabetic mark before the scheme IS a
    // boundary, so the mask fires (a naive is_alphanumeric check would skip).
    assert_eq!(
        scrub_log_text("\u{093e}https://u:pw@h", RuleSet::ALL).as_ref(),
        "\u{093e}https://u:***@h"
    );
    // \x1c..\x1f are Python-\s: they stop the username/password/value
    // classes exactly where the chain stops.
    assert_eq!(
        scrub_log_text("a://u\x1cv:pw@h", RuleSet::ALL).as_ref(),
        "a://u\x1cv:pw@h"
    );
    assert_eq!(
        scrub_log_text("?password=a\x1cb", RuleSet::ALL).as_ref(),
        "?password=***\x1cb"
    );
    // \r\n escaped DETAIL run twin.
    assert_eq!(
        scrub_log_text("E('x\\r\\nDETAIL:secret')", RuleSet::ALL).as_ref(),
        "E('x')"
    );
    // Escaped-DETAIL boundary & canonical order: `uri_userinfo` runs before
    // `pg_detail_lines`, and stops unconditionally at the earliest
    // authority-inline escaped `DETAIL:` marker (sharing `pg_detail_lines`'
    // full gutter grammar) so neither the password nor the DETAIL tail leaks.
    assert_eq!(
        scrub_log_text("pg://u:p\\nDETAIL:x@h')", RuleSet::ALL).as_ref(),
        "pg://u:***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:p\\nDETAIL:x@h')", RuleSet::URI_USERINFO).as_ref(),
        "pg://u:***\\nDETAIL:x@h')"
    );
    assert_eq!(
        scrub_log_text("pg://u:hunter2\\n    +   | DETAIL:x@h')", RuleSet::ALL).as_ref(),
        "pg://u:***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:hunter2\\n\t| DETAIL:x@h')", RuleSet::ALL).as_ref(),
        "pg://u:***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:hunter2\\nDETAIL:no-at')", RuleSet::ALL).as_ref(),
        "pg://u:***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:foo\\r\\r\\nDETAIL:x@h')", RuleSet::ALL).as_ref(),
        "pg://u:***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:pw@h\\nDETAIL:email=a@b,ssn=123')", RuleSet::ALL).as_ref(),
        "pg://u:***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:p@ss\\nDETAIL:x@h')", RuleSet::ALL).as_ref(),
        "pg://u:***')"
    );
    assert_eq!(
        scrub_log_text("pg://u:pw@h\\nDETAIL:  Key (email)=(a@b)')", RuleSet::ALL).as_ref(),
        "pg://u:***')"
    );
    assert_eq!(
        scrub_log_text(
            "pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
            RuleSet::ALL
        )
        .as_ref(),
        "pg://u:***@db:5432/app')"
    );
    assert_eq!(
        scrub_log_text(
            "https://example.com:8080\\nDETAIL:connection refused')",
            RuleSet::ALL
        )
        .as_ref(),
        "https://example.com:***')"
    );
    assert_eq!(
        scrub_log_text(
            "https://example.com:8080/api\\nDETAIL:connection refused')",
            RuleSet::ALL
        )
        .as_ref(),
        "https://example.com:8080/api')"
    );
    // Empty user is a real shape (masked); empty password is not a mask.
    assert_eq!(
        scrub_log_text("postgresql://:SECRET@host/db", RuleSet::ALL).as_ref(),
        "postgresql://:***@host/db"
    );
    assert_eq!(
        scrub_log_text("postgresql://user:@host/db", RuleSet::ALL).as_ref(),
        "postgresql://user:@host/db"
    );
    assert_eq!(
        scrub_log_text("?password=&x=1", RuleSet::ALL).as_ref(),
        "?password=&x=1"
    );
    // The extended key set: name preserved, value masked; the base rule
    // alone still leaves the extended keys alone (the superset lane only
    // adds names), and the anchor/delimiter discipline holds under the
    // fuzzer's own shapes too.
    assert_eq!(
        scrub_log_text("?api_key=v&next=1", RuleSet::ALL).as_ref(),
        "?api_key=***&next=1"
    );
    assert_eq!(
        scrub_log_text("?api_key=v&next=1", RuleSet::URI_QUERY_CREDS).as_ref(),
        "?api_key=v&next=1"
    );
    assert_eq!(scrub_log_text("?xkey=v", RuleSet::ALL).as_ref(), "?xkey=v");
    assert_eq!(scrub_log_text("?key=", RuleSet::ALL).as_ref(), "?key=");
    // Uppercase scheme alphabet.
    assert_eq!(
        scrub_log_text("HTTP://U:PW@H", RuleSet::ALL).as_ref(),
        "HTTP://U:***@H"
    );
    // Uppercase scheme alphabet carries the fuzzer's shapes too: the
    // IGNORECASE name/scheme classes are the grammar's own case rule.
    assert_eq!(
        scrub_log_text("HTTP://U:PW@H", RuleSet::ALL).as_ref(),
        "HTTP://U:***@H"
    );
    // Cookie headers and promoted AWS_SECRET_ACCESS_KEY= pinned cases.
    assert_eq!(
        scrub_log_text("Cookie: sid=abc; theme=dark", RuleSet::ALL).as_ref(),
        "Cookie: ***"
    );
    assert_eq!(
        scrub_log_text(
            "Set-Cookie: sid=\"abc\"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly",
            RuleSet::ALL
        )
        .as_ref(),
        "Set-Cookie: ***"
    );
    assert_eq!(
        scrub_log_text("cookie: chocolate chip", RuleSet::ALL).as_ref(),
        "cookie: chocolate chip"
    );
    assert_eq!(
        scrub_log_text(
            r#"{"msg":"request had cookie: sid=abc","level":"INFO","request_id":"r1"}"#,
            RuleSet::ALL
        )
        .as_ref(),
        r#"{"msg":"request had cookie: ***","level":"INFO","request_id":"r1"}"#
    );
    assert_eq!(
        scrub_log_text(
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            RuleSet::ALL
        )
        .as_ref(),
        "AWS_SECRET_ACCESS_KEY=***"
    );
});
