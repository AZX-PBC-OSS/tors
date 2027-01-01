use super::*;

#[test]
fn serialized_header_arrays_mask_rows_and_preserve_controls() {
    let cases: &[(&str, RuleSet, &str)] = &[
        (
            r#"{"x-api-key": ["TOPSECRET1231", "TOPSECRET1232"], "user": "ada"}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": ["***", "***"], "user": "ada"}"#,
        ),
        (
            r#"{"set-cookie": ["session=TOPSECRET123; Path=/"], "user": "ada"}"#,
            RuleSet::COOKIE_HEADERS,
            r#"{"set-cookie": ["***"], "user": "ada"}"#,
        ),
        (
            r#"{'set-cookie': ['session=TOPSECRET123; Path=/'], 'user': 'ada'}"#,
            RuleSet::COOKIE_HEADERS,
            r#"{'set-cookie': ['***'], 'user': 'ada'}"#,
        ),
        (
            r#"{"cookie": ["a=1", "b=2"], "user": "ada"}"#,
            RuleSet::COOKIE_HEADERS,
            r#"{"cookie": ["***", "***"], "user": "ada"}"#,
        ),
        (
            r#"{"cookie": ["analytics", "session=SECRET"], "user": "ada"}"#,
            RuleSet::COOKIE_HEADERS,
            r#"{"cookie": ["analytics", "***"], "user": "ada"}"#,
        ),
        (
            r#"{"cookie": ["failed to parse Cookie: sid=SECRET", "a=1"]}"#,
            RuleSet::COOKIE_HEADERS,
            r#"{"cookie": ["failed to parse Cookie: ***", "***"]}"#,
        ),
        (
            r#"{"cookie": ["analytics", {"cookie": ["msg: Cookie: sid=SECRET"]}]}"#,
            RuleSet::COOKIE_HEADERS,
            r#"{"cookie": ["analytics", {"cookie": ["msg: Cookie: ***"]}]}"#,
        ),
        (
            r#"{'payload': '{"set-cookie": ["theme=\\"dark\\", \\"other\\""]}'}"#,
            RuleSet::COOKIE_HEADERS,
            r#"{'payload': '{"set-cookie": ["***"]}'}"#,
        ),
        (
            r#"{"authorization": ["Bearer A", "Bearer B"], "user": "ada"}"#,
            RuleSet::AUTH_HEADERS,
            r#"{"authorization": ["Bearer ***", "Bearer ***"], "user": "ada"}"#,
        ),
        (
            r#"{"proxy-authorization": ["Bearer A", "Bearer B"], "user": "ada"}"#,
            RuleSet::AUTH_HEADERS_EXTENDED,
            r#"{"proxy-authorization": ["Bearer ***", "Bearer ***"], "user": "ada"}"#,
        ),
        (
            r#"{"proxy_authorization": ["Bearer A", "Bearer B"], "user": "ada"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"proxy_authorization": ["Bearer ***", "Bearer ***"], "user": "ada"}"#,
        ),
        (
            r#"{"authorization": ["Bearer t1", "Custom t2"], "user": "ada"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"authorization": ["Bearer ***", "***"], "user": "ada"}"#,
        ),
        (
            r#"{"authorization": ["Bearer t1", "Custom t2"], "user": "ada"}"#,
            RuleSet::AUTH_HEADERS,
            r#"{"authorization": ["Bearer ***", "Custom ***"], "user": "ada"}"#,
        ),
        (
            r#"{"authorization": ["DPoP t1", "prose"], "user": "ada"}"#,
            RuleSet::AUTH_HEADERS_EXTENDED,
            r#"{"authorization": ["DPoP ***", "prose"], "user": "ada"}"#,
        ),
        (
            r#"{"authorization": ["msg: Authorization: Bearer SECRET", "Bearer OTHER"]}"#,
            RuleSet::AUTH_HEADERS,
            r#"{"authorization": ["msg: Authorization: Bearer ***", "Bearer ***"]}"#,
        ),
        (
            r#"{"authorization": ["msg: Authorization: Bearer SECRET", "Bearer OTHER"]}"#,
            RuleSet::AUTH_HEADERS_EXTENDED,
            r#"{"authorization": ["msg: Authorization: Bearer ***", "Bearer ***"]}"#,
        ),
        (
            r#"{"authorization": ["msg: \"authorization\": [\"inner: Authorization: Bearer S1\", \"Bearer S2\"]", "Bearer S3"]}"#,
            RuleSet::AUTH_HEADERS,
            r#"{"authorization": ["msg: \"authorization\": [\"inner: Authorization: Bearer ***\", \"Bearer ***\"]", "Bearer ***"]}"#,
        ),
        (
            r#"{"authorization": ["msg: Authorization: Bearer ***"]}"#,
            RuleSet::AUTH_HEADERS,
            r#"{"authorization": ["msg: Authorization: Bearer ***"]}"#,
        ),
        (
            r#"{"x-api-key": [123, null, true, false, "secret"], "user": "ada"}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": [123, null, true, false, "***"], "user": "ada"}"#,
        ),
        (
            r#"{"x-api-key": [{"token": "x"}], "user": "ada"}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": [{"token": "***"}], "user": "ada"}"#,
        ),
        (
            r#"{"x-api-key": ["a\\", {"token": "x"}]}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": ["***", {"token": "***"}]}"#,
        ),
        (
            r#"{"x-api-key": ["github~abc1234def56", "SECRET"], "user": "ada"}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": ["github~abc1234def56", "***"], "user": "ada"}"#,
        ),
        (
            r#"{"x-api-key": ["A", "B""#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": ["***", "***""#,
        ),
        (
            r#"{"x-api-key": ["A", "user": "ada"}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": ["***", "user": "ada"}"#,
        ),
        (
            r#"{"x-api-key": ["A"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": ["***"#,
        ),
        (
            r#"{"x-api-key": ["A",}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": ["***",}"#,
        ),
        (
            r#"pré 😀 {"set-cookie": ["session=😀SECRET; Path=/"], "user": "ada"}"#,
            RuleSet::COOKIE_HEADERS,
            r#"pré 😀 {"set-cookie": ["***"], "user": "ada"}"#,
        ),
    ];
    for &(text, rules, want) in cases {
        assert_fixed_point(text, rules, want);
    }
    for &(text, rules) in &[
        (
            r#"{"cookie": ["analytics", "functional"]}"#,
            RuleSet::COOKIE_HEADERS,
        ),
        (r#"{"cookie": ["enabled"]}"#, RuleSet::COOKIE_HEADERS),
        (r#"{"set-cookie": ["enabled"]}"#, RuleSet::COOKIE_HEADERS),
        (
            r#"{"cookie": ["analytics", {"cookie": ["functional"]}]}"#,
            RuleSet::COOKIE_HEADERS,
        ),
        (
            r#"{"authorization": ["Bearer ***"]}"#,
            RuleSet::AUTH_HEADERS,
        ),
        (
            r#"{"authorization": ["Bearer ***"]}"#,
            RuleSet::AUTH_HEADERS_EXTENDED,
        ),
        (
            r#"{"authorization": ["Bearer ***"]}"#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (r#"{"x-api-key": []}"#, RuleSet::API_KEY_HEADERS),
        (
            r#"{"x-api-key": ["***", "", "  "]}"#,
            RuleSet::API_KEY_HEADERS,
        ),
        (r#"map[Set-Cookie:[x=1]]"#, RuleSet::ALL),
        (
            r#"{"cookie": ["alpha", {"cookie": ["msg: Cookie: sid=SECRET"]}]}"#,
            RuleSet::API_KEY_HEADERS,
        ),
    ] {
        assert_unchanged(text, rules);
    }
    assert_fixed_point(
        r#"x-api-key: [k1]"#,
        RuleSet::API_KEY_HEADERS,
        r#"x-api-key: ***]"#,
    );
    assert_fixed_point(
        r#"{"authorization": ["Bearer Cookie: sid=SECRET"]}"#,
        RuleSet::DEFAULT,
        r#"{"authorization": ["Bearer Cookie: ***"]}"#,
    );
    assert_fixed_point(
        r#"{"authorization": ["Bearer Cookie: sid=SECRET"]}"#,
        RuleSet::ALL,
        r#"{"authorization": ["Bearer ***"]}"#,
    );
    assert_fixed_point(
        r#"{"cookie": ["analytics", {"cookie": ["a=1"]}"#,
        RuleSet::COOKIE_HEADERS,
        r#"{"cookie": ["analytics", {"cookie": ***"#,
    );
}

#[test]
fn serialized_header_arrays_cover_every_header_lane_and_serializer() {
    let cookie_headers = ["set-cookie", "cookie"];
    let api_headers = [
        "x-goog-api-key",
        "x_goog_api_key",
        "x-api-key",
        "x_api_key",
        "api-key",
        "api_key",
    ];
    let auth_headers = [
        "proxy-authorization",
        "proxy_authorization",
        "authorization",
    ];
    let cases: Vec<(&str, RuleSet, [&str; 2], Vec<String>)> = {
        let mut cases = Vec::new();
        for header in cookie_headers {
            cases.push((
                header,
                RuleSet::COOKIE_HEADERS,
                ["session=SECRETA123; Path=/", "session=SECRETB456; Path=/"],
                vec!["***".to_owned(), "***".to_owned()],
            ));
        }
        for header in api_headers {
            cases.push((
                header,
                RuleSet::API_KEY_HEADERS,
                ["SECRETA123", "SECRETB456"],
                vec!["***".to_owned(), "***".to_owned()],
            ));
        }
        for header in auth_headers {
            cases.push((
                header,
                RuleSet::AUTH_HEADERS,
                ["Bearer SECRETA123", "Bearer SECRETB456"],
                vec!["Bearer ***".to_owned(), "Bearer ***".to_owned()],
            ));
            cases.push((
                header,
                RuleSet::AUTH_HEADERS_EXTENDED,
                ["Bearer SECRETA123", "Bearer SECRETB456"],
                vec!["Bearer ***".to_owned(), "Bearer ***".to_owned()],
            ));
            cases.push((
                header,
                RuleSet::AUTH_HEADERS_STRICT,
                ["Bearer SECRETA123", "Custom SECRETB456"],
                vec!["Bearer ***".to_owned(), "***".to_owned()],
            ));
        }
        cases
    };
    for (header, rules, elements, masked) in cases {
        let compact = format!(
            "{{\"{}\": [\"{}\", \"{}\"], \"user\": \"ada\"}}",
            header, elements[0], elements[1]
        );
        let pretty_lf = format!(
            "{{\n  \"{}\": [\n    \"{}\",\n    \"{}\"\n  ],\n  \"user\": \"ada\"\n}}",
            header, elements[0], elements[1]
        );
        let pretty_crlf = pretty_lf.replace('\n', "\r\n");
        let depth1 = format!("\"{}\"", compact.replace('"', "\\\""));
        let repr_dumps = format!("'{}'", compact);
        let depth2 = format!("{{'payload': '{}'}}", pretty_lf.replace('\n', "\\n"));
        let repr_single = format!(
            "{{'{}': ['{}', '{}'], 'user': 'ada'}}",
            header, elements[0], elements[1]
        );
        let serializers = [
            compact,
            pretty_lf,
            pretty_crlf,
            depth1,
            repr_dumps,
            depth2,
            repr_single,
        ];
        for text in serializers {
            let want = text
                .replace(elements[0], &masked[0])
                .replace(elements[1], &masked[1]);
            assert_fixed_point(&text, rules, &want);
            for secret in ["SECRETA123", "SECRETB456"] {
                assert!(
                    !want.contains(secret),
                    "{rules:?} leaked {secret} in {text:?}"
                );
            }
        }
    }
}

#[test]
fn repr_wrapped_serialized_header_arrays_preserve_quoted_structural_suffixes() {
    fn repr_single(value: &str) -> String {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('\'');
        for ch in value.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '\'' => out.push_str("\\'"),
                _ => out.push(ch),
            }
        }
        out.push('\'');
        out
    }

    let cases = [
        (
            "set-cookie",
            RuleSet::COOKIE_HEADERS,
            r#"session=\"]SECRETMARK; Path=/"#,
            "***",
        ),
        (
            "x-api-key",
            RuleSet::API_KEY_HEADERS,
            r#"\"]SECRETMARK"#,
            "***",
        ),
        (
            "authorization",
            RuleSet::AUTH_HEADERS,
            r#"Bearer \"]SECRETMARK"#,
            "Bearer ***",
        ),
        (
            "authorization",
            RuleSet::AUTH_HEADERS_EXTENDED,
            r#"Bearer \"]SECRETMARK"#,
            "Bearer ***",
        ),
        (
            "authorization",
            RuleSet::AUTH_HEADERS_STRICT,
            r#"Bearer \"]SECRETMARK"#,
            "Bearer ***",
        ),
    ];
    for (header, rules, element, masked) in cases {
        let compact = format!("{{\"{header}\": [\"{element}\"], \"user\": \"ada\"}}");
        let want_compact = format!("{{\"{header}\": [\"{masked}\"], \"user\": \"ada\"}}");
        let repr_dumps = repr_single(&compact);
        let want_repr_dumps = repr_single(&want_compact);
        let repr_payload = format!("{{'payload': {}}}", repr_single(&compact));
        let want_repr_payload = format!("{{'payload': {}}}", repr_single(&want_compact));
        for (text, want) in [
            (repr_dumps, want_repr_dumps),
            (repr_payload, want_repr_payload),
        ] {
            assert_fixed_point(&text, rules, &want);
            assert!(!want.contains("SECRETMARK"));
        }
    }
    assert_fixed_point(
        r#"{"x-api-key": ["TRAILING\\"], "user": "ada"}"#,
        RuleSet::API_KEY_HEADERS,
        r#"{"x-api-key": ["***"], "user": "ada"}"#,
    );
    for (element, masked) in [
        (
            r#"Bearer SECRETALPHA1234567890\"]SECRETMARK"#,
            r#"Bearer ***"#,
        ),
        (
            r#"msg: Authorization: Bearer SECRETALPHA1234567890\"]SECRETMARK"#,
            r#"msg: Authorization: Bearer ***"#,
        ),
    ] {
        let compact = format!("{{\"authorization\": [\"{element}\"], \"user\": \"ada\"}}");
        let compact_masked = format!("{{\"authorization\": [\"{masked}\"], \"user\": \"ada\"}}");
        for (text, want) in [
            (repr_single(&compact), repr_single(&compact_masked)),
            (
                format!("{{'payload': {}}}", repr_single(&compact)),
                format!("{{'payload': {}}}", repr_single(&compact_masked)),
            ),
        ] {
            assert_fixed_point(&text, RuleSet::AUTH_HEADERS, &want);
            assert!(!want.contains("SECRETMARK"));
        }
    }
}

#[test]
fn depth_one_serialized_prose_arrays_mask_nested_header_elements() {
    fn json_string_content(value: &str) -> String {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                _ => out.push(ch),
            }
        }
        out.push('"');
        out
    }

    let cases = [
        (
            "cookie",
            RuleSet::COOKIE_HEADERS,
            ["a=INNER1234567890", "b=SECOND1234567890"],
            "c=OUTER1234567890",
            ["***", "***"],
            "***",
        ),
        (
            "authorization",
            RuleSet::AUTH_HEADERS,
            [
                "inner: Authorization: Bearer INNER1234567890",
                "Bearer SECOND1234567890",
            ],
            "Bearer OUTER1234567890",
            ["inner: Authorization: Bearer ***", "Bearer ***"],
            "Bearer ***",
        ),
        (
            "authorization",
            RuleSet::AUTH_HEADERS_EXTENDED,
            [
                "inner: Authorization: Bearer INNER1234567890",
                "Bearer SECOND1234567890",
            ],
            "Bearer OUTER1234567890",
            ["inner: Authorization: Bearer ***", "Bearer ***"],
            "Bearer ***",
        ),
    ];
    for (header, rules, inner_elements, outer, masked_inner, masked_outer) in cases {
        let inner = format!(
            "{{\"{header}\": [\"{}\", \"{}\"]}}",
            inner_elements[0], inner_elements[1]
        );
        let compact = format!(
            "{{\"{header}\": [{}, \"{outer}\"], \"user\": \"ada\"}}",
            json_string_content(&format!("msg: {inner}"))
        );
        let masked_inner_json = format!(
            "{{\"{header}\": [\"{}\", \"{}\"]}}",
            masked_inner[0], masked_inner[1]
        );
        let want_compact = format!(
            "{{\"{header}\": [{}, \"{masked_outer}\"], \"user\": \"ada\"}}",
            json_string_content(&format!("msg: {masked_inner_json}"))
        );
        let text = json_string_content(&compact);
        let want = json_string_content(&want_compact);
        assert_fixed_point(&text, rules, &want);
        assert!(want.contains(r#"\"user\": \"ada\""#));
        for secret in ["INNER1234567890", "SECOND1234567890", "OUTER1234567890"] {
            assert!(!want.contains(secret), "{rules:?} leaked {secret}");
        }
    }
}

#[test]
fn deep_serialized_prose_arrays_flatten_many_sibling_records() {
    fn json_string_content(value: &str) -> String {
        let mut out = String::with_capacity(value.len() + 2);
        out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                _ => out.push(ch),
            }
        }
        out.push('"');
        out
    }

    let count = 32usize;
    let mut elements = Vec::with_capacity(count * 2);
    let mut masked_elements = Vec::with_capacity(count * 2);
    for index in 0..count {
        let record = format!(r#"{{"cookie": ["a=SECRET{index:03}"]}}"#);
        let masked_record = r#"{"cookie": ["***"]}"#;
        elements.push(json_string_content(&format!("msg: {record}")));
        masked_elements.push(json_string_content(&format!("msg: {masked_record}")));
        elements.push(format!(r#""c{index}=OUTER{index:03}""#));
        masked_elements.push(r#""***""#.to_owned());
    }
    let outer = format!(r#"{{"cookie": [{}], "user": "ada"}}"#, elements.join(", "));
    let masked_outer = format!(
        r#"{{"cookie": [{}], "user": "ada"}}"#,
        masked_elements.join(", ")
    );
    let text = json_string_content(&json_string_content(&outer));
    let want = json_string_content(&json_string_content(&masked_outer));

    assert_fixed_point(&text, RuleSet::COOKIE_HEADERS, &want);
    assert!(!want.contains("SECRET"));
    assert!(!want.contains("OUTER"));
    assert!(want.contains("user") && want.contains("ada"));

    // A deep parent whose prose child and resolved sibling exercise the
    // deferred post-prose ordering of the deep span stream.
    let nested_cases = [
        (
            "cookie",
            RuleSet::COOKIE_HEADERS,
            "a=CHILD1234567890",
            "b=SECOND1234567890",
            "c=OUTER1234567890",
            "***",
            "***",
            "***",
        ),
        (
            "authorization",
            RuleSet::AUTH_HEADERS,
            "inner: Authorization: Bearer CHILD1234567890",
            "Bearer SECOND1234567890",
            "Bearer OUTER1234567890",
            "inner: Authorization: Bearer ***",
            "Bearer ***",
            "Bearer ***",
        ),
        (
            "authorization",
            RuleSet::AUTH_HEADERS_EXTENDED,
            "inner: Authorization: Bearer CHILD1234567890",
            "Bearer SECOND1234567890",
            "Bearer OUTER1234567890",
            "inner: Authorization: Bearer ***",
            "Bearer ***",
            "Bearer ***",
        ),
    ];
    for (header, rules, child, sibling, outer, masked_child, masked_sibling, masked_outer) in
        nested_cases
    {
        let child_obj = format!(r#"{{"{header}": ["{child}"]}}"#);
        let parent_obj = format!(
            r#"{{"{header}": [{}, "{sibling}"]}}"#,
            json_string_content(&format!("msg: {child_obj}"))
        );
        let root_obj = format!(
            r#"{{"{header}": [{}, "{outer}"], "user": "ada"}}"#,
            json_string_content(&format!("msg: {parent_obj}"))
        );
        let masked_child_obj = format!(r#"{{"{header}": ["{masked_child}"]}}"#);
        let masked_parent_obj = format!(
            r#"{{"{header}": [{}, "{masked_sibling}"]}}"#,
            json_string_content(&format!("msg: {masked_child_obj}"))
        );
        let masked_root_obj = format!(
            r#"{{"{header}": [{}, "{masked_outer}"], "user": "ada"}}"#,
            json_string_content(&format!("msg: {masked_parent_obj}"))
        );
        let nested_text = json_string_content(&json_string_content(&root_obj));
        let nested_want = json_string_content(&json_string_content(&masked_root_obj));
        assert_fixed_point(&nested_text, rules, &nested_want);
        for secret in ["CHILD1234567890", "SECOND1234567890", "OUTER1234567890"] {
            assert!(!nested_want.contains(secret), "{rules:?} leaked {secret}");
        }
        assert!(nested_want.contains("ada"));
    }
}

#[test]
fn serialized_header_array_strict_frames_and_cookie_containers_stay_consistent() {
    let text = r#"{"authorization": ["Bearer SECRETA123", "Custom SECRETB456"], "set-cookie": ["session=SECRETC789; Path=/"]}"#;
    let anchors = all_anchors();
    let mut strict_frames = StrictFrameBuf::new();
    let mut candidate_frames = Vec::new();
    let strict_edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
        text,
        &mut strict_frames,
        &mut candidate_frames,
        anchors,
    );
    assert!(!strict_edits.is_empty());
    assert!(
        strict_frames
            .as_slice()
            .windows(2)
            .all(|pair| pair[0].1 <= pair[1].0)
    );
    assert!(
        candidate_frames
            .windows(2)
            .all(|pair| pair[0].1 <= pair[1].0)
    );
    assert_eq!(strict_frames.as_slice().len(), candidate_frames.len());

    let mut empty_strict_frames = StrictFrameBuf::new();
    let mut empty_candidates = Vec::new();
    let empty_edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
        r#"{"authorization": ["***"]}"#,
        &mut empty_strict_frames,
        &mut empty_candidates,
        anchors,
    );
    assert!(empty_edits.is_empty());
    assert!(!empty_strict_frames.as_slice().is_empty());
    assert!(empty_candidates.is_empty());

    for cookie_text in [
        r#"{"set-cookie": ["session=SECRETC789; Path=/"], "cookie": "a=1"}"#,
        r#"Cookie: "theme=dark", status=500"#,
        r#"{"cookie": ["analytics", "functional"]}"#,
    ] {
        let mut containers = Vec::new();
        let edits = mask_cookie_headers_edits_into(cookie_text, Some(&mut containers));
        assert!(
            edits.windows(2).all(|pair| pair[0].1 <= pair[1].0),
            "edits sorted/disjoint for {cookie_text:?}"
        );
        assert!(
            containers.windows(2).all(|pair| pair[0].1 <= pair[1].0),
            "containers sorted/disjoint for {cookie_text:?}"
        );
        assert!(
            containers.iter().all(|span| edits.contains(span)),
            "containers must be an exact subset of edits for {cookie_text:?}: {containers:?} vs {edits:?}"
        );
    }
}

#[test]
fn malformed_escaped_quoted_strict_lists_fail_closed_and_keep_json_siblings() {
    for (text, want) in [
        (
            r#"Authorization: CustomScheme public-a,\"SECRETM7RK00, "OTHER""#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme public-a,\\"SECRETM7RK00, "OTHER""#,
            "Authorization: ***",
        ),
        (
            r#"{"hdr": "Authorization: CustomScheme \"unclosed", "next": "safe"}"#,
            r#"{"hdr": "Authorization: ***", "next": "safe"}"#,
        ),
        (
            r#"{"authorization": ["A", "user": "ada"}"#,
            r#"{"authorization": ["***", "user": "ada"}"#,
        ),
        (
            r#"{"authorization": ["A",}"#,
            r#"{"authorization": ["***",}"#,
        ),
    ] {
        assert_fixed_point(text, RuleSet::AUTH_HEADERS_STRICT, want);
    }
}

#[test]
fn malformed_nested_object_containers_fail_closed() {
    for (text, rules, want) in [
        (
            r#"{"x-api-key": [{"token": "SECRETALPHA" "SECRETBETA"}]}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": [{"token": "***" "***"}]}"#,
        ),
        (
            r#"{"x-api-key": [{"token" "SECRETALPHA"}]}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": [{"***" "***"}]}"#,
        ),
        (
            r#"{"x-api-key": [{SECRETALPHA}]}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": [{***}]}"#,
        ),
        (
            r#"{"x-api-key": [{"token": "SECRETALPHA"} "SECRETBETA"]}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": [{"token": "***"} ***]}"#,
        ),
        (
            r#"{"x-api-key": [{"token": "SECRETALPHA", "user": "ada"}]}"#,
            RuleSet::API_KEY_HEADERS,
            r#"{"x-api-key": [{"token": "***", "user": "***"}]}"#,
        ),
        (
            r#"{"authorization": [{"token": "SECRETALPHA" "SECRETBETA"}]}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"authorization": [{"token": "***" "***"}]}"#,
        ),
    ] {
        assert_fixed_point(text, rules, want);
        assert!(!want.contains("SECRETALPHA"));
        assert!(!want.contains("SECRETBETA"));
    }
}

#[test]
fn conninfo_preserves_serialized_json_repr_records_and_siblings() {
    for (text, want) in [
        (
            "{\n  \"msg\": \"password=SECRETMARK42\",\n  \"user\": \"ada\"\n}",
            "{\n  \"msg\": \"password=***\",\n  \"user\": \"ada\"\n}",
        ),
        (
            "{\r\n  \"msg\": \"password=SECRETMARK42\",\r\n  \"user\": \"ada\"\r\n}",
            "{\r\n  \"msg\": \"password=***\",\r\n  \"user\": \"ada\"\r\n}",
        ),
        (
            "{\n  \"msg\": \"password=SECRETMARK42\", \"user\": \"ada\"\n}",
            "{\n  \"msg\": \"password=***\", \"user\": \"ada\"\n}",
        ),
        (
            "{\n  \"msg\": \"password=SECRETMARK42\", \"user\": {\"token\": \"ok\"}\n}",
            "{\n  \"msg\": \"password=***\", \"user\": {\"token\": \"ok\"}\n}",
        ),
        (
            "{\n  \"items\": [\n    \"safe\", \"password=SECRETMARK42\", \"safe2\"\n  ]\n}",
            "{\n  \"items\": [\n    \"safe\", \"password=***\", \"safe2\"\n  ]\n}",
        ),
        (
            "{\n  \"outer\": {\n    \"msg\": \"password=SECRETMARK42\"}, \"user\": \"ada\"\n}",
            "{\n  \"outer\": {\n    \"msg\": \"password=***\"}, \"user\": \"ada\"\n}",
        ),
        (
            "{\n  \"items\": [\n    \"password=SECRETMARK42\"], \"user\": \"ada\"\n}",
            "{\n  \"items\": [\n    \"password=***\"], \"user\": \"ada\"\n}",
        ),
        (
            "{\n  \"msg\": \"password=SECRETMARK42\"} tail",
            "{\n  \"msg\": \"password=***\"} tail",
        ),
        (
            "{\n  \"msg\": \"password=SECRETMARK42\"} \" extra\"",
            "{\n  \"msg\": \"password=***\"} \" extra\"",
        ),
        (
            "{\n  \"outer\": {\n    \"msg\": \"password=SECRETMARK42\"}, \"token\": \"SECRETMARK42\"\n}",
            "{\n  \"outer\": {\n    \"msg\": \"password=***\n}",
        ),
        (
            "{\n  \"outer\": {\n    \"msg\": \"password=SECRETMARK42\"} \"token\": \"SECRETMARK42\"\n}",
            "{\n  \"outer\": {\n    \"msg\": \"password=***\n}",
        ),
        (
            "{\n  \"msg\": \"password=SECRETMARK42\", \"token\": \"SECRETMARK42\"\n}",
            "{\n  \"msg\": \"password=***\n}",
        ),
        (
            r#"{"msg": "password=SECRETMARK42"} " extra""#,
            r#"{"msg": "password=***"} " extra""#,
        ),
        (
            r#"{"msg": "password=SECRETMARK42", "user": "ada"} tail"#,
            r#"{"msg": "password=***", "user": "ada"} tail"#,
        ),
        (
            r#"'{"msg": "password=SECRETMARK42", "user": "ada"}'"#,
            r#"'{"msg": "password=***", "user": "ada"}'"#,
        ),
        (
            r#"'["password=SECRETMARK42", "ada"]'"#,
            r#"'["password=***", "ada"]'"#,
        ),
        (r#"'"password=SECRETMARK42"'"#, r#"'"password=***"'"#),
    ] {
        assert!(!want.contains("SECRETMARK42"));
        assert_fixed_point(text, RuleSet::DEFAULT, want);
    }
}

#[test]
fn conninfo_absent_value_resume_masks_nested_credentials() {
    for (text, want) in [
        (r#""password="password=S"#, r#""password="password=***"#),
        (r#""pwd="password=S"#, r#""pwd="password=***"#),
        (
            r#"{"url":"https://x?password="password=S"","ok":1}"#,
            r#"{"url":"https://x?password="password=***"#,
        ),
        (r#"\"password="foo\"bar""#, r#"\"password=***"#),
    ] {
        assert!(!want.contains("=S"));
        assert_fixed_point(text, RuleSet::DEFAULT, want);
    }
}
