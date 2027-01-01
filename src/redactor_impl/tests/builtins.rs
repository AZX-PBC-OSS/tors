use super::*;

// --- builtin + staged pipeline -----------------------------------------

fn fold_secret(names: &[&str]) -> SecretRules {
    names.iter().fold(SecretRules::EMPTY, |acc, name| {
        acc | SecretRules::from_name(name).expect("secret name parses")
    })
}

fn fold_pii(names: &[&str]) -> PiiRules {
    let mut acc = PiiRules {
        email: false,
        phone: false,
        keys: false,
        key_families: 0,
        structured: pii_impl::StructuredRules::NONE,
    };
    for name in names {
        let one = pii_impl::rules_from_name(name).expect("pii name parses");
        acc.email |= one.email;
        acc.phone |= one.phone;
        acc.keys |= one.keys;
        acc.key_families |= one.key_families;
        for sr in pii_impl::StructuredRule::ALL {
            if one.structured.contains(sr) {
                acc.structured = acc.structured.with(sr);
            }
        }
    }
    acc
}

#[test]
fn every_builtin_preset_parses_to_its_exported_selection() {
    let fold_log = |names: &[&str]| {
        names.iter().fold(RuleSet::EMPTY, |acc, name| {
            acc | RuleSet::from_rule(LogRule::from_name(name).expect("log name parses"))
        })
    };

    assert_eq!(
        BuiltinRule::parse("log:default"),
        Some(BuiltinRule::LogPreset(fold_log(
            &crate::scrub_impl::LOG_RULES_DEFAULT_NAMES
        )))
    );
    assert_eq!(
        BuiltinRule::parse("log:all"),
        Some(BuiltinRule::LogPreset(fold_log(
            crate::scrub_impl::LOG_RULES_ALL_NAMES
        )))
    );
    assert_eq!(
        BuiltinRule::parse("secret:default"),
        Some(BuiltinRule::Secret(fold_secret(
            &crate::secret_impl::SECRET_RULES_DEFAULT_NAMES
        )))
    );
    assert_eq!(
        BuiltinRule::parse("secret:all"),
        Some(BuiltinRule::Secret(fold_secret(
            &crate::secret_impl::SECRET_RULE_NAMES
        )))
    );
    assert_eq!(
        BuiltinRule::parse("pii:default"),
        Some(BuiltinRule::Pii(fold_pii(
            &pii_impl::PII_RULES_DEFAULT_NAMES
        )))
    );
    assert_eq!(
        BuiltinRule::parse("pii:structured"),
        Some(BuiltinRule::Pii(fold_pii(
            &pii_impl::PII_RULES_STRUCTURED_NAMES
        )))
    );
    assert_eq!(
        BuiltinRule::parse("pii:all"),
        Some(BuiltinRule::Pii(fold_pii(&pii_impl::PII_RULES_ALL_NAMES)))
    );
    assert_eq!(BuiltinRule::PRESET_SPECS.len(), 7);

    // Pin the exact closed set across the namespace × preset cross-product:
    // any parser arm omitted from `PRESET_SPECS` (or vice versa) fails here.
    for ns in ["log", "secret", "pii"] {
        for suffix in [
            "default",
            "structured",
            "all",
            "none",
            "basic",
            "extended",
            "rules",
        ] {
            let spec = format!("{ns}:{suffix}");
            assert_eq!(
                BuiltinRule::parse(&spec).is_some(),
                BuiltinRule::PRESET_SPECS.contains(&spec.as_str()),
                "preset bijection mismatch for {spec}"
            );
        }
    }
    // No rule name collides with a preset name, so the rule-first parse
    // cannot shadow a preset.
    for name in ["default", "structured", "all"] {
        assert_eq!(LogRule::from_name(name), None, "{name}");
        assert_eq!(SecretRules::from_name(name), None, "{name}");
        assert_eq!(pii_impl::rules_from_name(name), None, "{name}");
    }
    // Bare names and empty suffixes stay refused fail-closed.
    for alias in ["default", "all", "structured", "log:", "secret:", "pii:"] {
        assert_eq!(BuiltinRule::parse(alias), None, "{alias}");
    }
}

#[test]
fn secret_and_pii_presets_match_exported_constant_selections_on_multi_rule_fixtures() {
    // Hits both default secret rules (AWS key, GitHub PAT) and opt-in rules
    // (`hex_secret_40`, `pem_key_truncated`).
    let secret_fixture = "aws=AKIAABCDEFGHIJKLMNOP \
                          gh=ghp_0123456789abcdef0123456789abcdef0123 \
                          commit 0123456789abcdef0123456789abcdef01234567 \
                          -----BEGIN PRIVATE KEY-----\nabc";
    for (spec, names) in [
        (
            "secret:default",
            crate::secret_impl::SECRET_RULES_DEFAULT_NAMES.as_slice(),
        ),
        (
            "secret:all",
            crate::secret_impl::SECRET_RULE_NAMES.as_slice(),
        ),
    ] {
        let redactor = compile(vec![rule(
            "secrets",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(spec).expect("known preset"),
            },
        )]);
        let got: Vec<(usize, usize)> = redactor
            .find_spans(secret_fixture, false)
            .expect("runs")
            .into_iter()
            .map(|span| (span.start, span.end))
            .collect();
        let want: Vec<(usize, usize)> =
            crate::secret_impl::scan_secrets(secret_fixture, fold_secret(names))
                .into_iter()
                .map(|span| (span.start, span.end))
                .collect();
        assert!(!got.is_empty(), "{spec}");
        assert_eq!(got, want, "{spec}");
    }

    // Hits every PII default rule (email, phone, api_keys) and every
    // structured rule (iban, credit_card, us_ssn, ipv4).
    let pii_fixture = "mail a@b.co call 415-555-2671 key AKIAABCDEFGHIJKLMNOP \
                       iban DE89370400440532013000 card 4111111111111111 \
                       ssn 123-45-6789 ip 192.168.0.1";
    for (spec, names) in [
        ("pii:default", pii_impl::PII_RULES_DEFAULT_NAMES.as_slice()),
        (
            "pii:structured",
            pii_impl::PII_RULES_STRUCTURED_NAMES.as_slice(),
        ),
        ("pii:all", pii_impl::PII_RULES_ALL_NAMES.as_slice()),
    ] {
        let redactor = compile(vec![rule(
            "pii",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(spec).expect("known preset"),
            },
        )]);
        let got: Vec<(usize, usize)> = redactor
            .find_spans(pii_fixture, false)
            .expect("runs")
            .into_iter()
            .map(|span| (span.start, span.end))
            .collect();
        let want: Vec<(usize, usize)> =
            pii_impl::scrub_pii_report(pii_fixture, fold_pii(names), REDACTOR_DEFAULT_SALT)
                .spans
                .into_iter()
                .map(|span| (span.start, span.end))
                .collect();
        assert!(!got.is_empty(), "{spec}");
        assert_eq!(got, want, "{spec}");
    }
}

#[test]
fn pii_builtin_matches_report_when_structured_candidate_follows_email() {
    let specs = || {
        vec![rule(
            "pii",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Pii(PiiRules::ALL),
            },
        )]
    };
    // Final digest hex classes flip between the default salt and
    // `custom-salt` for these addresses: `user5@example.com` ends in a
    // letter (`b`) by default and a digit (`3`) with `custom-salt`;
    // `user0@example.com` is the reverse (`7` vs `c`). `a@b.co` ends in a
    // digit under both salts and is the digit-ending control.
    for (salt, salt_opt) in [
        (REDACTOR_DEFAULT_SALT, None),
        ("custom-salt", Some("custom-salt".to_owned())),
    ] {
        let redactor =
            CompiledRedactor::compile(specs(), salt_opt, None).expect("the redactor compiles");
        for (text, fires_default, fires_custom) in [
            ("user5@example.com123-45-6789", true, false),
            ("user5@example.com192.168.0.1", true, false),
            ("user0@example.com123-45-6789", false, true),
            ("user0@example.com192.168.0.1", false, true),
            ("a@b.co123-45-6789", false, false),
            ("a@b.co192.168.0.1", false, false),
        ] {
            let got: Vec<(usize, usize)> = redactor
                .find_spans(text, false)
                .expect("the scan runs")
                .into_iter()
                .map(|span| (span.start, span.end))
                .collect();
            let want: Vec<(usize, usize)> = pii_impl::scrub_pii_report(text, PiiRules::ALL, salt)
                .spans
                .into_iter()
                .map(|span| (span.start, span.end))
                .collect();
            assert_eq!(got, want, "{text:?} with salt {salt:?}");
            let structured_fires = if salt == REDACTOR_DEFAULT_SALT {
                fires_default
            } else {
                fires_custom
            };
            let structured_start = text.len() - 11;
            let expected: Vec<(usize, usize)> = if structured_fires {
                vec![(0, structured_start), (structured_start, text.len())]
            } else {
                vec![(0, structured_start)]
            };
            assert_eq!(got, expected, "{text:?} with salt {salt:?}");
        }
    }
}

#[test]
fn pii_builtin_matches_report_when_key_digest_feeds_email_local_part() {
    // With `custom-salt`, the real key digest makes the email token's
    // digest end in `d` (letter), while the old placeholder path produced
    // a digest ending in `4` (digit). The following SSN/IPv4 then fires
    // only in the report path unless the keys token carried its real
    // digest into the email local part.
    let redactor = CompiledRedactor::compile(
        vec![rule(
            "pii",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Pii(PiiRules::ALL),
            },
        )],
        Some("custom-salt".to_owned()),
        None,
    )
    .expect("the redactor compiles");
    for text in [
        "AKIAABCDEFGHIJKLMNOP@example.com123-45-6789",
        "AKIAABCDEFGHIJKLMNOP@example.com192.168.0.1",
    ] {
        let got: Vec<(usize, usize)> = redactor
            .find_spans(text, false)
            .expect("the scan runs")
            .into_iter()
            .map(|span| (span.start, span.end))
            .collect();
        let want: Vec<(usize, usize)> =
            pii_impl::scrub_pii_report(text, PiiRules::ALL, "custom-salt")
                .spans
                .into_iter()
                .map(|span| (span.start, span.end))
                .collect();
        assert_eq!(got, want, "{text:?}");
        let structured_start = text.len() - 11;
        assert_eq!(
            got,
            vec![(0, 20), (20, 32), (structured_start, text.len())],
            "{text:?}"
        );
    }
}

#[test]
fn builtin_presets_redact_their_whole_family_as_one_rule() {
    let cases = [
        (
            "log:default",
            "https://u:pw@h?token=x",
            "https://u:***@h?token=***",
        ),
        ("log:all", "Bearer status-secret", "Bearer ***"),
        ("secret:default", "key AKIAABCDEFGHIJKLMNOP", "key ***"),
        (
            "secret:all",
            "commit 0123456789abcdef0123456789abcdef01234567",
            "commit ***",
        ),
        ("pii:default", "mail a@b.co now", "mail *** now"),
        ("pii:structured", "card 4111111111111111", "card ***"),
        (
            "pii:all",
            "mail a@b.co card 4111111111111111",
            "mail *** card ***",
        ),
    ];
    for (spec, text, expected) in cases {
        let mut built = rule(
            "family",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(spec).expect("a known preset"),
            },
        );
        built.label = Some("family label".to_owned());
        let redactor = compile(vec![built]);
        // A preset is ONE rule against MAX_RULES, with the caller's
        // identity on every match.
        assert_eq!(redactor.len(), 1, "{spec}");
        let report = redactor.scrub_report(text).expect("scan runs");
        assert_eq!(report.text, expected, "{spec}");
        // Every match attributes to the one caller-named rule.
        assert_eq!(report.counts.len(), 1, "{spec}");
        assert_eq!(report.counts[0].1, report.spans.len(), "{spec}");
        assert!(
            report
                .spans
                .iter()
                .all(|span| span.rule == "family" && span.label == "family label"),
            "{spec}: {:?}",
            report.spans
        );
    }
}

#[test]
fn pii_builtin_presets_have_the_exported_membership() {
    let redactors = [
        (
            "pii:default",
            compile(vec![rule(
                "pii",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Pii(PiiRules::BOTH),
                },
            )]),
        ),
        (
            "pii:structured",
            compile(vec![rule(
                "pii",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Pii(PiiRules::STRUCTURED),
                },
            )]),
        ),
        (
            "pii:all",
            compile(vec![rule(
                "pii",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Pii(PiiRules::ALL),
                },
            )]),
        ),
    ];
    for (text, default, structured, all) in [
        ("mail a@b.co", true, false, true),
        ("call 415-555-2671", true, false, true),
        ("key AKIAABCDEFGHIJKLMNOP", true, false, true),
        ("card 4111111111111111", false, true, true),
        ("ssn 123-45-6789", false, true, true),
        ("iban DE89370400440532013000", false, true, true),
        ("ip 192.168.0.1", false, true, true),
    ] {
        for ((spec, redactor), expected) in redactors.iter().zip([default, structured, all]) {
            assert_eq!(
                redactor.contains(text).expect("scan runs"),
                expected,
                "{spec} selected the wrong PII family on {text:?}"
            );
        }
    }
}

#[test]
fn a_builtin_preset_honours_the_shared_allowlists() {
    let mut exempting = rule(
        "bearer",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("log:all").expect("a known preset"),
        },
    );
    exempting.allow_prefixes = vec!["public-".to_owned()];
    let redactor = compile(vec![exempting]);
    assert_eq!(
        scrub(
            &redactor,
            "Bearer public-token-1234567890 Bearer secret-token-1234567890"
        ),
        "Bearer public-token-1234567890 Bearer ***"
    );
    let mut exact = rule(
        "bearer",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("log:all").expect("a known preset"),
        },
    );
    exact.allow_exact = vec!["TRUSTED-token-1234567890".to_owned()];
    exact.allow_case_insensitive = true;
    let redactor = compile(vec![exact]);
    assert_eq!(
        scrub(&redactor, "Bearer trusted-token-1234567890"),
        "Bearer trusted-token-1234567890"
    );
}

#[test]
fn a_prefix_exempt_strict_auth_list_still_masks_a_later_credential() {
    // The compiled redactor's own allowlist path: an exempt leading element
    // must not hide a later credential in a bare comma-OWS list, while a
    // quoted value and an `#auth-param` list stay one candidate.
    let redactor = |builtin: &str, exact: &[&str], prefixes: &[&str]| {
        let mut spec = rule(
            "auth",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(builtin).expect("a known builtin"),
            },
        );
        spec.allow_exact = exact.iter().map(|entry| (*entry).to_owned()).collect();
        spec.allow_prefixes = prefixes.iter().map(|entry| (*entry).to_owned()).collect();
        compile(vec![spec])
    };
    for builtin in ["log:auth_headers_strict", "log:all"] {
        for (text, prefixes, want, want_span) in [
            (
                "Authorization: CustomScheme public-a, secret-b",
                &["CustomScheme public-"][..],
                "Authorization: CustomScheme public-a, ***",
                (38, 46),
            ),
            (
                "Authorization: CustomScheme public-a, token=secret",
                &["CustomScheme public-"][..],
                "Authorization: CustomScheme public-a, ***",
                (38, 50),
            ),
            (
                "Authorization: public-a, secret-b",
                &["public-"][..],
                "Authorization: public-a, ***",
                (25, 33),
            ),
        ] {
            let redactor = redactor(builtin, &[], prefixes);
            assert_eq!(scrub(&redactor, text), want, "{builtin}: {text:?}");
            let spans: Vec<(usize, usize)> = redactor
                .find_spans(text, true)
                .expect("runs")
                .into_iter()
                .map(|span| (span.start, span.end))
                .collect();
            assert_eq!(spans, vec![want_span], "{builtin}: {text:?}");
            // The exemption survives, so the masked value is a fixed point.
            assert_eq!(scrub(&redactor, want), want, "{builtin}: {text:?}");
            assert!(!redactor.contains(want).expect("runs"), "{builtin}");
        }
        // A comma inside a quoted value never splits, so the whole value
        // masks even under a prefix entry.
        assert_eq!(
            scrub(
                &redactor(builtin, &[], &["CustomScheme public-"]),
                "Authorization: CustomScheme \"public-a, secret-b\""
            ),
            "Authorization: ***",
            "{builtin}"
        );
        // A `#auth-param` list and a whole-credential exemption are atomic
        // however the exemption is spelled.
        for (text, exact, prefixes) in [
            (
                "Authorization: CustomScheme public-a=1, secret-b=2",
                &[][..],
                &["CustomScheme public-"][..],
            ),
            (
                "Authorization: CustomScheme public-a, secret-b",
                &["CustomScheme public-a, secret-b"][..],
                &[][..],
            ),
            (
                "Authorization: CustomScheme public-a, secret-b",
                &["CustomScheme public-a, secret-b"][..],
                &["CustomScheme public-"][..],
            ),
        ] {
            let redactor = redactor(builtin, exact, prefixes);
            let want = if builtin == "log:all" {
                "Authorization: CustomScheme ***"
            } else {
                text
            };
            assert_eq!(scrub(&redactor, text), want, "{builtin}: {text:?}");
            assert_eq!(
                !redactor.contains(text).expect("runs"),
                want == text,
                "{builtin}"
            );
        }
    }
}

#[test]
fn compiled_unknown_scheme_allowlist_subjects_are_credential_only_and_atomic() {
    let redactor = |builtin: &str, exact: &[&str], prefixes: &[&str]| {
        let mut spec = rule(
            "auth",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(builtin).expect("a known builtin"),
            },
        );
        spec.allow_exact = exact.iter().map(|entry| (*entry).to_owned()).collect();
        spec.allow_prefixes = prefixes.iter().map(|entry| (*entry).to_owned()).collect();
        compile(vec![spec])
    };
    for builtin in ["log:auth_headers", "log:auth_headers_extended"] {
        let exact = redactor(builtin, &["tok123"], &[]);
        assert_eq!(
            scrub(&exact, "Authorization: CustomScheme tok123"),
            "Authorization: CustomScheme tok123",
            "{builtin}"
        );
        assert!(
            !exact
                .contains("Authorization: CustomScheme tok123")
                .expect("runs")
        );
        let scheme_subject = redactor(builtin, &["CustomScheme tok123"], &[]);
        assert_eq!(
            scrub(&scheme_subject, "Authorization: CustomScheme tok123"),
            "Authorization: CustomScheme ***",
            "{builtin}"
        );
        let atomic = redactor(builtin, &["public-a, secret-b"], &[]);
        assert_eq!(
            scrub(&atomic, "Authorization: CustomScheme public-a, secret-b"),
            "Authorization: CustomScheme public-a, secret-b",
            "{builtin}"
        );
        let plain = redactor(builtin, &[], &[]);
        let text = "Authorization: CustomScheme tok123";
        let start = text.find("tok123").expect("credential offset");
        let spans: Vec<(usize, usize)> = plain
            .find_spans(text, true)
            .expect("runs")
            .into_iter()
            .map(|span| (span.start, span.end))
            .collect();
        assert_eq!(spans, vec![(start, start + "tok123".len())], "{builtin}");

        let ambiguous = "Authorization: AbcdefGhijKlmnop token=SECRETALPHA";
        let value_start = ambiguous.find("AbcdefGhijKlmnop").expect("scheme offset");
        let whole_exact = redactor(builtin, &["AbcdefGhijKlmnop token=SECRETALPHA"], &[]);
        assert_eq!(scrub(&whole_exact, ambiguous), ambiguous, "{builtin}");
        assert!(
            whole_exact
                .find_spans(ambiguous, true)
                .expect("runs")
                .is_empty(),
            "{builtin}"
        );
        let prefix_exact = redactor(builtin, &[], &["AbcdefGhijKlmnop"]);
        assert_eq!(scrub(&prefix_exact, ambiguous), ambiguous, "{builtin}");
        let suffix_exact = redactor(builtin, &["token=SECRETALPHA"], &[]);
        assert_eq!(
            scrub(&suffix_exact, ambiguous),
            "Authorization: ***",
            "{builtin}"
        );
        let ambiguous_spans: Vec<(usize, usize)> = suffix_exact
            .find_spans(ambiguous, true)
            .expect("runs")
            .into_iter()
            .map(|span| (span.start, span.end))
            .collect();
        assert_eq!(
            ambiguous_spans,
            vec![(value_start, ambiguous.len())],
            "{builtin}"
        );
        assert_eq!(
            scrub(&plain, "Authorization: AbcdefGhijKlmnop ***"),
            "Authorization: *** ***",
            "{builtin}"
        );
    }
}

#[test]
fn compiled_unknown_scheme_strict_subsumes_companion_and_falls_back_when_exempt() {
    let mut strict = rule(
        "strict",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("log:auth_headers_strict").expect("known builtin"),
        },
    );
    strict.allow_exact = vec!["SSWS tok123".to_owned()];
    let redactor = compile(vec![
        strict,
        rule(
            "legacy",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:auth_headers").expect("known builtin"),
            },
        ),
    ]);
    assert_eq!(
        scrub(&redactor, "Authorization: SSWS tok123"),
        "Authorization: SSWS ***"
    );
    let strict_only = compile(vec![rule(
        "strict",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("log:auth_headers_strict").expect("known builtin"),
        },
    )]);
    assert_eq!(
        scrub(&strict_only, "Authorization: SSWS tok123"),
        "Authorization: ***"
    );
}

#[test]
fn the_secret_preset_redacts_the_guarded_gateway_bands_and_spares_slugs() {
    // The compiled-redactor surface rides the same `scan_secrets` table:
    // the new `w-`/`wa-` bands redact whole, while the guard's slug
    // negatives stay visible.
    let redactor = compile(vec![rule(
        "secrets",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("secret:all").expect("a known preset"),
        },
    )]);
    for head in ["w-", "wa-"] {
        let token = format!("{head}{}", "aA1z".repeat(8));
        assert_eq!(scrub(&redactor, &token), "***", "{head}");
    }
    for slug in [
        "wa-north-west-energy-rfp-2026-annual",
        "wa-WashingtonStateDeptOfEcologyWaAb",
        "w-0123456789abcdef0123456789abcdef",
    ] {
        assert_eq!(scrub(&redactor, slug), slug, "{slug}");
    }
}

#[test]
fn a_builtin_preset_refuses_a_validator_and_mask_capture() {
    let mut validated = rule(
        "family",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("secret:all").expect("a known preset"),
        },
    );
    validated.validator = Some(Validator::HasDigit);
    let error = CompiledRedactor::compile(vec![validated], None, None)
        .err()
        .expect("a validator on a builtin is refused");
    assert!(error.message().contains("validator"), "{}", error.message());

    let mut masked = rule(
        "family",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("log:all").expect("a known preset"),
        },
    );
    masked.replace = Some(Replace::MaskCapture("***".to_owned()));
    let error = CompiledRedactor::compile(vec![masked], None, None)
        .err()
        .expect("mask_capture on a builtin is refused");
    assert!(
        error.message().contains("mask_capture"),
        "{}",
        error.message()
    );
}

#[test]
fn a_builtin_preset_counts_once_against_the_rule_budget() {
    let presets = |count: usize| {
        (0..count)
            .map(|index| {
                rule(
                    &format!("r{index}"),
                    RuleSpecKind::Builtin {
                        builtin: BuiltinRule::LogPreset(RuleSet::ALL),
                    },
                )
            })
            .collect::<Vec<_>>()
    };
    let redactor = compile(presets(MAX_RULES));
    assert_eq!(redactor.len(), MAX_RULES);
    let error = CompiledRedactor::compile(presets(MAX_RULES + 1), None, None)
        .err()
        .expect("one rule over the budget");
    assert!(
        error.message().contains("too many rules"),
        "{}",
        error.message()
    );
}

#[test]
fn a_log_preset_scans_once_where_the_chain_iterates() {
    // A preset scans the stage input once, so the userinfo mask and the
    // escaped-newline DETAIL deletion are two adjacent spans and each
    // gets its own replacement. `scrub_log_text` masks the userinfo
    // first and its next round deletes the whole remainder, answering
    // one `***`. `docs/api.md` and `docs/wasm.md` document the
    // divergence; this pins it.
    let redactor = compile(vec![rule(
        "family",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::LogPreset(RuleSet::ALL),
        },
    )]);
    let divergent = "https://u:p@h\\nDETAIL:secret";
    assert_eq!(scrub(&redactor, divergent), "https://******");
    assert_eq!(
        crate::scrub_impl::scrub_log_text(divergent, RuleSet::ALL),
        "https://***"
    );
}

#[test]
fn log_presets_match_their_expanded_builtin_rules() {
    let cases = [
        "postgres://u:pw@h/db?password=p1&access_token=t2",
        "Authorization: Bearer https://'@h",
        "Proxy-Authorization: Basic dXNlcjpwYXNz",
        "Authorization: Digest username=\"u\", response=\"abc123\"",
        "curl -H 'Cookie: sid=abc; theme=dark' -H 'Bearer status-secret'",
        "https://token@host/?X-Amz-Signature=abcdef&password=p1",
        "key=abc host=h password=p2 AKIAABCDEFGHIJKLMNOP",
        "E('msg\\nDETAIL: secret') https://u:p@ss\\nDETAIL:x@h",
        "Bearer eyJabcdefghij.eyJabcdefghij.abcdefghij",
        "-----BEGIN PRIVATE KEY-----\nabc",
        "Authorization: Bearer x-api-key: secret123",
        "Authorization: Bearer Cookie: sid=secret123",
        "Authorization: Bearer x-api-key:secret123",
        "Authorization: Bearer Cookie:sid=secret123",
        "Authorization: DPoP x-api-key: secret123",
        "Authorization: proxy_authorization : secret123",
        "Authorization: Bearer ***Cookie: sid=secret123",
        "Authorization: Bearer tok/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
    ];
    for (preset, names) in [
        (
            "log:default",
            &crate::scrub_impl::LOG_RULES_DEFAULT_NAMES[..],
        ),
        ("log:all", crate::scrub_impl::LOG_RULES_ALL_NAMES),
    ] {
        let family = compile(vec![rule(
            "family",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(preset).expect("a known preset"),
            },
        )]);
        let expanded = compile(
            names
                .iter()
                .map(|name| {
                    rule(
                        name,
                        RuleSpecKind::Builtin {
                            builtin: BuiltinRule::Log(
                                LogRule::from_name(name).expect("a known log rule"),
                            ),
                        },
                    )
                })
                .collect(),
        );
        for text in cases {
            assert_eq!(
                scrub(&family, text),
                scrub(&expanded, text),
                "{preset} disagreed with its individual rules on {text:?}"
            );
        }
    }
}

#[test]
fn compiled_redactor_preserves_active_owner_anchors_across_compositions() {
    let all = compile(vec![builtin_rule("all", "log:all")]);
    for (text, want) in [
        (
            "Authorization: Bearer x-api-key: secret123",
            "Authorization: Bearer x-api-key: ***",
        ),
        (
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
        ),
        (
            "Authorization: DPoP access_token: secret123",
            "Authorization: DPoP access_token: ***",
        ),
        (
            "Authorization: proxy_authorization : secret123",
            "Authorization: proxy_authorization : ***",
        ),
    ] {
        assert_eq!(scrub(&all, text), want, "log:all on {text:?}");
    }
    let default = compile(vec![builtin_rule("default", "log:default")]);
    for (text, want) in [
        (
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
        ),
        (
            "Authorization: Bearer access_token : secret123",
            "Authorization: Bearer access_token : ***",
        ),
        (
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer ***",
        ),
    ] {
        assert_eq!(scrub(&default, text), want, "log:default on {text:?}");
    }
    let compositions: Vec<(Vec<RuleSpec>, &str, &str)> = vec![
        (
            vec![
                builtin_rule("auth", "log:auth_headers"),
                builtin_rule("cookie", "log:cookie_headers"),
            ],
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
        ),
        (
            vec![
                builtin_rule("auth", "log:auth_headers"),
                builtin_rule("oauth", "log:oauth_tokens"),
            ],
            "Authorization: Bearer access_token=secret123",
            "Authorization: Bearer access_token=***",
        ),
        (
            vec![
                builtin_rule("auth", "log:auth_headers"),
                builtin_rule("keys", "log:api_key_headers"),
            ],
            "Authorization: Bearer x-api-key: secret123",
            "Authorization: Bearer x-api-key: ***",
        ),
        (
            vec![
                builtin_rule("ext", "log:auth_headers_extended"),
                builtin_rule("cookie", "log:cookie_headers"),
            ],
            "Authorization: DPoP Cookie: sid=secret123",
            "Authorization: DPoP Cookie: ***",
        ),
        (
            vec![
                builtin_rule("ext", "log:auth_headers_extended"),
                builtin_rule("keys", "log:api_key_headers"),
            ],
            "Authorization: DPoP x-api-key: secret123",
            "Authorization: DPoP x-api-key: ***",
        ),
        (
            vec![
                builtin_rule("ext", "log:auth_headers_extended"),
                builtin_rule("oauth", "log:oauth_tokens"),
            ],
            "Authorization: DPoP access_token: secret123",
            "Authorization: DPoP access_token: ***",
        ),
        (
            vec![
                RuleSpec {
                    stage: 0,
                    ..builtin_rule("auth", "log:auth_headers")
                },
                RuleSpec {
                    stage: 1,
                    ..builtin_rule("cookie", "log:cookie_headers")
                },
            ],
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
        ),
        (
            vec![
                RuleSpec {
                    stage: 0,
                    ..builtin_rule("auth", "log:auth_headers")
                },
                RuleSpec {
                    stage: 1,
                    ..builtin_rule("keys", "log:api_key_headers")
                },
            ],
            "Authorization: Bearer x-api-key: secret123",
            "Authorization: Bearer x-api-key: ***",
        ),
        (
            vec![
                RuleSpec {
                    stage: 0,
                    ..builtin_rule("auth", "log:auth_headers_extended")
                },
                RuleSpec {
                    stage: 1,
                    ..builtin_rule("oauth", "log:oauth_tokens")
                },
            ],
            "Authorization: DPoP access_token: secret123",
            "Authorization: DPoP access_token: ***",
        ),
    ];
    for (specs, text, want) in compositions {
        let redactor = compile(specs);
        assert_eq!(scrub(&redactor, text), want, "composition on {text:?}");
        assert!(redactor.contains(text).expect("contains runs"));
        assert_eq!(scrub(&redactor, want), want, "2-call fixed point");
    }
}

#[test]
fn compiled_redactor_keeps_query_sibling_when_outer_owner_masks_nested_anchor() {
    let text = r#"x-api-key=access_token=\"SECRETMARK42\"&secret2"#;
    let want = "x-api-key=***&secret2";
    for rules in [
        vec![builtin_rule("all", "log:all")],
        vec![
            builtin_rule("cookies", "log:cookie_headers"),
            builtin_rule("oauth", "log:oauth_tokens"),
            builtin_rule("keys", "log:api_key_headers"),
        ],
    ] {
        let redactor = compile(rules);
        let out = scrub(&redactor, text);
        assert_eq!(out, want, "nested escaped OAuth query sibling");
        assert!(!out.contains("SECRETMARK42"));
        assert_eq!(scrub(&redactor, want), want, "2-call fixed point");
    }
    let strict = r#"Authorization=access_token=\"SECRETMARK42\"&secret2"#;
    let redactor = compile(vec![
        builtin_rule("strict", "log:auth_headers_strict"),
        builtin_rule("oauth", "log:oauth_tokens"),
    ]);
    assert_eq!(scrub(&redactor, strict), "Authorization=***&secret2");
}

#[test]
fn compiled_redactor_full_auth_stage_chain_preserves_owner_anchors() {
    for (owner, text, want) in [
        (
            "log:cookie_headers",
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
        ),
        (
            "log:api_key_headers",
            "Authorization: DPoP x-api-key: secret123",
            "Authorization: DPoP x-api-key: ***",
        ),
        (
            "log:oauth_tokens",
            "Authorization: access_token = secret123",
            "Authorization: access_token = ***",
        ),
    ] {
        let redactor = compile(vec![
            RuleSpec {
                stage: 0,
                ..builtin_rule("auth", "log:auth_headers")
            },
            RuleSpec {
                stage: 1,
                ..builtin_rule("extended", "log:auth_headers_extended")
            },
            RuleSpec {
                stage: 2,
                ..builtin_rule("strict", "log:auth_headers_strict")
            },
            RuleSpec {
                stage: 3,
                ..builtin_rule("owner", owner)
            },
        ]);
        assert_eq!(scrub(&redactor, text), want, "{owner} on {text:?}");
        assert_eq!(scrub(&redactor, want), want, "2-call fixed point");
        assert!(redactor.contains(text).expect("contains runs"));
    }
}

#[test]
fn compiled_redactor_reports_and_folded_scans_preserve_owner_anchors() {
    let redactor = compile(vec![
        RuleSpec {
            stage: 0,
            ..builtin_rule("auth", "log:auth_headers")
        },
        RuleSpec {
            stage: 1,
            ..builtin_rule("cookie", "log:cookie_headers")
        },
    ]);
    let text = "Authorization: Bearer Cookie: sid=secret123";
    let want = "Authorization: Bearer Cookie: ***";
    assert_eq!(scrub(&redactor, text), want);
    assert!(redactor.contains(text).expect("contains runs"));
    assert_eq!(
        redactor.matched_labels(text).expect("labels run"),
        vec!["cookie"]
    );
    let spans = redactor.find_spans(text, true).expect("spans run");
    assert_eq!(spans.len(), 1);
    assert_eq!(
        (spans[0].rule.as_str(), spans[0].label.as_str()),
        ("cookie", "cookie")
    );
    assert_eq!(&text[spans[0].start..spans[0].end], "sid=secret123");
    let report = redactor.scrub_report(text).expect("report runs");
    assert_eq!(report.text, want);
    assert_eq!(report.spans, spans);
    assert_eq!(report.counts, vec![("cookie".to_owned(), 1)]);
    let mode = fold_impl::Mode::AsciiPrintable;
    assert_eq!(
        redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scrub runs"),
        want
    );
    assert!(
        redactor
            .contains_folded(text, mode, false, None)
            .expect("folded contains runs")
    );
    assert_eq!(
        redactor
            .matched_labels_folded(text, mode, false, None)
            .expect("folded labels run"),
        vec!["cookie"]
    );

    let split = "Authori\u{200b}zation: Bearer Co\u{200b}okie: sid=secret123";
    let split_want = "Authori\u{200b}zation: Bearer Co\u{200b}okie: ***";
    assert!(!redactor.contains(split).expect("raw scan runs"));
    assert_eq!(
        redactor
            .scrub_folded(split, mode, false, None)
            .expect("mutated folded scrub runs"),
        split_want
    );
    assert!(
        redactor
            .contains_folded(split, mode, false, None)
            .expect("mutated folded contains runs")
    );
    assert_eq!(
        redactor
            .matched_labels_folded(split, mode, false, None)
            .expect("mutated folded labels run"),
        vec!["cookie"]
    );
    let folded_spans = redactor
        .find_spans_folded(split, mode, false, None, true)
        .expect("mutated folded spans run");
    assert_eq!(folded_spans.len(), 1);
    assert_eq!(folded_spans[0].rule, "cookie");
    assert_eq!(
        split
            .chars()
            .skip(folded_spans[0].start)
            .take(folded_spans[0].end - folded_spans[0].start)
            .collect::<String>(),
        "sid=secret123"
    );
}

#[test]
fn folded_owner_anchors_survive_a_raw_auth_candidate() {
    let text = "Authorization: Bearer x-api-\u{200b}key: secret123";
    let expected = "Authorization: Bearer x-api-\u{200b}key: ***";
    let mode = fold_impl::Mode::AsciiPrintable;
    for (rules, owner) in [
        (vec![builtin_rule("all", "log:all")], "all"),
        (
            vec![
                builtin_rule("auth", "log:auth_headers"),
                builtin_rule("keys", "log:api_key_headers"),
            ],
            "keys",
        ),
    ] {
        let redactor = compile(rules);
        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scrub runs");
        assert_eq!(out, expected, "{owner}");
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, false, None)
                .expect("second folded scrub runs"),
            expected,
            "{owner} fixed point"
        );
        assert_eq!(
            redactor
                .matched_labels_folded(text, mode, false, None)
                .expect("folded labels run"),
            vec![owner],
            "{owner} owns the only surviving label"
        );
        let spans = redactor
            .find_spans_folded(text, mode, false, None, true)
            .expect("folded spans run");
        assert_eq!(spans.len(), 1, "{owner}");
        assert_eq!(spans[0].rule, owner);
        assert_eq!(
            text.chars()
                .skip(spans[0].start)
                .take(spans[0].end - spans[0].start)
                .collect::<String>(),
            "secret123",
            "{owner} masks only the secret"
        );
        assert!(
            redactor
                .contains_folded(text, mode, false, None)
                .expect("folded contains runs"),
            "{owner}"
        );
    }
}

#[test]
fn folded_deleted_separators_do_not_strand_owner_anchors() {
    let text = "Authorization: Bearer x-api-\u{200b}key: secret123\nCookie: sid=secret456\naccess_\u{200b}token: secret789";
    let expected =
        "Authorization: Bearer x-api-\u{200b}key: ***\nCookie: ***\naccess_\u{200b}token: ***";
    let mode = fold_impl::Mode::AsciiPrintable;
    let redactor = compile(vec![builtin_rule("all", "log:all")]);
    let out = redactor
        .scrub_folded(text, mode, false, None)
        .expect("folded scrub runs");
    assert_eq!(out, expected);
    assert_eq!(
        redactor
            .scrub_folded(&out, mode, false, None)
            .expect("second folded scrub runs"),
        expected,
        "folded result is a fixed point"
    );
    for secret in ["secret123", "secret456", "secret789"] {
        assert!(!out.contains(secret), "leaked {secret}");
    }
    for anchor in [
        "x-api-\u{200b}key: ***",
        "Cookie: ***",
        "access_\u{200b}token: ***",
    ] {
        assert!(out.contains(anchor), "lost {anchor}");
    }
    let spans = redactor
        .find_spans_folded(text, mode, false, None, false)
        .expect("folded spans run");
    assert_eq!(spans.len(), 3, "one surviving span per owner value");
}

#[test]
fn folded_bare_bearer_preserves_a_mid_value_pem_header() {
    let pem = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
    for spec in ["log:bare_bearer", "log:bare_bearer_strict"] {
        let redactor = compile(vec![builtin_rule("bearer", spec)]);
        let text = format!("Bearer abcdef123456\n{pem}");
        let expected = format!("Bearer ***\n{pem}");
        let out = redactor
            .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded bare-Bearer scrub runs");
        assert_eq!(out, expected, "{spec}");
        assert_eq!(
            redactor
                .scrub_folded(&out, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("second folded bare-Bearer scrub runs"),
            expected,
            "{spec} fixed point"
        );

        #[cfg(feature = "fold")]
        {
            let text = format!("Bearer abcdef123456\u{fb00}{pem}");
            let expected = format!("Bearer ***\u{fb00}{pem}");
            let out = redactor
                .scrub_folded(&text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                .expect("NFKC folded bare-Bearer scrub runs");
            assert_eq!(out, expected, "{spec} NFKC");
            assert_eq!(
                redactor
                    .scrub_folded(&out, fold_impl::Mode::NfkcDefaultIgnorable, false, None,)
                    .expect("second NFKC folded bare-Bearer scrub runs"),
                expected,
                "{spec} NFKC fixed point"
            );
        }
    }
}

#[test]
fn folded_pem_reconciliation_is_scoped_to_pem_preserving_lanes() {
    let redactor = compile(vec![rule(
        "literal",
        RuleSpecKind::Literals {
            literals: vec!["abcdef-----BEGIN PRIVATE KEY-----".to_owned()],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    )]);
    let out = redactor
        .scrub_folded(
            "abcdef\u{e9}-----BEGIN PRIVATE KEY-----",
            fold_impl::Mode::AsciiPrintable,
            false,
            None,
        )
        .expect("folded literal scrub runs");
    assert_eq!(out, "***");
}

#[test]
fn folded_anchor_reconciliation_stays_linear_over_dense_fields() {
    let fields = 4_000;
    let text = format!("{}\u{200b}", "x-api-key: secret123 ".repeat(fields));
    let redactor = compile(vec![builtin_rule("all", "log:all")]);
    let out = redactor
        .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("dense folded scrub runs");
    assert_eq!(out.matches("x-api-key: ***").count(), fields);
    assert_eq!(out.matches("secret123").count(), 0);
    // The shared empty separator after the final field is trimmed by the
    // converged stage, matching the single-field case.
    assert_eq!(out.len(), text.len() - fields * 6 - "\u{200b}".len() - 1);
}

#[test]
fn anchor_cursor_trims_candidates_around_dense_anchors() {
    let candidate = |start, end| Candidate {
        start,
        end,
        cap: None,
        rule: 0,
        strict_auth: false,
        auth_companion: false,
        api_key_owner: false,
        api_key_query_fallback: false,
        anchor_aware: false,
        quoted_container: false,
        lane: Lane::Raw,
        synthetic_obligation: false,
    };
    let anchors: Vec<AnchorFrame> = (0..20_000)
        .map(|i| AnchorFrame {
            start: i * 8,
            end: i * 8 + 4,
            families: ANCHOR_FAMILY_COOKIE,
        })
        .collect();
    let mut cursor = AnchorCursor::new(&anchors);
    for i in 0..20_000 {
        let original = candidate(i * 8 + 5, i * 8 + 7);
        let trimmed = cursor
            .trim(original)
            .expect("value after its anchor survives");
        assert_eq!(trimmed.start, original.start);
        assert_eq!(trimmed.end, original.end);
    }

    let mut cursor = AnchorCursor::new(&anchors);
    assert!(cursor.trim(candidate(8 + 1, 8 + 3)).is_none());
    let crossing = cursor.trim(candidate(24 - 2, 24 + 2)).unwrap();
    assert_eq!((crossing.start, crossing.end), (24 - 2, 24));
    let spanning = cursor.trim(candidate(40 + 1, 40 + 12)).unwrap();
    assert_eq!((spanning.start, spanning.end), (40 + 4, 40 + 8));
}

#[test]
fn strict_auth_provenance_survives_fusion_with_another_preset_lane() {
    let jwt = format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.{}", "A".repeat(43));
    let text = format!("Authorization: Bearer {jwt}");
    let redactor = compile(vec![
        builtin_rule("all", "log:all"),
        builtin_rule("companion", "log:auth_headers"),
    ]);

    let out = scrub(&redactor, &text);
    assert_eq!(out, "Authorization: ***");
    assert!(!out.contains(&jwt));
    assert!(out.starts_with("Authorization: "));
    assert_eq!(scrub(&redactor, &out), out);
    assert_eq!(
        redactor.matched_labels(&text).expect("labels run"),
        vec!["all"]
    );
    let spans = redactor.find_spans(&text, false).expect("spans run");
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].rule, "all");
    assert_eq!((spans[0].start, spans[0].end), (15, text.len()));

    let exempt_outer = compile(vec![
        RuleSpec {
            allow_exact: vec![format!("Bearer {jwt}")],
            ..builtin_rule("all", "log:all")
        },
        builtin_rule("companion", "log:auth_headers"),
    ]);
    let out = scrub(&exempt_outer, &text);
    assert_eq!(out, "Authorization: Bearer ***");
    assert_eq!(scrub(&exempt_outer, &out), out);
    assert_eq!(
        exempt_outer.matched_labels(&text).expect("labels run"),
        vec!["all"]
    );
    let spans = exempt_outer.find_spans(&text, false).expect("spans run");
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].rule, "all");
    assert_eq!((spans[0].start, spans[0].end), (22, text.len()));
}

#[test]
fn compiled_redactor_allowlists_and_standalone_builtins_keep_anchor_contracts() {
    let allowed_secret = compile(vec![RuleSpec {
        allow_exact: vec!["secret123".to_owned()],
        ..builtin_rule("all", "log:all")
    }]);
    assert_eq!(
        scrub(
            &allowed_secret,
            "Authorization: Bearer x-api-key: secret123"
        ),
        "Authorization: Bearer x-api-key: secret123"
    );
    let allowed_anchor = compile(vec![RuleSpec {
        allow_exact: vec!["x-api-key:".to_owned()],
        ..builtin_rule("all", "log:all")
    }]);
    assert_eq!(
        scrub(
            &allowed_anchor,
            "Authorization: Bearer x-api-key: secret123"
        ),
        "Authorization: Bearer x-api-key: ***"
    );
    for (spec, text, want) in [
        (
            "log:auth_headers",
            "Authorization: Bearer Cookie:sid=secret123",
            "Authorization: Bearer ***",
        ),
        (
            "log:auth_headers_extended",
            "Authorization: Bearer Cookie:sid=secret123",
            "Authorization: Bearer ***",
        ),
        (
            "log:auth_headers",
            "Authorization: Bearer x-api-key=secret123",
            "Authorization: Bearer ***",
        ),
        (
            "log:auth_headers_extended",
            "Authorization: Bearer x-api-key=secret123",
            "Authorization: Bearer ***",
        ),
    ] {
        let redactor = compile(vec![builtin_rule("only", spec)]);
        assert_eq!(scrub(&redactor, text), want, "{spec} on {text:?}");
    }
}

#[test]
fn exempt_strict_auth_builtin_does_not_suppress_independent_companions() {
    let text = "Authorization: Bearer abcdef123456";
    let want = "Authorization: Bearer ***";
    for spec in ["log:auth_headers", "log:auth_headers_extended"] {
        let redactor = compile(vec![
            RuleSpec {
                allow_exact: vec!["abcdef123456".to_owned()],
                ..builtin_rule("strict", "log:auth_headers_strict")
            },
            builtin_rule("companion", spec),
        ]);
        assert_eq!(scrub(&redactor, text), want, "{spec}");
        assert_eq!(scrub(&redactor, want), want, "{spec} fixed point");
        assert!(redactor.contains(text).expect("contains runs"));
        assert_eq!(
            redactor.matched_labels(text).expect("labels run"),
            vec!["companion"],
            "{spec}"
        );
        let spans = redactor.find_spans(text, false).expect("spans run");
        assert_eq!(
            spans
                .iter()
                .map(|span| (span.start, span.end, span.rule.as_str()))
                .collect::<Vec<_>>(),
            vec![(22, 34, "companion")],
            "{spec}"
        );

        let strict_wins = compile(vec![
            builtin_rule("companion", spec),
            builtin_rule("strict", "log:auth_headers_strict"),
        ]);
        let framed = "(Authorization: Bearer abcdef123456)";
        assert_eq!(
            scrub(&strict_wins, framed),
            "(Authorization: Bearer ***)",
            "{spec}"
        );
        assert_eq!(
            strict_wins.matched_labels(framed).expect("labels run"),
            vec!["strict"],
            "{spec}"
        );
    }
}

#[test]
fn expanded_log_all_does_not_retain_companion_fallbacks_in_rejected_strict_frames() {
    let preset = compile(vec![builtin_rule("family", "log:all")]);
    let expanded = compile(
        crate::scrub_impl::LOG_RULES_ALL_NAMES
            .iter()
            .map(|name| builtin_rule(name, &format!("log:{name}")))
            .collect(),
    );
    for text in [
        "'Authorization: Bearer 'Authorization: Bearer '",
        "'Authorization: Bearer 'Authorization: Bearer 'ab1234",
        "'Authorization: Bearer 'Authorization: Bearer 'Bearer ",
    ] {
        let preset_out = scrub(&preset, text);
        assert_eq!(preset_out, scrub(&expanded, text), "{text:?}");
        assert_eq!(
            scrub(&preset, &preset_out),
            preset_out,
            "{text:?} fused fixed point"
        );
        assert_eq!(
            scrub(&expanded, &preset_out),
            preset_out,
            "{text:?} expanded fixed point"
        );
    }
}

#[test]
fn warden_fs_path_is_staged_after_uri_userinfo() {
    let redactor = compile(vec![
        rule(
            "uri_userinfo",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Log(LogRule::UriUserinfo),
            },
        ),
        RuleSpec {
            stage: 1,
            allow_prefixes: vec!["/v1/".to_owned(), "/admin/".to_owned(), "/api/".to_owned()],
            replace: Some(Replace::Literal("[removed]".to_owned())),
            ..rule(
                "fs_path",
                RuleSpecKind::Segment {
                    segments: vec![
                        Seg::Literal {
                            value: "/".to_owned(),
                            case_insensitive: false,
                            capture: false,
                        },
                        Seg::Delimited {
                            delim: b'/',
                            charset: Charset::PathSeg,
                            min_parts: 1,
                            max_parts: None,
                            min_part_len: 1,
                            max_part_len: None,
                            trailing_delim: false,
                            capture: false,
                        },
                    ],
                    case_insensitive: false,
                    left: Boundary::Exclude(custom(":/")),
                    right: Boundary::None,
                },
            )
        },
    ]);
    assert_eq!(
        scrub(&redactor, "https://user:pass@host/var/app/file.py"),
        "https://user:***@host[removed]"
    );
    assert_eq!(
        scrub(&redactor, "https://user:pass@host/v1/file.py"),
        "https://user:***@host/v1/file.py"
    );
}

#[test]
fn a_phone_stage_leaves_a_bearer_token_whole_for_the_bearer_rule() {
    // Stage 0's `pii:contact_phone` must not fire on a credential's
    // bare digit run (no separator between digits), or its `***`
    // literal would break the `b64token` run stage 1's
    // `log:bare_bearer` needs to see — the tail `abcdef` would leak.
    let redactor = compile(vec![
        rule(
            "phone",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Pii(
                    pii_impl::rules_from_name("contact_phone").expect("a known PII rule"),
                ),
            },
        ),
        RuleSpec {
            stage: 1,
            ..rule(
                "bearer",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::Log(LogRule::BareBearer),
                },
            )
        },
    ]);
    let text = "Bearer opaque-token-1234567890abcdef";
    assert_eq!(scrub(&redactor, text), "Bearer ***");
    let spans = redactor.find_spans(text, true).expect("scan runs");
    assert_eq!(
        spans
            .iter()
            .map(|s| (s.start, s.end, s.rule.as_str()))
            .collect::<Vec<_>>(),
        vec![(7, 36, "bearer")]
    );
}

#[test]
fn taskq_hold_tokens_and_bare_auth_schemes() {
    let hold = rule(
        "hold_token",
        RuleSpecKind::Prefix {
            prefixes: [
                "sk-", "sk_", "sk.", "pk-", "pk_", "pk.", "rk-", "rk_", "rk.",
            ]
            .iter()
            .map(|p| (*p).to_owned())
            .collect(),
            min_tail: 7,
            max_tail: None,
            maximal: true,
            tail_charset: Charset::TokenDot,
            case_insensitive: false,
            left: Boundary::Token,
            right: Boundary::None,
            escape_carveouts: false,
        },
    );
    let mut bearer = context(
        "bare_auth",
        &["bearer", "basic", "token"],
        vec![run(Charset::NonWsDelim, 16, None)],
    );
    bearer.validator = Some(Validator::HasDigit);
    bearer.label = Some("auth".to_owned());
    let redactor = compile(vec![hold, bearer]);
    assert_eq!(scrub(&redactor, "account=sk-12345678"), "account=***");
    assert_eq!(scrub(&redactor, "ask-12345678"), "ask-12345678");
    assert_eq!(scrub(&redactor, "approve"), "approve");
    assert_eq!(scrub(&redactor, "Bearer tok1234567890abcdef"), "Bearer ***");
    assert_eq!(
        scrub(&redactor, "token revocation-algorithm"),
        "token revocation-algorithm"
    );
}

#[test]
fn warden_compliance_detectors() {
    let mrn = context(
        "mrn",
        &["mrn", "medical record no"],
        vec![run(
            custom("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-"),
            6,
            Some(10),
        )],
    );
    let mut npi = context("npi", &["npi"], vec![run(Charset::Digits, 10, Some(10))]);
    npi.validator = Some(Validator::UsNpiLuhn);
    let mut routing = context(
        "bank_routing",
        &["routing number"],
        vec![run(Charset::Digits, 9, Some(9))],
    );
    routing.validator = Some(Validator::UsAbaRouting);
    let passport = context(
        "passport",
        &["passport", "passport no"],
        vec![run(Charset::UpperAlnum, 6, Some(9))],
    );
    let license = context(
        "driver_license",
        &["driver's license", "drivers license"],
        vec![run(Charset::UpperAlnum, 6, Some(10))],
    );
    let mut dob = context(
        "date_of_birth",
        &["dob", "date of birth"],
        vec![run(custom("0123456789/-"), 8, Some(10))],
    );
    dob.validator = Some(Validator::CalendarDate);
    let diagnosis = rule(
        "diagnosis_code",
        RuleSpecKind::Segment {
            segments: vec![
                run(custom("ABCDEFGHIJKLMNOPQRSTVWXYZ"), 1, Some(1)),
                run(Charset::Digits, 2, Some(2)),
                Seg::Literal {
                    value: ".".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
                run(Charset::UpperAlnum, 1, Some(4)),
            ],
            case_insensitive: false,
            left: Boundary::Word,
            right: Boundary::Word,
        },
    );
    let mut coordinates = rule(
        "coordinates",
        RuleSpecKind::Segment {
            segments: vec![
                // Bounded: a `geo_coordinates` capture may not be both
                // unbounded and comma-bearing (compile refuses the
                // quadratic shape), and a coordinate pair's text is
                // short. The assertions below are unchanged.
                run(custom("-0123456789."), 1, Some(24)),
                Seg::Literal {
                    value: ", ".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
                run(custom("-0123456789."), 1, Some(24)),
            ],
            case_insensitive: false,
            left: Boundary::Word,
            right: Boundary::Word,
        },
    );
    coordinates.validator = Some(Validator::GeoCoordinates);

    let redactor = compile(vec![
        mrn,
        npi,
        routing,
        passport,
        license,
        dob,
        diagnosis,
        coordinates,
    ]);
    assert_eq!(scrub(&redactor, "mrn 12345678"), "mrn ***");
    assert_eq!(
        scrub(&redactor, "medical record no: AB-12345"),
        "medical record no: ***"
    );
    assert_eq!(scrub(&redactor, "mrn 123"), "mrn 123");
    assert_eq!(scrub(&redactor, "npi: 1234567893"), "npi: ***");
    assert_eq!(scrub(&redactor, "npi: 1234567890"), "npi: 1234567890");
    assert_eq!(
        scrub(&redactor, "routing number: 021000021"),
        "routing number: ***"
    );
    assert_eq!(
        scrub(&redactor, "routing number: 021000022"),
        "routing number: 021000022"
    );
    assert_eq!(
        scrub(&redactor, "passport no: AB1234567"),
        "passport no: ***"
    );
    assert_eq!(
        scrub(&redactor, "driver's license # D12345678"),
        "driver's license # ***"
    );
    assert_eq!(scrub(&redactor, "DOB: 02/29/2024"), "DOB: ***");
    assert_eq!(scrub(&redactor, "DOB: 02/29/2023"), "DOB: 02/29/2023");
    assert_eq!(scrub(&redactor, "J45.909"), "***");
    assert_eq!(scrub(&redactor, "U07.1"), "U07.1");
    assert_eq!(scrub(&redactor, "37.7749, -122.4194"), "***");
    assert_eq!(scrub(&redactor, "95.1234, 10.1234"), "95.1234, 10.1234");
}

#[test]
fn warden_supplemental_query_and_spaced_libpq_kv() {
    let query = rule(
        "query_creds",
        RuleSpecKind::Kv {
            keys: ["api-key", "password", "client_secret", "sharedaccesskey"]
                .iter()
                .map(|k| (*k).to_owned())
                .collect(),
            key_match: KeyMatch::Exact,
            separators: "._-".to_owned(),
            anchors: vec![Anchor::Query],
            allow_spaces: false,
            quote_modes: vec![QuoteMode::Unquoted],
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    );
    let conninfo = rule(
        "conninfo_creds",
        RuleSpecKind::Kv {
            keys: ["pwd", "password"]
                .iter()
                .map(|k| (*k).to_owned())
                .collect(),
            key_match: KeyMatch::Exact,
            separators: "._-".to_owned(),
            anchors: vec![Anchor::Conninfo],
            allow_spaces: true,
            quote_modes: vec![QuoteMode::LibpqSingle, QuoteMode::Double],
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    );
    let redactor = compile(vec![query, conninfo]);
    assert_eq!(
        scrub(
            &redactor,
            "?api-key=k1;password=p2&client_secret=s3&sharedaccesskey=a4&ok=1"
        ),
        "?api-key=***;password=***&client_secret=***&sharedaccesskey=***&ok=1"
    );
    assert_eq!(
        scrub(&redactor, "host=db pwd = 'my''pass' password = \"secret\""),
        "host=db pwd = '***' password = \"***\""
    );
}

#[test]
fn wfa_builtin_secret_rules_catch_vendor_material() {
    let redactor = compile(vec![
        rule(
            "pem",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Secret(SecretRules::PEM_KEY_TRUNCATED),
            },
        ),
        rule(
            "airtable",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Secret(SecretRules::AIRTABLE_TOKEN),
            },
        ),
        rule(
            "sendgrid",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Secret(SecretRules::SENDGRID_KEY),
            },
        ),
        rule(
            "webhook",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Secret(SecretRules::WEBHOOK_SECRET),
            },
        ),
    ]);
    let airtable = format!("pat{}.{}", "A".repeat(14), "0123456789abcdef".repeat(4));
    let sendgrid = format!("SG.{}.{}", "B".repeat(22), "C".repeat(43));
    let webhook = format!("whsec_{}", "D".repeat(32));
    let pem = "-----BEGIN PRIVATE KEY-----\nMIIabc\n";
    let text = format!("{airtable} {sendgrid} {webhook} {pem}");
    let out = scrub(&redactor, &text);
    assert_eq!(out, "*** *** *** ***");
}
