#![cfg(feature = "redaction")]
//! We drive the shared redaction contract corpus through the public Rust core.
//!
//! The JSON files under `tests/contracts/redaction` are the specification of
//! record for the observable redaction domains. This target validates every
//! file against the shared schema document, then executes every declared case
//! through `tors`'s public entry points: `scrub_log_text`, `scrub_secrets`,
//! `scrub_pii`, `CompiledRedactor`, and `CompiledKeyMatcher`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use serde_json::{Map, Value};
use tors::fold_impl::Mode as FoldMode;
use tors::pii_impl::{
    self, KEY_FAMILY_MASK_ALL, KEY_FAMILY_NAMES, PiiRules, StructuredRule, StructuredRules,
    rules_from_name,
};
use tors::redactor_impl::{
    Anchor, Boundary, BuiltinRule, Charset, CompiledKeyMatcher, CompiledRedactor,
    CompiledRedactorOptions, KeyCaseFold, KeyMatch, KeyMatcherLimitPolicy, KeyMatcherOptions,
    KeyMode, LimitPolicy, QuoteMode, RedactorError, Replace, RuleSpec, RuleSpecKind, SpanInfo,
    Validator,
};
use tors::scrub_impl::{RuleSet, scrub_log_text, scrub_log_text_with_limit};
use tors::secret_impl::{
    SecretKind, SecretRules, scrub_secrets, scrub_secrets_report, scrub_secrets_report_with_limit,
    scrub_secrets_with_limit,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExpectedSpan {
    start: usize,
    end: usize,
    rule: String,
    label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExpectedReportSpan {
    start: usize,
    end: usize,
    name: String,
    label: Option<String>,
    slice: String,
}

#[derive(Debug, Clone, Default)]
struct ExpectedReport {
    redacted: Option<BTreeMap<String, usize>>,
    skipped: Option<BTreeMap<String, usize>>,
    counts: Option<BTreeMap<String, usize>>,
    spans: Option<Vec<ExpectedReportSpan>>,
    folded_spans: Option<Vec<ExpectedReportSpan>>,
}

#[derive(Debug, Clone)]
struct Case {
    id: String,
    operation: String,
    spec: Value,
    input: String,
    options: Value,
    expected_text: Option<String>,
    expected_error_kind: Option<String>,
    expected_spans: Option<Vec<ExpectedSpan>>,
    expected_report: Option<ExpectedReport>,
    expected_match: Option<Option<String>>,
    expected_sensitive: Option<bool>,
    must_not_contain: Vec<String>,
    must_preserve: Vec<String>,
    surfaces: Vec<String>,
}

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("contracts")
        .join("redaction")
}

fn schema_json() -> Value {
    let path = corpus_dir().join("schema.json");
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    serde_json::from_str(&text).expect("the corpus schema parses")
}

fn check_on_disk_corpus_files(schema: &Value) {
    let domains = schema["domains"]
        .as_object()
        .expect("the schema declares domains");
    let mut expected: BTreeSet<String> = domains
        .keys()
        .map(|domain| format!("{domain}.json"))
        .collect();
    expected.insert("schema.json".to_owned());
    let dir = corpus_dir();
    let entries =
        fs::read_dir(&dir).unwrap_or_else(|err| panic!("failed to read {}: {err}", dir.display()));
    let mut actual = BTreeSet::new();
    for entry in entries {
        let entry = entry.unwrap_or_else(|err| panic!("failed to inspect corpus entry: {err}"));
        let path = entry.path();
        if path.is_file()
            && path.extension().and_then(|extension| extension.to_str()) == Some("json")
        {
            actual.insert(entry.file_name().to_string_lossy().into_owned());
        }
    }
    if actual != expected {
        let missing: Vec<&String> = expected.difference(&actual).collect();
        let orphan: Vec<&String> = actual.difference(&expected).collect();
        panic!(
            "contract corpus files do not match schema files: missing {missing:?}, orphan {orphan:?}"
        );
    }
}

fn corpus_documents(schema: &Value) -> BTreeMap<String, Value> {
    check_on_disk_corpus_files(schema);
    let domains = schema["domains"]
        .as_object()
        .expect("the schema declares domains");
    domains
        .keys()
        .map(|domain| {
            let path = corpus_dir().join(format!("{domain}.json"));
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
            let document: Value = serde_json::from_str(&text)
                .unwrap_or_else(|err| panic!("{domain} corpus parses: {err}"));
            (domain.clone(), document)
        })
        .collect()
}

fn string_list(value: &Value, context: &str) -> Result<Vec<String>, String> {
    let items = value
        .as_array()
        .ok_or_else(|| format!("{context} must be a list"))?;
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{context}[{index}] must be a string"))
        })
        .collect()
}

fn nonempty_string_list(value: &Value, context: &str) -> Result<Vec<String>, String> {
    let items = string_list(value, context)?;
    if items.iter().any(|item| item.is_empty()) {
        return Err(format!("{context} entries must be non-empty strings"));
    }
    Ok(items)
}

fn check_fields(
    object: &Map<String, Value>,
    required: &[String],
    optional: &[String],
    context: &str,
) -> Result<(), String> {
    let allowed: BTreeSet<&str> = required
        .iter()
        .chain(optional.iter())
        .map(String::as_str)
        .collect();
    let mut unknown: Vec<&str> = object
        .keys()
        .map(String::as_str)
        .filter(|key| !allowed.contains(key))
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        return Err(format!("{context} has unknown fields: {unknown:?}"));
    }
    let mut missing: Vec<&str> = required
        .iter()
        .map(String::as_str)
        .filter(|key| !object.contains_key(*key))
        .collect();
    missing.sort_unstable();
    if !missing.is_empty() {
        return Err(format!("{context} is missing required fields: {missing:?}"));
    }
    Ok(())
}

fn schema_list(value: &Value, context: &str) -> Result<Vec<String>, String> {
    string_list(value, context)
}

fn splice_markers(value: &str) -> String {
    value.replace("%%", "")
}

fn validate_spans(
    value: &Value,
    span_fields: &[String],
    context: &str,
) -> Result<Vec<ExpectedSpan>, String> {
    let spans = value
        .as_array()
        .ok_or_else(|| format!("{context} expected_spans must be a list"))?;
    spans
        .iter()
        .enumerate()
        .map(|(index, span)| {
            let span_context = format!("{context} span {index}");
            let object = span
                .as_object()
                .ok_or_else(|| format!("{span_context} must be an object"))?;
            check_fields(object, span_fields, &[], &span_context)?;
            let start = object["start"]
                .as_u64()
                .and_then(|entry| usize::try_from(entry).ok())
                .ok_or_else(|| format!("{span_context} start must be a non-negative integer"))?;
            let end = object["end"]
                .as_u64()
                .and_then(|entry| usize::try_from(entry).ok())
                .ok_or_else(|| format!("{span_context} end must be a non-negative integer"))?;
            let rule = object["rule"]
                .as_str()
                .filter(|entry| !entry.is_empty())
                .ok_or_else(|| format!("{span_context} rule must be a non-empty string"))?
                .to_owned();
            let label = object["label"]
                .as_str()
                .filter(|entry| !entry.is_empty())
                .ok_or_else(|| format!("{span_context} label must be a non-empty string"))?
                .to_owned();
            Ok(ExpectedSpan {
                start,
                end,
                rule,
                label,
            })
        })
        .collect()
}

fn validate_report_counts(value: &Value, context: &str) -> Result<BTreeMap<String, usize>, String> {
    let object = value
        .as_object()
        .ok_or_else(|| format!("{context} must be an object"))?;
    object
        .iter()
        .map(|(name, count)| {
            let count = count
                .as_u64()
                .and_then(|count| usize::try_from(count).ok())
                .ok_or_else(|| format!("{context} {name:?} must be a non-negative integer"))?;
            Ok((name.clone(), count))
        })
        .collect()
}

fn validate_report_spans(
    value: &Value,
    span_fields: &[String],
    redactor: bool,
    context: &str,
) -> Result<Vec<ExpectedReportSpan>, String> {
    let spans = value
        .as_array()
        .ok_or_else(|| format!("{context} must be a list"))?;
    spans
        .iter()
        .enumerate()
        .map(|(index, span)| {
            let span_context = format!("{context} span {index}");
            let object = span
                .as_object()
                .ok_or_else(|| format!("{span_context} must be an object"))?;
            check_fields(object, span_fields, &[], &span_context)?;
            let start = object["start"]
                .as_u64()
                .and_then(|entry| usize::try_from(entry).ok())
                .ok_or_else(|| format!("{span_context} start must be a non-negative integer"))?;
            let end = object["end"]
                .as_u64()
                .and_then(|entry| usize::try_from(entry).ok())
                .ok_or_else(|| format!("{span_context} end must be a non-negative integer"))?;
            let (name, label) = if redactor {
                (
                    object["rule"]
                        .as_str()
                        .filter(|entry| !entry.is_empty())
                        .ok_or_else(|| format!("{span_context} rule must be a non-empty string"))?
                        .to_owned(),
                    Some(
                        object["label"]
                            .as_str()
                            .filter(|entry| !entry.is_empty())
                            .ok_or_else(|| {
                                format!("{span_context} label must be a non-empty string")
                            })?
                            .to_owned(),
                    ),
                )
            } else {
                (
                    object["type"]
                        .as_str()
                        .filter(|entry| !entry.is_empty())
                        .ok_or_else(|| format!("{span_context} type must be a non-empty string"))?
                        .to_owned(),
                    None,
                )
            };
            let slice = splice_markers(
                object["slice"]
                    .as_str()
                    .ok_or_else(|| format!("{span_context} slice must be a string"))?,
            );
            if slice.is_empty() {
                return Err(format!("{span_context} slice must be non-empty"));
            }
            Ok(ExpectedReportSpan {
                start,
                end,
                name,
                label,
                slice,
            })
        })
        .collect()
}

fn validate_spec(case: &Value, schema: &Value, context: &str) -> Result<(), String> {
    let operation = case["operation"]
        .as_str()
        .ok_or_else(|| format!("{context} operation must be a string"))?;
    let spec = &case["spec"];
    if operation == "scrub_log_text" || operation == "scrub_secrets" {
        if let Some(name) = spec.as_str() {
            if name.is_empty() {
                return Err(format!("{context} string spec must be non-empty"));
            }
            return Ok(());
        }
        let items = spec.as_array().ok_or_else(|| {
            format!("{context} spec must be a preset name or a list of rule names")
        })?;
        for (index, item) in items.iter().enumerate() {
            if item.as_str().is_none_or(str::is_empty) {
                return Err(format!(
                    "{context} rule name {index} must be a non-empty string"
                ));
            }
        }
        return Ok(());
    }
    if operation == "scrub_pii" {
        let object = spec
            .as_object()
            .ok_or_else(|| format!("{context} pii spec must be an object"))?;
        let optional_all = schema_list(&schema["pii_spec_fields"], "schema pii_spec_fields")?;
        let optional: Vec<String> = optional_all
            .into_iter()
            .filter(|field| field != "rules")
            .collect();
        check_fields(
            object,
            &["rules".to_owned()],
            &optional,
            &format!("{context} pii spec"),
        )?;
        nonempty_string_list(&object["rules"], &format!("{context} pii spec rules"))?;
        if let Some(families) = object.get("families") {
            nonempty_string_list(families, &format!("{context} pii spec families"))?;
        }
        return Ok(());
    }
    if operation == "redactor" {
        let rules = spec
            .as_array()
            .ok_or_else(|| format!("{context} redactor spec must be a list of rules"))?;
        let all_fields = schema_list(
            &schema["redactor_rule_fields"],
            "schema redactor_rule_fields",
        )?;
        let optional: Vec<String> = all_fields
            .into_iter()
            .filter(|field| field != "kind" && field != "name")
            .collect();
        for (index, rule) in rules.iter().enumerate() {
            let rule_context = format!("{context} rule {index}");
            let object = rule
                .as_object()
                .ok_or_else(|| format!("{rule_context} must be an object"))?;
            check_fields(
                object,
                &["kind".to_owned(), "name".to_owned()],
                &optional,
                &rule_context,
            )?;
            for key in ["kind", "name"] {
                if object[key].as_str().is_none_or(str::is_empty) {
                    return Err(format!("{rule_context} {key} must be a non-empty string"));
                }
            }
        }
        return Ok(());
    }
    if operation == "key_matcher" {
        let object = spec
            .as_object()
            .ok_or_else(|| format!("{context} key_matcher spec must be an object"))?;
        let all_fields = schema_list(
            &schema["key_matcher_spec_fields"],
            "schema key_matcher_spec_fields",
        )?;
        let optional: Vec<String> = all_fields
            .into_iter()
            .filter(|field| field != "keys")
            .collect();
        check_fields(
            object,
            &["keys".to_owned()],
            &optional,
            &format!("{context} key_matcher spec"),
        )?;
        nonempty_string_list(&object["keys"], &format!("{context} key_matcher keys"))?;
        return Ok(());
    }
    Err(format!("{context} has unknown operation {operation:?}"))
}

fn validate_corpus(
    schema: &Value,
    documents: &BTreeMap<String, Value>,
) -> Result<Vec<Case>, String> {
    if schema["schema_version"].as_u64() != Some(1) {
        return Err("schema_version must be 1".to_owned());
    }
    let schema_version = schema["schema_version"]
        .as_u64()
        .expect("schema version checked");
    let domains = schema["domains"]
        .as_object()
        .ok_or_else(|| "schema domains must be an object".to_owned())?;
    let operations = schema["operations"]
        .as_object()
        .ok_or_else(|| "schema operations must be an object".to_owned())?;
    let document_domains: BTreeSet<&str> = documents.keys().map(String::as_str).collect();
    let schema_domains: BTreeSet<&str> = domains.keys().map(String::as_str).collect();
    if document_domains != schema_domains {
        return Err(format!(
            "corpus domains {document_domains:?} do not match schema domains {schema_domains:?}"
        ));
    }
    let supported_surfaces = schema_list(&schema["surfaces"], "schema surfaces")?;
    let supported_surface_set: BTreeSet<&str> =
        supported_surfaces.iter().map(String::as_str).collect();
    let file_required = schema_list(&schema["file_fields"]["required"], "schema file_fields")?;
    let file_optional = schema_list(&schema["file_fields"]["optional"], "schema file_fields")?;
    let case_required = schema_list(&schema["case_fields"]["required"], "schema case_fields")?;
    let case_optional = schema_list(&schema["case_fields"]["optional"], "schema case_fields")?;
    let error_kinds = schema_list(&schema["error_kinds"], "schema error_kinds")?;
    let fold_modes = schema_list(&schema["fold_modes"], "schema fold_modes")?;
    let span_fields = schema_list(&schema["span_fields"], "schema span_fields")?;
    let report_fields = schema["report_fields"]
        .as_object()
        .ok_or_else(|| "schema report_fields must be an object".to_owned())?;
    let report_typed_span_fields = schema_list(
        &schema["report_typed_span_fields"],
        "schema report_typed_span_fields",
    )?;
    let report_redactor_span_fields = schema_list(
        &schema["report_redactor_span_fields"],
        "schema report_redactor_span_fields",
    )?;

    let mut seen_ids = BTreeSet::new();
    let mut cases = Vec::new();
    for (domain, document) in documents {
        let object = document
            .as_object()
            .ok_or_else(|| format!("{domain} document must be an object"))?;
        check_fields(object, &file_required, &file_optional, domain)?;
        let comment = object["comment"]
            .as_str()
            .ok_or_else(|| format!("{domain} comment must be a string"))?;
        if comment.is_empty() {
            return Err(format!("{domain} comment must be non-empty"));
        }
        if object["schema_version"].as_u64() != Some(schema_version) {
            return Err(format!("{domain} schema_version does not match the schema"));
        }
        if object["domain"].as_str() != Some(domain.as_str()) {
            return Err(format!("{domain} document declares another domain"));
        }
        let reserved_ids =
            nonempty_string_list(&object["reserved_ids"], &format!("{domain} reserved_ids"))?;
        for reserved_id in reserved_ids {
            if !seen_ids.insert(reserved_id.clone()) {
                return Err(format!("duplicate reserved or case id {reserved_id:?}"));
            }
        }
        let document_cases = object["cases"]
            .as_array()
            .ok_or_else(|| format!("{domain} cases must be a list"))?;
        let domain_operations = schema_list(
            &domains[domain],
            &format!("schema domains {domain} operations"),
        )?;
        for case in document_cases {
            let case_object = case
                .as_object()
                .ok_or_else(|| format!("{domain} case must be an object"))?;
            let id_hint = case_object
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("<unnamed>");
            let context = format!("{domain} case {id_hint:?}");
            check_fields(case_object, &case_required, &case_optional, &context)?;
            let id = case_object["id"]
                .as_str()
                .filter(|entry| !entry.is_empty())
                .ok_or_else(|| format!("{context} id must be a non-empty string"))?
                .to_owned();
            if !seen_ids.insert(id.clone()) {
                return Err(format!("duplicate reserved or case id {id:?}"));
            }
            let case_context = format!("{domain} case {id:?}");
            if case_object["domain"].as_str() != Some(domain.as_str()) {
                return Err(format!(
                    "{case_context} domain {:?} does not match {domain:?}",
                    case_object["domain"]
                ));
            }
            let operation = case_object["operation"]
                .as_str()
                .ok_or_else(|| format!("{case_context} operation must be a string"))?;
            if !domain_operations.iter().any(|allowed| allowed == operation) {
                return Err(format!(
                    "{case_context} operation {operation:?} is not allowed in {domain}"
                ));
            }
            let operation_schema = operations
                .get(operation)
                .ok_or_else(|| format!("{case_context} has unknown operation {operation:?}"))?;
            validate_spec(case, schema, &case_context)?;
            if case_object["input"].as_str().is_none() {
                return Err(format!("{case_context} input must be a string"));
            }
            let options = case_object["options"]
                .as_object()
                .ok_or_else(|| format!("{case_context} options must be an object"))?;
            let allowed_options = schema_list(
                &operation_schema["options"],
                &format!("schema operation {operation} options"),
            )?;
            let allowed_option_set: BTreeSet<&str> =
                allowed_options.iter().map(String::as_str).collect();
            let mut unknown_options: Vec<&str> = options
                .keys()
                .map(String::as_str)
                .filter(|key| !allowed_option_set.contains(key))
                .collect();
            unknown_options.sort_unstable();
            if !unknown_options.is_empty() {
                return Err(format!(
                    "{case_context} has unknown options: {unknown_options:?}"
                ));
            }
            let required_options = schema_list(
                &operation_schema["required_options"],
                &format!("schema operation {operation} required_options"),
            )?;
            for required in &required_options {
                if !options.contains_key(required) {
                    return Err(format!(
                        "{case_context} is missing required option {required:?}"
                    ));
                }
            }
            if let Some(fold_mode) = options.get("fold_mode") {
                let name = fold_mode
                    .as_str()
                    .filter(|entry| !entry.is_empty())
                    .ok_or_else(|| {
                        format!("{case_context} fold_mode must be a non-empty string")
                    })?;
                if !fold_modes.iter().any(|allowed| allowed == name) {
                    return Err(format!("{case_context} unknown fold_mode {name:?}"));
                }
                if case_object.contains_key("expected_spans") {
                    return Err(format!(
                        "{case_context} fold_mode cannot be combined with expected_spans"
                    ));
                }
            }
            for field in ["must_not_contain", "must_preserve"] {
                let entries =
                    nonempty_string_list(&case_object[field], &format!("{case_context} {field}"))?;
                if entries.iter().any(|entry| splice_markers(entry).is_empty()) {
                    return Err(format!(
                        "{case_context} {field} entries must be non-empty after splicing"
                    ));
                }
            }
            let surfaces = nonempty_string_list(
                &case_object["surfaces"],
                &format!("{case_context} surfaces"),
            )?;
            if surfaces.is_empty() {
                return Err(format!("{case_context} surfaces must be a non-empty list"));
            }
            let surface_set: BTreeSet<&str> = surfaces.iter().map(String::as_str).collect();
            if surface_set.len() != surfaces.len() {
                return Err(format!("{case_context} surfaces contains duplicates"));
            }
            let unknown_surfaces: Vec<&str> = surface_set
                .iter()
                .copied()
                .filter(|surface| !supported_surface_set.contains(surface))
                .collect();
            if !unknown_surfaces.is_empty() {
                return Err(format!(
                    "{case_context} has unsupported surfaces: {unknown_surfaces:?}"
                ));
            }

            let expectation = operation_schema["expectation"]
                .as_str()
                .ok_or_else(|| format!("schema operation {operation} expectation"))?;
            let has_text = case_object.contains_key("expected_text");
            let has_error = case_object.contains_key("expected_error_kind");
            if expectation == "text_or_error" {
                if has_text == has_error {
                    return Err(format!(
                        "{case_context} needs exactly one of expected_text and expected_error_kind"
                    ));
                }
                if has_text {
                    if case_object["expected_text"].as_str().is_none() {
                        return Err(format!("{case_context} expected_text must be a string"));
                    }
                    if operation != "redactor" && case_object.contains_key("expected_spans") {
                        return Err(format!(
                            "{case_context} expected_spans requires the redactor operation"
                        ));
                    }
                    if case_object.contains_key("refusal_code") {
                        return Err(format!(
                            "{case_context} refusal_code needs an error expectation"
                        ));
                    }
                } else {
                    let kind = case_object["expected_error_kind"].as_str().ok_or_else(|| {
                        format!("{case_context} expected_error_kind must be a string")
                    })?;
                    if !error_kinds.iter().any(|known| known == kind) {
                        return Err(format!(
                            "{case_context} unknown expected_error_kind {kind:?}"
                        ));
                    }
                    if let Some(code) = case_object.get("refusal_code")
                        && code.as_str().is_none_or(str::is_empty)
                    {
                        return Err(format!(
                            "{case_context} refusal_code must be a non-empty string"
                        ));
                    }
                    if case_object.contains_key("expected_spans") {
                        return Err(format!(
                            "{case_context} expected_spans needs an expected_text"
                        ));
                    }
                }
                if case_object.contains_key("expected_match")
                    || case_object.contains_key("expected_sensitive")
                {
                    return Err(format!(
                        "{case_context} key matcher expectations need key_matcher"
                    ));
                }
            } else if expectation == "match_and_sensitive" {
                let expected_match = case_object
                    .get("expected_match")
                    .ok_or_else(|| format!("{case_context} expected_match is required"))?;
                if !(expected_match.is_null() || expected_match.is_string()) {
                    return Err(format!(
                        "{case_context} expected_match must be a string or null"
                    ));
                }
                if !case_object
                    .get("expected_sensitive")
                    .is_some_and(Value::is_boolean)
                {
                    return Err(format!(
                        "{case_context} expected_sensitive must be a boolean"
                    ));
                }
                for field in [
                    "expected_text",
                    "expected_error_kind",
                    "expected_spans",
                    "expected_report",
                    "refusal_code",
                ] {
                    if case_object.contains_key(field) {
                        return Err(format!(
                            "{case_context} {field} is not valid for key_matcher"
                        ));
                    }
                }
            } else {
                return Err(format!(
                    "{case_context} has unknown expectation mode {expectation:?}"
                ));
            }

            let expected_spans = match case_object.get("expected_spans") {
                Some(value) => Some(validate_spans(value, &span_fields, &case_context)?),
                None => None,
            };
            let expected_report = match case_object.get("expected_report") {
                None => None,
                Some(value) => {
                    if !has_text {
                        return Err(format!(
                            "{case_context} expected_report needs an expected_text"
                        ));
                    }
                    let allowed_report_fields = report_fields
                        .get(operation)
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            format!("{case_context} expected_report is not valid for {operation:?}")
                        })?;
                    let allowed_report_fields: Vec<String> = allowed_report_fields
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect();
                    let object = value.as_object().ok_or_else(|| {
                        format!("{case_context} expected_report must be an object")
                    })?;
                    if object.is_empty() {
                        return Err(format!("{case_context} expected_report must not be empty"));
                    }
                    check_fields(
                        object,
                        &[],
                        &allowed_report_fields,
                        &format!("{case_context} expected_report"),
                    )?;
                    let mut report = ExpectedReport::default();
                    if let Some(redacted) = object.get("redacted") {
                        report.redacted = Some(validate_report_counts(
                            redacted,
                            &format!("{case_context} expected_report redacted"),
                        )?);
                    }
                    if let Some(skipped) = object.get("skipped") {
                        report.skipped = Some(validate_report_counts(
                            skipped,
                            &format!("{case_context} expected_report skipped"),
                        )?);
                    }
                    if let Some(counts) = object.get("counts") {
                        report.counts = Some(validate_report_counts(
                            counts,
                            &format!("{case_context} expected_report counts"),
                        )?);
                    }
                    let redactor_operation = operation == "redactor";
                    let report_span_fields = if redactor_operation {
                        &report_redactor_span_fields
                    } else {
                        &report_typed_span_fields
                    };
                    if let Some(spans) = object.get("spans") {
                        report.spans = Some(validate_report_spans(
                            spans,
                            report_span_fields,
                            redactor_operation,
                            &format!("{case_context} expected_report spans"),
                        )?);
                    }
                    if let Some(spans) = object.get("folded_spans") {
                        report.folded_spans = Some(validate_report_spans(
                            spans,
                            report_span_fields,
                            redactor_operation,
                            &format!("{case_context} expected_report folded_spans"),
                        )?);
                    }
                    Some(report)
                }
            };
            let expected_match = match case_object.get("expected_match") {
                None => None,
                Some(Value::Null) => Some(None),
                Some(Value::String(value)) => Some(Some(splice_markers(value))),
                Some(_) => None,
            };
            let must_not_contain = string_list(
                &case_object["must_not_contain"],
                &format!("{case_context} must_not_contain"),
            )?
            .into_iter()
            .map(|value| splice_markers(&value))
            .collect();
            let must_preserve = string_list(
                &case_object["must_preserve"],
                &format!("{case_context} must_preserve"),
            )?
            .into_iter()
            .map(|value| splice_markers(&value))
            .collect();
            cases.push(Case {
                id,
                operation: operation.to_owned(),
                spec: case_object["spec"].clone(),
                input: splice_markers(case_object["input"].as_str().expect("input checked")),
                options: Value::Object(options.clone()),
                expected_text: case_object
                    .get("expected_text")
                    .and_then(Value::as_str)
                    .map(splice_markers),
                expected_error_kind: case_object
                    .get("expected_error_kind")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                expected_spans,
                expected_report,
                expected_match,
                expected_sensitive: case_object
                    .get("expected_sensitive")
                    .and_then(Value::as_bool),
                must_not_contain,
                must_preserve,
                surfaces,
            });
        }
    }
    Ok(cases)
}

fn opt_strings(value: &Value, field: &str) -> Result<Option<Vec<String>>, String> {
    match value.get(field) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(Vec::new())),
        Some(_) => Ok(Some(string_list(&value[field], field)?)),
    }
}

fn opt_str(value: &Value, field: &str) -> Result<Option<String>, String> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(entry) => entry
            .as_str()
            .map(|text| Some(text.to_owned()))
            .ok_or_else(|| format!("{field} must be a string or null")),
    }
}

fn opt_usize(value: &Value, field: &str) -> Result<Option<usize>, String> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(entry) => entry
            .as_u64()
            .and_then(|number| usize::try_from(number).ok())
            .map(Some)
            .ok_or_else(|| format!("{field} must be a non-negative integer or null")),
    }
}

fn bool_field(value: &Value, field: &str, default: bool) -> Result<bool, String> {
    match value.get(field) {
        None => Ok(default),
        Some(entry) => entry
            .as_bool()
            .ok_or_else(|| format!("{field} must be a bool")),
    }
}

fn nullable_bool_field(value: &Value, field: &str, default: bool) -> Result<bool, String> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(entry) => entry
            .as_bool()
            .ok_or_else(|| format!("{field} must be a bool")),
    }
}

fn named_field<T>(
    value: &Value,
    field: &str,
    names: &[&str],
    parse: fn(&str) -> Option<T>,
    default: T,
) -> Result<T, String> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(entry) => {
            let name = entry
                .as_str()
                .ok_or_else(|| format!("{field} must be a string"))?;
            parse(name).ok_or_else(|| format!("{field} must be one of {names:?}"))
        }
    }
}

fn parse_log_rules(spec: &Value) -> Result<RuleSet, String> {
    if let Some(preset) = spec.as_str() {
        return RuleSet::from_preset(preset)
            .ok_or_else(|| format!("unknown log rule preset {preset:?}"));
    }
    let names = spec
        .as_array()
        .ok_or_else(|| "log spec must be a preset name or a list of names".to_owned())?;
    let mut rules = RuleSet::EMPTY;
    for name in names {
        let name = name
            .as_str()
            .ok_or_else(|| "log rule names must be strings".to_owned())?;
        let rule = RuleSet::from_name(name).ok_or_else(|| format!("unknown log rule {name:?}"))?;
        rules |= rule;
    }
    Ok(rules)
}

fn parse_secret_rules(spec: &Value) -> Result<SecretRules, String> {
    if let Some(preset) = spec.as_str() {
        return SecretRules::from_preset(preset)
            .ok_or_else(|| format!("unknown secret rule preset {preset:?}"));
    }
    let names = spec
        .as_array()
        .ok_or_else(|| "secret spec must be a preset name or a list of names".to_owned())?;
    let mut rules = SecretRules::EMPTY;
    for name in names {
        let name = name
            .as_str()
            .ok_or_else(|| "secret rule names must be strings".to_owned())?;
        let rule =
            SecretRules::from_name(name).ok_or_else(|| format!("unknown secret rule {name:?}"))?;
        rules |= rule;
    }
    Ok(rules)
}

fn parse_pii_rules(spec: &Value) -> Result<PiiRules, String> {
    let rules_value = spec
        .get("rules")
        .ok_or_else(|| "pii spec needs rules".to_owned())?;
    let names = string_list(rules_value, "pii spec rules")?;
    let mut rules = PiiRules {
        email: false,
        phone: false,
        keys: false,
        key_families: KEY_FAMILY_MASK_ALL,
        structured: StructuredRules::NONE,
    };
    for name in &names {
        let one = rules_from_name(name).ok_or_else(|| format!("unknown pii rule {name:?}"))?;
        rules.email |= one.email;
        rules.phone |= one.phone;
        rules.keys |= one.keys;
        for structured in StructuredRule::ALL {
            if one.structured.contains(structured) {
                rules.structured = rules.structured.with(structured);
            }
        }
    }
    if let Some(families_value) = spec.get("families") {
        let families = string_list(families_value, "pii spec families")?;
        let mut mask = 0u32;
        for family in families {
            let index = KEY_FAMILY_NAMES
                .iter()
                .position(|name| *name == family)
                .ok_or_else(|| format!("unknown pii family {family:?}"))?;
            mask |= 1u32 << index;
        }
        rules.key_families = mask;
    }
    Ok(rules)
}

fn parse_limit_policy(options: &Value) -> Result<LimitPolicy, String> {
    let action = opt_str(options, "on_limit_exceeded")?;
    match action.as_deref() {
        None | Some("throw") => {
            if options
                .get("overflow_replacement")
                .is_some_and(|value| !value.is_null())
            {
                return Err("overflow_replacement requires on_limit_exceeded \"redact\"".to_owned());
            }
            Ok(LimitPolicy::Throw)
        }
        Some("redact") => {
            let replacement =
                opt_str(options, "overflow_replacement")?.unwrap_or_else(|| "***".to_owned());
            Ok(LimitPolicy::Redact(replacement))
        }
        Some(other) => Err(format!(
            "on_limit_exceeded must be \"throw\" or \"redact\", not {other:?}"
        )),
    }
}

fn has_limit_options(options: &Value) -> bool {
    [
        "max_input_chars",
        "on_limit_exceeded",
        "overflow_replacement",
    ]
    .iter()
    .any(|field| options.get(*field).is_some_and(|value| !value.is_null()))
}

fn reject_fields_not_in(
    object: &Map<String, Value>,
    allowed: &[&str],
    what: &str,
) -> Result<(), String> {
    if let Some(field) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("{what} has inapplicable field {field}"));
    }
    Ok(())
}

fn parse_replace(value: &Value) -> Result<Replace, String> {
    if let Some(literal) = value.as_str() {
        return Ok(Replace::Literal(literal.to_owned()));
    }
    let object = value
        .as_object()
        .ok_or_else(|| "replace must be a string or an object".to_owned())?;
    let mode_error =
        || "replace mode must be one of literal, template, token, drop, mask_capture".to_owned();
    let mode = object
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(mode_error)?;
    let allowed: &[&str] = match mode {
        "literal" => &["mode", "value"],
        "template" => &["mode", "template"],
        "token" => &["mode", "prefix"],
        "drop" => &["mode"],
        "mask_capture" => &["mode", "mask"],
        _ => return Err(mode_error()),
    };
    reject_fields_not_in(object, allowed, "replace")?;
    match mode {
        "literal" => Ok(Replace::Literal(
            object
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| "a literal replace needs a value".to_owned())?
                .to_owned(),
        )),
        "template" => Ok(Replace::Template(
            object
                .get("template")
                .and_then(Value::as_str)
                .ok_or_else(|| "a template replace needs a template".to_owned())?
                .to_owned(),
        )),
        "token" => Ok(Replace::Token(opt_str(value, "prefix")?)),
        "drop" => Ok(Replace::Drop),
        "mask_capture" => Ok(Replace::MaskCapture(
            opt_str(value, "mask")?.unwrap_or_else(|| "***".to_owned()),
        )),
        _ => unreachable!("replace mode checked"),
    }
}

fn parse_redactor_rule(value: &Value, default_replace: &Replace) -> Result<RuleSpec, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "redactor rule must be an object".to_owned())?;
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "redactor rule needs a name".to_owned())?
        .to_owned();
    let kind_name = object
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "redactor rule needs a kind".to_owned())?;
    const COMMON_RULE_FIELDS: &[&str] = &[
        "kind",
        "name",
        "label",
        "priority",
        "stage",
        "validator",
        "allow_prefixes",
        "allow_exact",
        "allow_case_insensitive",
        "replace",
    ];
    let kind_fields: &[&str] = match kind_name {
        "builtin" => &["builtin"],
        "prefix" => &[
            "prefixes",
            "min_tail",
            "max_tail",
            "maximal",
            "tail_charset",
            "case_insensitive",
            "left_boundary",
            "right_boundary",
            "escape_carveouts",
        ],
        "kv" => &[
            "keys",
            "key_match",
            "separators",
            "anchors",
            "allow_spaces",
            "quote_modes",
            "case_insensitive",
            "split_camel_case",
            "separator_equivalence",
            "case_fold",
            "preserve_key",
        ],
        "literals" => &[
            "literals",
            "case_insensitive",
            "left_boundary",
            "right_boundary",
        ],
        other => {
            return Err(format!(
                "the contract loader does not support redactor rule kind {other:?}"
            ));
        }
    };
    let allowed: Vec<&str> = COMMON_RULE_FIELDS
        .iter()
        .chain(kind_fields)
        .copied()
        .collect();
    reject_fields_not_in(object, &allowed, "redactor rule")?;
    let validator = match object.get("validator") {
        None | Some(Value::Null) => None,
        Some(entry) => {
            let validator_name = entry
                .as_str()
                .ok_or_else(|| "validator must be a string".to_owned())?;
            Some(
                Validator::from_name(validator_name)
                    .ok_or_else(|| format!("validator must be one of {:?}", Validator::NAMES))?,
            )
        }
    };
    let priority = match object.get("priority") {
        None | Some(Value::Null) => 0,
        Some(entry) => entry
            .as_i64()
            .and_then(|number| i16::try_from(number).ok())
            .ok_or_else(|| "priority must be in -32768..=32767".to_owned())?,
    };
    let stage = match object.get("stage") {
        None | Some(Value::Null) => 0,
        Some(entry) => entry
            .as_u64()
            .filter(|stage| *stage <= 3)
            .map(|stage| stage as u8)
            .ok_or_else(|| "stage must be in 0..=3".to_owned())?,
    };
    let label = opt_str(value, "label")?;
    let allow_prefixes = opt_strings(value, "allow_prefixes")?.unwrap_or_default();
    let allow_exact = opt_strings(value, "allow_exact")?.unwrap_or_default();
    let allow_case_insensitive = bool_field(value, "allow_case_insensitive", false)?;
    let replace = match object.get("replace") {
        None | Some(Value::Null) => default_replace.clone(),
        Some(entry) => parse_replace(entry)?,
    };
    let kind = match kind_name {
        "builtin" => {
            let builtin_name = object
                .get("builtin")
                .and_then(Value::as_str)
                .ok_or_else(|| "a builtin rule needs a builtin name".to_owned())?;
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(builtin_name)
                    .ok_or_else(|| format!("unknown builtin {builtin_name:?}"))?,
            }
        }
        "prefix" => RuleSpecKind::Prefix {
            prefixes: opt_strings(value, "prefixes")?.unwrap_or_default(),
            min_tail: opt_usize(value, "min_tail")?.unwrap_or(8),
            max_tail: opt_usize(value, "max_tail")?,
            maximal: nullable_bool_field(value, "maximal", true)?,
            tail_charset: named_field(
                value,
                "tail_charset",
                &Charset::NAMES,
                Charset::from_name,
                Charset::Token,
            )?,
            case_insensitive: nullable_bool_field(value, "case_insensitive", false)?,
            left: named_field(
                value,
                "left_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::Token,
            )?,
            right: named_field(
                value,
                "right_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::None,
            )?,
            escape_carveouts: nullable_bool_field(value, "escape_carveouts", false)?,
        },
        "kv" => RuleSpecKind::Kv {
            keys: opt_strings(value, "keys")?.unwrap_or_default(),
            key_match: named_field(
                value,
                "key_match",
                &KeyMatch::NAMES,
                KeyMatch::from_name,
                KeyMatch::Exact,
            )?,
            separators: opt_str(value, "separators")?.unwrap_or_else(|| "._-".to_owned()),
            anchors: match opt_strings(value, "anchors")? {
                None => vec![Anchor::Query, Anchor::Conninfo],
                Some(names) => names
                    .iter()
                    .map(|name| {
                        Anchor::from_name(name).ok_or_else(|| format!("unknown anchor {name:?}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            },
            allow_spaces: nullable_bool_field(value, "allow_spaces", false)?,
            quote_modes: match opt_strings(value, "quote_modes")? {
                None => vec![QuoteMode::Single, QuoteMode::Double, QuoteMode::Unquoted],
                Some(names) => names
                    .iter()
                    .map(|name| {
                        QuoteMode::from_name(name)
                            .ok_or_else(|| format!("unknown quote mode {name:?}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            },
            case_insensitive: nullable_bool_field(value, "case_insensitive", true)?,
            split_camel_case: nullable_bool_field(value, "split_camel_case", false)?,
            separator_equivalence: nullable_bool_field(value, "separator_equivalence", false)?,
            case_fold: named_field(
                value,
                "case_fold",
                &KeyCaseFold::NAMES,
                KeyCaseFold::from_name,
                KeyCaseFold::Ascii,
            )?,
            preserve_key: nullable_bool_field(value, "preserve_key", true)?,
        },
        "literals" => RuleSpecKind::Literals {
            literals: opt_strings(value, "literals")?.unwrap_or_default(),
            case_insensitive: bool_field(value, "case_insensitive", false)?,
            left: named_field(
                value,
                "left_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::None,
            )?,
            right: named_field(
                value,
                "right_boundary",
                &Boundary::NAMES,
                Boundary::from_name,
                Boundary::None,
            )?,
        },
        other => {
            return Err(format!(
                "the contract loader does not support redactor rule kind {other:?}"
            ));
        }
    };
    Ok(RuleSpec {
        name,
        label,
        priority,
        stage,
        validator,
        allow_prefixes,
        allow_exact,
        allow_case_insensitive,
        replace: Some(replace),
        kind,
    })
}

fn parse_fold_mode(options: &Value) -> Result<Option<FoldMode>, String> {
    match options.get("fold_mode") {
        None => Ok(None),
        Some(entry) => {
            let name = entry
                .as_str()
                .ok_or_else(|| "fold_mode must be a string".to_owned())?;
            FoldMode::from_name(name)
                .map(Some)
                .ok_or_else(|| format!("unknown fold_mode {name:?}"))
        }
    }
}

fn parse_redactor_options(options: &Value) -> Result<(Replace, CompiledRedactorOptions), String> {
    let default_replace = match options.get("default_replace") {
        None | Some(Value::Null) => Replace::Literal("***".to_owned()),
        Some(entry) => parse_replace(entry)?,
    };
    let mut parsed = CompiledRedactorOptions::default();
    parsed.salt = opt_str(options, "salt")?;
    parsed.max_spans = opt_usize(options, "max_spans")?;
    parsed.max_input_chars = opt_usize(options, "max_input_chars")?;
    parsed.limit_policy = parse_limit_policy(options)?;
    parsed.max_rounds = match options.get("max_rounds") {
        None => 1,
        Some(entry) => entry
            .as_u64()
            .and_then(|number| usize::try_from(number).ok())
            .ok_or_else(|| "max_rounds must be an integer".to_owned())?,
    };
    Ok((default_replace, parsed))
}

fn parse_key_matcher_options(spec: &Value) -> Result<KeyMatcherOptions, String> {
    let mut options = KeyMatcherOptions::default();
    options.mode = named_field(
        spec,
        "match_mode",
        &KeyMode::NAMES,
        KeyMode::from_name,
        KeyMode::Segment,
    )?;
    if let Some(separators) = opt_str(spec, "separators")? {
        options.separators = separators;
    }
    options.case_insensitive = bool_field(spec, "case_insensitive", true)?;
    options.case_fold = named_field(
        spec,
        "case_fold",
        &KeyCaseFold::NAMES,
        KeyCaseFold::from_name,
        KeyCaseFold::Ascii,
    )?;
    options.split_camel_case = bool_field(spec, "split_camel_case", false)?;
    options.separator_equivalence = bool_field(spec, "separator_equivalence", false)?;
    Ok(options)
}

fn parse_key_limit_policy(spec: &Value) -> Result<KeyMatcherLimitPolicy, String> {
    named_field(
        spec,
        "on_limit_exceeded",
        &KeyMatcherLimitPolicy::NAMES,
        KeyMatcherLimitPolicy::from_name,
        KeyMatcherLimitPolicy::Throw,
    )
}

fn parse_salt(options: &Value) -> Result<String, String> {
    opt_str(options, "salt")?
        .ok_or_else(|| "the corpus case requires an explicit salt option".to_owned())
}

fn check_error_canaries(case: &Case, message: &str) {
    for needle in &case.must_not_contain {
        assert!(
            !message.contains(needle),
            "{}: canary {needle:?} leaked into the error message",
            case.id
        );
    }
}

fn check_error_message(case: &Case, kind: &str, message: &str) {
    let expected = case
        .expected_error_kind
        .as_deref()
        .expect("an error case declares expected_error_kind");
    assert_eq!(
        kind, expected,
        "{}: unexpected refusal kind: {}",
        case.id, message
    );
    check_error_canaries(case, message);
}

fn check_error_case(case: &Case, error: &RedactorError) {
    check_error_message(case, error.kind().as_str(), error.message());
}

fn portable_boundary_adapter_diagnostic(case: &Case) -> Option<&'static str> {
    if case.expected_error_kind.as_deref() != Some("refused") {
        return None;
    }
    match case.id.as_str() {
        "unknown-builtin-refuses" => Some("unknown builtin \"log:not-a-preset\""),
        "redactor-null-round-budget-refuses" => Some("max_rounds must be an integer"),
        _ => None,
    }
}

fn parse_or_expected_refusal<T>(case: &Case, parsed: Result<T, String>) -> Option<T> {
    match parsed {
        Ok(value) => Some(value),
        Err(err) => {
            let Some(expected_diagnostic) = portable_boundary_adapter_diagnostic(case) else {
                panic!("{}: adapter parse failure: {err}", case.id);
            };
            assert_eq!(
                err, expected_diagnostic,
                "{}: unexpected adapter diagnostic",
                case.id
            );
            check_error_canaries(case, &err);
            None
        }
    }
}

fn check_text_case(case: &Case, output: &str) {
    assert_eq!(
        output,
        case.expected_text.as_deref().unwrap(),
        "{}",
        case.id
    );
    for needle in &case.must_not_contain {
        assert!(
            !output.contains(needle),
            "{}: canary {needle:?} survived the scrub",
            case.id
        );
    }
    for kept in &case.must_preserve {
        assert!(output.contains(kept), "{}: {kept:?} was lost", case.id);
    }
}

fn char_slice(text: &str, start: usize, end: usize) -> String {
    let length = end
        .checked_sub(start)
        .unwrap_or_else(|| panic!("span {start}..{end} is inverted"));
    text.chars().skip(start).take(length).collect()
}

fn byte_to_char_index(text: &str, byte: usize) -> usize {
    text.get(..byte)
        .unwrap_or_else(|| panic!("span byte offset {byte} is not a char boundary"))
        .chars()
        .count()
}

fn expected_report_span(
    input: &str,
    start: usize,
    end: usize,
    name: String,
    label: Option<String>,
) -> ExpectedReportSpan {
    ExpectedReportSpan {
        start,
        end,
        name,
        label,
        slice: char_slice(input, start, end),
    }
}

fn secret_report_redacted(summary: &tors::secret_impl::SecretReport) -> BTreeMap<String, usize> {
    SecretKind::ALL
        .iter()
        .zip(summary.kind_counts.iter().copied())
        .filter(|&(_, count)| count > 0)
        .map(|(kind, count)| (kind.name().to_owned(), count))
        .collect()
}

fn secret_report_spans(
    input: &str,
    summary: &tors::secret_impl::SecretReport,
) -> Vec<ExpectedReportSpan> {
    summary
        .spans
        .iter()
        .map(|span| {
            let start = byte_to_char_index(input, span.start);
            let end = byte_to_char_index(input, span.end);
            expected_report_span(input, start, end, span.kind.name().to_owned(), None)
        })
        .collect()
}

fn pii_report_redacted(summary: &pii_impl::ScrubReport) -> BTreeMap<String, usize> {
    let mut redacted = BTreeMap::new();
    if summary.email_count > 0 {
        redacted.insert("contact_email".to_owned(), summary.email_count);
    }
    if summary.phone_count > 0 {
        redacted.insert("contact_phone".to_owned(), summary.phone_count);
    }
    let keys_total: usize = summary.key_counts.iter().sum();
    if keys_total > 0 {
        redacted.insert("api_keys".to_owned(), keys_total);
    }
    for (family, &count) in pii_impl::KeyFamily::ALL
        .iter()
        .zip(summary.key_counts.iter())
    {
        if count > 0 {
            redacted.insert(family.name().to_owned(), count);
        }
    }
    for (rule, &count) in StructuredRule::ALL
        .iter()
        .zip(summary.structured_counts.iter())
    {
        if count > 0 {
            redacted.insert(rule.name().to_owned(), count);
        }
    }
    redacted
}

fn pii_report_skipped(summary: &pii_impl::ScrubReport) -> BTreeMap<String, usize> {
    pii_impl::KeyFamily::ALL
        .iter()
        .zip(summary.skipped_counts.iter().copied())
        .filter(|&(_, count)| count > 0)
        .map(|(family, count)| (family.name().to_owned(), count))
        .collect()
}

fn pii_report_spans(input: &str, summary: &pii_impl::ScrubReport) -> Vec<ExpectedReportSpan> {
    summary
        .spans
        .iter()
        .map(|span| {
            let start = byte_to_char_index(input, span.start);
            let end = byte_to_char_index(input, span.end);
            expected_report_span(input, start, end, span.kind.report_name().to_owned(), None)
        })
        .collect()
}

fn redactor_report_spans(input: &str, spans: &[SpanInfo]) -> Vec<ExpectedReportSpan> {
    spans
        .iter()
        .map(|span| {
            expected_report_span(
                input,
                span.start,
                span.end,
                span.rule.clone(),
                Some(span.label.clone()),
            )
        })
        .collect()
}

fn run_case(case: &Case) {
    match case.operation.as_str() {
        "scrub_log_text" => {
            let parsed = (|| {
                let rules = parse_log_rules(&case.spec)?;
                let max = opt_usize(&case.options, "max_input_chars")?;
                let policy = parse_limit_policy(&case.options)?;
                Ok((rules, max, policy))
            })();
            let Some((rules, max, policy)) = parse_or_expected_refusal(case, parsed) else {
                return;
            };
            let result = if has_limit_options(&case.options) {
                scrub_log_text_with_limit(&case.input, rules, max, &policy)
                    .map(|output| output.into_owned())
            } else {
                Ok(scrub_log_text(&case.input, rules).into_owned())
            };
            if case.expected_error_kind.is_some() {
                let error = result.expect_err(&format!("{}: expected a refusal", case.id));
                check_error_case(case, &error);
            } else {
                let output = result.unwrap_or_else(|err| panic!("{}: {err}", case.id));
                check_text_case(case, &output);
            }
        }
        "scrub_secrets" => {
            let parsed = (|| {
                let rules = parse_secret_rules(&case.spec)?;
                let salt = parse_salt(&case.options)?;
                let max = opt_usize(&case.options, "max_input_chars")?;
                let policy = parse_limit_policy(&case.options)?;
                Ok((rules, salt, max, policy))
            })();
            let Some((rules, salt, max, policy)) = parse_or_expected_refusal(case, parsed) else {
                return;
            };
            let result = if has_limit_options(&case.options) {
                scrub_secrets_with_limit(&case.input, rules, &salt, max, &policy)
                    .map(|output| output.into_owned())
            } else {
                Ok(scrub_secrets(&case.input, rules, &salt).into_owned())
            };
            if case.expected_error_kind.is_some() {
                let error = result.expect_err(&format!("{}: expected a refusal", case.id));
                check_error_case(case, &error);
            } else {
                let output = result.unwrap_or_else(|err| panic!("{}: {err}", case.id));
                check_text_case(case, &output);
                if let Some(expected) = &case.expected_report {
                    let report = if max.is_some() {
                        scrub_secrets_report_with_limit(&case.input, rules, &salt, max)
                            .unwrap_or_else(|err| panic!("{}: {}", case.id, err.message()))
                    } else {
                        scrub_secrets_report(&case.input, rules, &salt)
                    };
                    assert_eq!(
                        Some(report.text.as_str()),
                        case.expected_text.as_deref(),
                        "{}: report text",
                        case.id
                    );
                    if let Some(expected_redacted) = &expected.redacted {
                        assert_eq!(
                            &secret_report_redacted(&report),
                            expected_redacted,
                            "{}: report redacted",
                            case.id
                        );
                    }
                    if let Some(expected_spans) = &expected.spans {
                        assert_eq!(
                            &secret_report_spans(&case.input, &report),
                            expected_spans,
                            "{}: report spans",
                            case.id
                        );
                    }
                }
            }
        }
        "scrub_pii" => {
            let parsed = (|| {
                let rules = parse_pii_rules(&case.spec)?;
                let salt = parse_salt(&case.options)?;
                let max = opt_usize(&case.options, "max_input_chars")?;
                let policy = parse_limit_policy(&case.options)?;
                Ok((rules, salt, max, policy))
            })();
            let Some((rules, salt, max, policy)) = parse_or_expected_refusal(case, parsed) else {
                return;
            };
            let result = if has_limit_options(&case.options) {
                pii_impl::scrub_pii_with_limit(&case.input, rules, &salt, max, &policy)
                    .map(|output| output.into_owned())
            } else {
                Ok(pii_impl::scrub_pii(&case.input, rules, &salt).into_owned())
            };
            if case.expected_error_kind.is_some() {
                let error = result.expect_err(&format!("{}: expected a refusal", case.id));
                check_error_case(case, &error);
            } else {
                let output = result.unwrap_or_else(|err| panic!("{}: {err}", case.id));
                check_text_case(case, &output);
                if let Some(expected) = &case.expected_report {
                    let report = if max.is_some() {
                        pii_impl::scrub_pii_report_with_limit(&case.input, rules, &salt, max)
                            .unwrap_or_else(|err| panic!("{}: {}", case.id, err.message()))
                    } else {
                        pii_impl::scrub_pii_report(&case.input, rules, &salt)
                    };
                    assert_eq!(
                        Some(report.text.as_str()),
                        case.expected_text.as_deref(),
                        "{}: report text",
                        case.id
                    );
                    if let Some(expected_redacted) = &expected.redacted {
                        assert_eq!(
                            &pii_report_redacted(&report),
                            expected_redacted,
                            "{}: report redacted",
                            case.id
                        );
                    }
                    if let Some(expected_skipped) = &expected.skipped {
                        assert_eq!(
                            &pii_report_skipped(&report),
                            expected_skipped,
                            "{}: report skipped",
                            case.id
                        );
                    }
                    if let Some(expected_spans) = &expected.spans {
                        assert_eq!(
                            &pii_report_spans(&case.input, &report),
                            expected_spans,
                            "{}: report spans",
                            case.id
                        );
                    }
                }
            }
        }
        "redactor" => {
            let parsed = (|| -> Result<(Vec<RuleSpec>, CompiledRedactorOptions, Option<FoldMode>), String> {
                let (default_replace, options) = parse_redactor_options(&case.options)?;
                let fold_mode = parse_fold_mode(&case.options)?;
                let specs = case
                    .spec
                    .as_array()
                    .ok_or_else(|| "redactor spec must be a list".to_owned())?
                    .iter()
                    .map(|rule| parse_redactor_rule(rule, &default_replace))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((specs, options, fold_mode))
            })();
            let Some((specs, options, fold_mode)) = parse_or_expected_refusal(case, parsed) else {
                return;
            };
            let compiled = CompiledRedactor::compile_with_options(specs, options);
            if case.expected_error_kind.is_some() {
                let error = match compiled {
                    Err(error) => error,
                    Ok(redactor) => {
                        let result = match fold_mode {
                            Some(mode) => redactor.scrub_folded(
                                &case.input,
                                mode,
                                mode.folds_fullstop(),
                                None,
                            ),
                            None => redactor.scrub(&case.input),
                        };
                        result
                            .err()
                            .unwrap_or_else(|| panic!("{}: expected a refusal", case.id))
                    }
                };
                check_error_case(case, &error);
            } else {
                let redactor =
                    compiled.unwrap_or_else(|err| panic!("{}: {}", case.id, err.message()));
                let output = match fold_mode {
                    Some(mode) => {
                        redactor.scrub_folded(&case.input, mode, mode.folds_fullstop(), None)
                    }
                    None => redactor.scrub(&case.input),
                }
                .unwrap_or_else(|err| panic!("{}: {}", case.id, err.message()));
                check_text_case(case, &output);
                if let Some(expected_spans) = &case.expected_spans {
                    let actual: Vec<ExpectedSpan> = redactor
                        .find_spans(&case.input, true)
                        .unwrap_or_else(|err| panic!("{}: {}", case.id, err.message()))
                        .into_iter()
                        .map(
                            |SpanInfo {
                                 start,
                                 end,
                                 rule,
                                 label,
                             }| ExpectedSpan {
                                start,
                                end,
                                rule,
                                label,
                            },
                        )
                        .collect();
                    assert_eq!(&actual, expected_spans, "{}", case.id);
                }
                if let Some(expected) = &case.expected_report {
                    if expected.counts.is_some() || expected.spans.is_some() {
                        let report = redactor
                            .scrub_report(&case.input)
                            .unwrap_or_else(|err| panic!("{}: {}", case.id, err.message()));
                        if fold_mode.is_none() {
                            assert_eq!(
                                Some(report.text.as_str()),
                                case.expected_text.as_deref(),
                                "{}: report text",
                                case.id
                            );
                        }
                        if let Some(expected_counts) = &expected.counts {
                            let reported: BTreeMap<String, usize> =
                                report.counts.iter().cloned().collect();
                            assert_eq!(&reported, expected_counts, "{}: report counts", case.id);
                        }
                        if let Some(expected_spans) = &expected.spans {
                            assert_eq!(
                                &redactor_report_spans(&case.input, &report.spans),
                                expected_spans,
                                "{}: report spans",
                                case.id
                            );
                            let found = redactor
                                .find_spans(&case.input, true)
                                .unwrap_or_else(|err| panic!("{}: {}", case.id, err.message()));
                            assert_eq!(
                                &redactor_report_spans(&case.input, &found),
                                expected_spans,
                                "{}: find_spans",
                                case.id
                            );
                        }
                    }
                    if let Some(expected_folded_spans) = &expected.folded_spans {
                        let mode = fold_mode.unwrap_or_else(|| {
                            panic!("{}: folded_spans needs a fold_mode option", case.id)
                        });
                        let found = redactor
                            .find_spans_folded(&case.input, mode, mode.folds_fullstop(), None, true)
                            .unwrap_or_else(|err| panic!("{}: {}", case.id, err.message()));
                        assert_eq!(
                            &redactor_report_spans(&case.input, &found),
                            expected_folded_spans,
                            "{}: find_spans_folded",
                            case.id
                        );
                    }
                }
            }
        }
        "key_matcher" => {
            let keys = opt_strings(&case.spec, "keys")
                .unwrap_or_else(|err| panic!("{}: {err}", case.id))
                .unwrap_or_default();
            let exact_keys = opt_strings(&case.spec, "exact_keys")
                .unwrap_or_else(|err| panic!("{}: {err}", case.id))
                .unwrap_or_default();
            let options = parse_key_matcher_options(&case.spec)
                .unwrap_or_else(|err| panic!("{}: {err}", case.id));
            let matcher = CompiledKeyMatcher::compile_with_options(keys, exact_keys, options)
                .unwrap_or_else(|err| panic!("{}: {}", case.id, err.message()));
            let max = opt_usize(&case.spec, "max_input_chars")
                .unwrap_or_else(|err| panic!("{}: {err}", case.id));
            let policy = parse_key_limit_policy(&case.spec)
                .unwrap_or_else(|err| panic!("{}: {err}", case.id));
            let limited = tors::redactor_impl::LimitedKeyMatcher::new(matcher, max, policy);
            let matched = limited
                .matching_key(&case.input)
                .unwrap_or_else(|err| panic!("{}: {}", case.id, err.message()))
                .map(str::to_owned);
            let expected_match = case
                .expected_match
                .as_ref()
                .unwrap_or_else(|| panic!("{}: expected_match is required", case.id))
                .clone();
            assert_eq!(matched, expected_match, "{}", case.id);
            let sensitive = limited
                .is_sensitive(&case.input)
                .unwrap_or_else(|err| panic!("{}: {}", case.id, err.message()));
            assert_eq!(
                sensitive,
                case.expected_sensitive
                    .unwrap_or_else(|| panic!("{}: expected_sensitive is required", case.id)),
                "{}",
                case.id
            );
        }
        other => panic!("{}: unhandled operation {other:?}", case.id),
    }
}

#[cfg(not(feature = "fold"))]
fn fold_mode_available(case: &Case) -> bool {
    case.options.get("fold_mode").is_none_or(|mode| {
        mode.as_str()
            .is_some_and(|name| FoldMode::from_name(name).is_some())
    })
}

#[test]
fn runs_the_shared_redaction_contract_corpus() {
    let schema = schema_json();
    let documents = corpus_documents(&schema);
    let cases = validate_corpus(&schema, &documents).unwrap_or_else(|err| panic!("{err}"));
    assert!(!cases.is_empty());
    let mut ids = BTreeSet::new();
    for case in &cases {
        assert!(ids.insert(case.id.clone()), "duplicate id {}", case.id);
    }
    let mut executed = 0;
    for case in &cases {
        #[cfg(not(feature = "fold"))]
        if !fold_mode_available(case) {
            continue;
        }
        if case.surfaces.iter().any(|surface| surface == "rust") {
            run_case(case);
            executed += 1;
        }
    }
    assert!(executed > 0);
}

#[test]
fn portable_specs_reject_inapplicable_fields_and_wrong_typed_replacements() {
    let default_replace = Replace::Literal("***".to_owned());
    let rule = serde_json::json!({
        "kind": "builtin",
        "name": "builtin",
        "builtin": "log:default",
        "keys": ["not-valid-for-a-builtin"]
    });
    let error = match parse_redactor_rule(&rule, &default_replace) {
        Ok(_) => panic!("an inapplicable rule field was accepted"),
        Err(error) => error,
    };
    assert!(error.contains("keys"), "{error}");

    let replace = serde_json::json!({"mode": "drop", "value": "not-valid-for-drop"});
    let error = parse_replace(&replace).unwrap_err();
    assert!(error.contains("value"), "{error}");

    for replace in [
        serde_json::json!({"mode": "token", "prefix": 42}),
        serde_json::json!({"mode": "mask_capture", "mask": 42}),
    ] {
        let error = parse_replace(&replace).unwrap_err();
        assert!(error.contains("must be a string"), "{error}");
    }
}

fn check_standalone_rule_adapter_failure(domain: &str, spec: Value, expected_diagnostic: &str) {
    let schema = schema_json();
    let mut documents = corpus_documents(&schema);
    let case_value = &mut documents.get_mut(domain).unwrap()["cases"][0];
    let id = case_value["id"].as_str().unwrap().to_owned();
    case_value["spec"] = spec;
    let case_object = case_value.as_object_mut().unwrap();
    case_object.remove("expected_text");
    case_object.insert(
        "expected_error_kind".to_owned(),
        Value::String("refused".to_owned()),
    );
    let cases = validate_corpus(&schema, &documents).unwrap();
    let case = cases.iter().find(|case| case.id == id).unwrap();

    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_case(case)))
        .expect_err("an adapter parse failure must panic instead of passing as a refusal");
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap_or("");
    assert!(
        message.contains(&id),
        "adapter failure panic did not name {id:?}: {message}"
    );
    assert!(
        message.contains(expected_diagnostic),
        "adapter failure panic lacked {expected_diagnostic:?}: {message}"
    );
}

#[test]
fn log_rule_parse_errors_panic_as_adapter_failures() {
    check_standalone_rule_adapter_failure(
        "headers",
        serde_json::json!(["not-a-rule"]),
        "unknown log rule \"not-a-rule\"",
    );
}

#[test]
fn secret_rule_parse_errors_panic_as_adapter_failures() {
    check_standalone_rule_adapter_failure(
        "secrets",
        serde_json::json!(["not-a-rule"]),
        "unknown secret rule \"not-a-rule\"",
    );
}

#[test]
fn pii_rule_parse_errors_panic_as_adapter_failures() {
    check_standalone_rule_adapter_failure(
        "pii",
        serde_json::json!({"rules": ["not-a-rule"]}),
        "unknown pii rule \"not-a-rule\"",
    );
}

#[test]
fn shared_schema_validator_rejects_corpus_drift() {
    let schema = schema_json();
    let mut base = corpus_documents(&schema);
    base.get_mut("headers").unwrap()["reserved_ids"] = serde_json::json!(["synthetic-reserved-id"]);

    let mut documents = base.clone();
    documents.get_mut("headers").unwrap()["extra"] = Value::Bool(true);
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("unknown fields"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("headers").unwrap()["cases"][0]["unexpected"] = Value::Bool(true);
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("unknown fields"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("headers").unwrap()["cases"][0]
        .as_object_mut()
        .unwrap()
        .remove("input");
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("missing required fields"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("headers").unwrap()["cases"][0]["operation"] =
        Value::String("key_matcher".to_owned());
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("not allowed"), "{error}");

    let mut documents = base.clone();
    let duplicate = documents["headers"]["cases"][0]["id"].clone();
    documents.get_mut("uri").unwrap()["cases"][0]["id"] = duplicate;
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("duplicate"), "{error}");

    let reserved = base["headers"]["reserved_ids"][0].clone();
    let mut documents = base.clone();
    documents.get_mut("uri").unwrap()["reserved_ids"]
        .as_array_mut()
        .unwrap()
        .push(reserved);
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("duplicate"), "{error}");

    let reserved = base["headers"]["reserved_ids"][0].clone();
    let mut documents = base.clone();
    documents.get_mut("uri").unwrap()["cases"][0]["id"] = reserved;
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("duplicate"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("headers").unwrap()["cases"][0]["surfaces"]
        .as_array_mut()
        .unwrap()
        .push(Value::String("ruby".to_owned()));
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("unsupported surfaces"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("headers").unwrap()["cases"][0]["options"]["cap"] = Value::from(1);
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("unknown options"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("redactor").unwrap()["cases"][0]["options"]["fold_mode"] =
        Value::String("not-a-mode".to_owned());
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("fold_mode"), "{error}");

    for invalid in [Value::String(String::new()), Value::from(1)] {
        let mut documents = base.clone();
        documents.get_mut("redactor").unwrap()["cases"][0]["options"]["fold_mode"] = invalid;
        let error = validate_corpus(&schema, &documents).unwrap_err();
        assert!(error.contains("fold_mode"), "{error}");
    }

    let mut documents = base.clone();
    let spans_index = {
        let cases = documents["redactor"]["cases"].as_array().unwrap();
        cases
            .iter()
            .position(|case| case["id"] == "literals-template-with-spans")
            .expect("a redactor case with expected_spans")
    };
    documents.get_mut("redactor").unwrap()["cases"][spans_index]["options"]["fold_mode"] =
        Value::String("nfkc_renderless".to_owned());
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("fold_mode"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("secrets").unwrap()["cases"][0]["options"]
        .as_object_mut()
        .unwrap()
        .remove("salt");
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("required option"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("headers").unwrap()["cases"][0]["expected_error_kind"] =
        Value::String("input_limit_exceeded".to_owned());
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("exactly one"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("headers").unwrap()["cases"][0]["must_preserve"] = serde_json::json!([""]);
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("non-empty"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("headers").unwrap()["cases"][0]["must_preserve"] = serde_json::json!(["%%"]);
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("non-empty"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("headers").unwrap()["cases"][0]["surfaces"] = serde_json::json!([]);
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("non-empty"), "{error}");

    let mut documents = base.clone();
    documents.get_mut("headers").unwrap()["cases"][0]["expected_spans"] = serde_json::json!([]);
    let error = validate_corpus(&schema, &documents).unwrap_err();
    assert!(error.contains("redactor"), "{error}");

    let mut unknown_expectation = schema.clone();
    unknown_expectation["operations"]["key_matcher"]["expectation"] =
        Value::String("unknown".to_owned());
    let error = validate_corpus(&unknown_expectation, &base).unwrap_err();
    assert!(error.contains("unknown expectation mode"), "{error}");
}

#[cfg(feature = "fold")]
#[test]
fn fold_parity_fixture_holds_across_core_fold_and_source_slices() {
    let matrix: Value =
        serde_json::from_str(include_str!("fold_parity.json")).expect("fold parity parses");
    let cases = matrix["cases"].as_array().expect("fold parity cases");
    assert!(!cases.is_empty(), "the fold parity fixture has cases");

    fn expected_offsets(value: &Value, context: &str) -> Option<Vec<usize>> {
        match value {
            Value::Null => None,
            Value::Array(items) => Some(
                items
                    .iter()
                    .map(|item| {
                        item.as_u64()
                            .and_then(|entry| usize::try_from(entry).ok())
                            .unwrap_or_else(|| panic!("{context} offset must be an integer"))
                    })
                    .collect(),
            ),
            _ => panic!("{context} must be null or a list"),
        }
    }

    fn pair(value: &Value, context: &str) -> (usize, usize) {
        let items = value.as_array().expect("a span pair");
        assert_eq!(items.len(), 2, "{context} has two endpoints");
        (
            items[0].as_u64().expect("a start") as usize,
            items[1].as_u64().expect("an end") as usize,
        )
    }

    for case in cases {
        let name = case["name"].as_str().expect("a case name");
        let text = case["text"].as_str().expect("a source text");
        let mode_name = case["mode"].as_str().expect("a mode");
        let mode = tors::fold_impl::FoldMode::from_name(mode_name)
            .unwrap_or_else(|| panic!("case {name}: unknown mode {mode_name:?}"));
        let options = tors::fold_impl::FoldOptions::new()
            .with_casefold(case["casefold"].as_bool().unwrap_or(false))
            .with_collapse_whitespace(case["collapse_whitespace"].as_bool().unwrap_or(false))
            .with_fold_typographic(case["fold_typographic"].as_bool().unwrap_or(false));
        let folded = tors::fold_impl::fold_with_options(text, mode, &options)
            .unwrap_or_else(|error| panic!("case {name}: fold refused: {error}"));
        assert_eq!(
            folded.text.as_ref(),
            case["folded"].as_str().expect("a folded text"),
            "case {name}: folded text"
        );
        assert_eq!(
            folded.chars,
            folded.text.chars().count(),
            "case {name}: folded char count"
        );
        let origins = expected_offsets(&case["origins"], &format!("case {name} origins"));
        let origin_ends =
            expected_offsets(&case["origin_ends"], &format!("case {name} origin_ends"));
        assert_eq!(folded.origins, origins, "case {name}: origins");
        assert_eq!(folded.origin_ends, origin_ends, "case {name}: origin ends");

        for (index, span) in case["unfold"]
            .as_array()
            .expect("a span list")
            .iter()
            .enumerate()
        {
            let context = format!("case {name} span {index}");
            let (start, end) = pair(&span["folded_codepoints"], &context);
            let expected_source = pair(&span["source_codepoints"], &context);
            let mapped = match folded.origins.as_deref() {
                None => (start, end),
                Some(origins) => {
                    let source_end = folded
                        .origin_ends
                        .as_deref()
                        .map_or(origins[end - 1] + 1, |ends| ends[end - 1]);
                    (origins[start], source_end)
                }
            };
            assert_eq!(mapped, expected_source, "{context}: mapped source");
            assert_eq!(
                char_slice(text, mapped.0, mapped.1),
                span["slice"].as_str().expect("a slice"),
                "{context}: mapped source slice"
            );
        }
    }
}
