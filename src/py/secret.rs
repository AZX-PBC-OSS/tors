use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyString};
use pyo3::{Py, PyAny};

use crate::py::_borrow::{
    borrow_str_surrogate_safe, detached_try_transform_surrogate_safe, parse_rule_selection,
    quoted_names,
};
use crate::py::_limit::{
    check_scrub_limit_pre_borrow, extract_max_input_chars_index, parse_limit_policy,
    refuse_report_limit_pre_borrow, resolve_max_input_chars, value_error,
};
use crate::secret_impl::{self, SecretKind, SecretRules};

/// The `rules=` parameter's accepted spellings, the same
/// closed-set-of-strings convention as `scrub_log_text`'s (anything
/// else is a `ValueError` naming the accepted set). `None` and
/// `"default"` both select the high-precision `SECRET_RULES_DEFAULT`;
/// `"all"` adds the opt-in bare-40-hex and truncated-PEM lanes; a
/// sequence selects exactly the rule names it lists. Duplicates dedupe
/// and caller order is irrelevant, so the parse folds the names straight
/// into the rule bits.
fn parse_secret_rules(function: &str, rules: Option<&Bound<'_, PyAny>>) -> PyResult<SecretRules> {
    parse_rule_selection(
        function,
        rules,
        secret_impl::SECRET_RULES_DEFAULT,
        secret_impl::SECRET_RULES_ALL,
        |other| {
            PyValueError::new_err(format!(
                "{function}: rules must be 'default', 'all', a sequence of \
                 rule names, or None, not {other:?}"
            ))
        },
        |names| fold_secret_rules(function, names),
    )
}

/// Fold a sequence of rule names into the bit set, the unknown name a
/// `ValueError` naming the accepted set (spelled from the canonical
/// `SECRET_RULE_NAMES`, so the message can never drift from the rule
/// set).
fn fold_secret_rules(function: &str, names: &[String]) -> PyResult<SecretRules> {
    let mut set = SecretRules::EMPTY;
    for name in names {
        let Some(bit) = SecretRules::from_name(name) else {
            let accepted = quoted_names(&secret_impl::SECRET_RULE_NAMES);
            return Err(PyValueError::new_err(format!(
                "{function}: rules must be one of ({accepted}), not {name:?}"
            )));
        };
        set |= bit;
    }
    Ok(set)
}

/// `tors.scrub_secrets`: replace secret-token material — AWS access
/// keys, Slack tokens, Stripe keys, the prefixed GitHub tokens and
/// fine-grained PATs, PEM private-key blocks, and the major-service
/// vendor grammars (Airtable, SendGrid, Standard Webhooks/Stripe,
/// Hugging Face, Groq, npm, PyPI) — inside free text with correlation
/// tokens, in one GIL-released pass. The token shape is the keys rule's
/// own:
/// `<head>~<digest>` where the head is the match's non-secret prefix
/// verbatim (`AKIA`, `xoxb`, `sk_live_`, `ghp_`) or a constant when the
/// grammar has none (`github` for the legacy 40-hex class, `PEM` for
/// the block span), and `<digest>` is the first 12 hex chars of
/// `sha256(salt + match)`. `salt=None` resolves to tors's documented
/// default `"tors/scrub_secrets/v1"` tag (a third domain-separation
/// tag: a secret digest never aliases a `scrub_pii` digest at the
/// default settings); a KNOWN salt still leaves candidate-list
/// confirmation possible — the tokens are redaction, not
/// pseudonymization crypto.
///
/// The five core grammars are cited vendor shapes (AWS's access-key-ID
/// example spelling, Slack's documented prefixes and section
/// structure, Stripe's six live/test prefixes, GitHub's token-format
/// post's five prefixes, RFC 7468 PEM framing), each a hand-rolled
/// single-pass scanner with anchored
/// boundaries; the major-service grammars that share their canonical
/// spelling with the keys rule (`pii_impl::KeyGrammar`) join them — see
/// `src/secret_impl.rs` for the full pins and the
/// per-grammar false-positive posture (prefix + length classes are
/// intentionally recall-biased; the opt-in legacy 40-hex class matches
/// every clean 40-char hex run, SHA-1s and git commit ids included,
/// which is why `"default"` excludes it).
///
/// `rules=None` and `"default"` run the high-precision set (the
/// prefixed/marker grammars, no bare 40-hex, no truncated PEM);
/// `"all"` adds `github_legacy_token` and `pem_key_truncated`; a
/// sequence selects exactly the names it lists; `rules=[]` is the
/// identity. Identity-return contract:
/// `tors.scrub_secrets(s, rules) is s` exactly when `s` is surrogate-free and
/// no grammar matched (tokens are fixed points, so scrubbing twice is the
/// identity, a stronger contract than `scrub_pii`'s single re-fire corner).
///
/// GIL model: `detached_transform_surrogate_safe`'s shape — the text borrow
/// and the `rules=`/`salt=` validation under the GIL, the whole scan (every
/// grammar walk, every splice, every digest) under one `py.detach`, then
/// either the identity return or the O(output) string marshalling. A lone
/// surrogate (legal in a Python `str`, unencodable as UTF-8) is neutralized
/// 1:1 to `U+FFFD` at that boundary, so the scan is total and its output is
/// always valid UTF-8; a surrogate in `salt=`/`rules=` is still refused.
///
/// `max_input_chars` caps the Unicode scalar values one call accepts and
/// `on_limit_exceeded` picks the answer past it: `"throw"` (the default)
/// raises `ValueError` with `.kind == "input_limit_exceeded"`, while
/// `"redact"` returns `overflow_replacement` (default `"***"`) without
/// reading the text at all. The cap is checked from the `str`'s own length
/// before the UTF-8 borrow, so an oversized text is never copied, and it is
/// enforced for `rules=[]` too.
#[pyfunction(signature = (text, rules = None, *, salt = None, max_input_chars = None, on_limit_exceeded = "throw", overflow_replacement = None))]
pub fn scrub_secrets(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    rules: Option<Bound<'_, PyAny>>,
    salt: Option<&str>,
    max_input_chars: Option<Bound<'_, PyAny>>,
    on_limit_exceeded: &str,
    overflow_replacement: Option<&str>,
) -> PyResult<Py<PyAny>> {
    let max_input_chars = extract_max_input_chars_index(py, max_input_chars)?;
    // Preset/sequence parsing runs through the shared bounded walk
    // (`parse_rule_selection`) so lying `__len__` sequences fail catchably.
    let rules = parse_secret_rules("scrub_secrets", rules.as_ref())?;
    let salt = salt.unwrap_or(secret_impl::SECRETS_DEFAULT_SALT);
    let max_input_chars = resolve_max_input_chars(py, max_input_chars.as_ref())?;
    let limit_policy = parse_limit_policy(py, on_limit_exceeded, overflow_replacement)?;
    if let Some(answer) = check_scrub_limit_pre_borrow(py, &text, max_input_chars, &limit_policy)? {
        return Ok(answer);
    }
    detached_try_transform_surrogate_safe(
        py,
        text,
        move |s, _| {
            secret_impl::scrub_secrets_with_limit(s, rules, salt, max_input_chars, &limit_policy)
        },
        |err| value_error(py, err),
    )
}

/// `tors.scrub_secrets_report`: the same scrub as `tors.scrub_secrets`
/// for the same arguments (`report["text"] == scrub_secrets(...)`,
/// byte-exact), plus the accounting, `scrub_pii_report`'s shape with
/// all three keys present every time: `redacted` (per-kind counts,
/// lowercase names, absent kinds omitted: `aws_access_key`,
/// `slack_token`, `stripe_live`, `stripe_test`, `github_token`,
/// `github_legacy_token`, `pem_private_key`, plus the appended
/// `github_pat`, `airtable_token`, `sendgrid_key`, `webhook_secret`,
/// `huggingface_token`, `groq_key`, `npm_token`, `pypi_token` — the
/// `stripe_key` and `github_token` rules report their
/// environments/classes separately, so the report says WHICH Stripe
/// credential to rotate) and `spans`
/// (ordered by start, codepoint indices into the INPUT text, each
/// `{"type": ..., "start": ..., "end": ...}`). The scan is one pass, so
/// the spans are input coordinates with no offset mapping; a lone
/// surrogate is neutralized 1:1 in characters before the scan, so those
/// indices remain exact character indices into the Python argument. Empty
/// input is the empty accounting: `{"text": "", "redacted": {}, "spans": []}`.
///
/// GIL model: the same single detach as `scrub_secrets` — the whole
/// recorded pass (scan, splice, digests, the byte-to-codepoint span
/// rendering) under one `py.detach`, then the O(output + spans) dict
/// marshalling.
///
/// `max_input_chars` caps the Unicode scalar values one call accepts. A
/// report always refuses an oversized text with `.kind ==
/// "input_limit_exceeded"`: an accounting assembled from a text no grammar
/// examined would describe redactions that never happened.
#[pyfunction(signature = (text, rules = None, *, salt = None, max_input_chars = None))]
pub fn scrub_secrets_report(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    rules: Option<Bound<'_, PyAny>>,
    salt: Option<&str>,
    max_input_chars: Option<Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let max_input_chars = extract_max_input_chars_index(py, max_input_chars)?;
    // The same bounded extraction as `scrub_secrets` (same walk, same
    // cap, the same refusal bytes): the report spelling is the scrub
    // plus accounting, and its boundary must be the scrub's boundary.
    let rules = parse_secret_rules("scrub_secrets_report", rules.as_ref())?;
    let salt = salt.unwrap_or(secret_impl::SECRETS_DEFAULT_SALT);
    let max_input_chars = resolve_max_input_chars(py, max_input_chars.as_ref())?;
    refuse_report_limit_pre_borrow(py, &text, max_input_chars)?;
    let view = borrow_str_surrogate_safe(&text)?;
    let (out_text, kind_counts, char_spans) = py.detach(|| {
        let rep = secret_impl::scrub_secrets_report(view.text(), rules, salt);
        let char_spans = render_char_spans(view.text(), &rep.spans);
        (rep.text, rep.kind_counts, char_spans)
    });
    let redacted = PyDict::new(py);
    for (i, &c) in kind_counts.iter().enumerate() {
        if c > 0 {
            redacted.set_item(SecretKind::ALL[i].name(), c)?;
        }
    }
    let span_dicts: Vec<Bound<'_, PyDict>> = char_spans
        .iter()
        .map(|(kind, start, end)| {
            let span = PyDict::new(py);
            span.set_item("type", kind)?;
            span.set_item("start", start)?;
            span.set_item("end", end)?;
            Ok(span)
        })
        .collect::<PyResult<Vec<_>>>()?;
    let spans = PyList::new(py, span_dicts)?;
    let report = PyDict::new(py);
    report.set_item("text", out_text)?;
    report.set_item("redacted", redacted)?;
    report.set_item("spans", spans)?;
    Ok(report.into_any().unbind())
}

/// Render the report's byte-offset spans as `(type, char_start,
/// char_end)` — the py layer's one shared renderer (`super::
/// render_char_spans`), the same one the `scrub_pii_report` binding
/// runs; this binding's span→name mapping fed in.
fn render_char_spans(text: &str, spans: &[secret_impl::SecretSpan]) -> Vec<(String, usize, usize)> {
    let named = spans
        .iter()
        .map(|s| (s.start, s.end, s.kind.name().to_string()))
        .collect::<Vec<_>>();
    super::render_char_spans(text, &named)
}
