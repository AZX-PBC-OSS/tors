use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyString};
use pyo3::{Py, PyAny};

use crate::py::_borrow::{
    borrow_str_surrogate_safe, bounded_str_list, detached_transform_surrogate_safe,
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
    let Some(any) = rules else {
        return Ok(secret_impl::SECRET_RULES_DEFAULT);
    };
    match any.extract::<&str>() {
        Ok(preset) => {
            return match preset {
                "default" => Ok(secret_impl::SECRET_RULES_DEFAULT),
                "all" => Ok(secret_impl::SECRET_RULES_ALL),
                other => Err(PyValueError::new_err(format!(
                    "{function}: rules must be 'default', 'all', a sequence of \
                     rule names, or None, not {other:?}"
                ))),
            };
        }
        Err(err) if any.is_instance_of::<PyString>() => return Err(err),
        Err(_) => {}
    }
    // The sequence param extracts through the bounded manual walk
    // ([`bounded_str_list`]): pyo3's `Option<Vec<String>>` sizing from a
    // lying `__len__` was the uncatchable capacity-overflow class (the
    // same boundary every scrub here shares).
    let mut names: Vec<String> = Vec::new();
    bounded_str_list(function, "rules", any, |handle| {
        names.push(handle.extract::<&str>()?.to_owned());
        Ok(())
    })?;
    fold_secret_rules(function, &names)
}

/// Fold a sequence of rule names into the bit set, the unknown name a
/// `ValueError` naming the accepted set (spelled from the canonical
/// `SECRET_RULE_NAMES`, so the message can never drift from the rule
/// set).
fn fold_secret_rules(function: &str, names: &[String]) -> PyResult<SecretRules> {
    let mut set = SecretRules::EMPTY;
    for name in names {
        let bit = match name.as_str() {
            "aws_access_key" => SecretRules::AWS_ACCESS_KEY,
            "slack_token" => SecretRules::SLACK_TOKEN,
            "stripe_key" => SecretRules::STRIPE_KEY,
            "github_token" => SecretRules::GITHUB_TOKEN,
            "pem_key" => SecretRules::PEM_KEY,
            "github_pat" => SecretRules::GITHUB_PAT,
            "github_legacy_token" => SecretRules::GITHUB_LEGACY_TOKEN,
            "pem_key_truncated" => SecretRules::PEM_KEY_TRUNCATED,
            "airtable_token" => SecretRules::AIRTABLE_TOKEN,
            "sendgrid_key" => SecretRules::SENDGRID_KEY,
            "webhook_secret" => SecretRules::WEBHOOK_SECRET,
            "huggingface_token" => SecretRules::HUGGINGFACE_TOKEN,
            "groq_key" => SecretRules::GROQ_KEY,
            "npm_token" => SecretRules::NPM_TOKEN,
            "pypi_token" => SecretRules::PYPI_TOKEN,
            other => {
                let accepted = secret_impl::SECRET_RULE_NAMES
                    .iter()
                    .map(|n| format!("'{n}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(PyValueError::new_err(format!(
                    "{function}: rules must be one of ({accepted}), not {other:?}"
                )));
            }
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
#[pyfunction(signature = (text, rules = None, *, salt = None))]
pub fn scrub_secrets(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    rules: Option<Bound<'_, PyAny>>,
    salt: Option<&str>,
) -> PyResult<Py<PyAny>> {
    // The list param extracts through the bounded manual walk
    // ([`bounded_str_list`]): pyo3's `Option<Vec<String>>` sizing from a
    // lying `__len__` was the uncatchable capacity-overflow class (the
    // same boundary every scrub here shares).
    let rules = parse_secret_rules("scrub_secrets", rules.as_ref())?;
    let salt = salt.unwrap_or(secret_impl::SECRETS_DEFAULT_SALT);
    detached_transform_surrogate_safe(py, text, move |s, _| {
        secret_impl::scrub_secrets(s, rules, salt)
    })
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
#[pyfunction(signature = (text, rules = None, *, salt = None))]
pub fn scrub_secrets_report(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    rules: Option<Bound<'_, PyAny>>,
    salt: Option<&str>,
) -> PyResult<Py<PyAny>> {
    // The same bounded extraction as `scrub_secrets` (same walk, same
    // cap, the same refusal bytes): the report spelling is the scrub
    // plus accounting, and its boundary must be the scrub's boundary.
    let rules = parse_secret_rules("scrub_secrets_report", rules.as_ref())?;
    let salt = salt.unwrap_or(secret_impl::SECRETS_DEFAULT_SALT);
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
