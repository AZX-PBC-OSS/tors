use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyString};
use pyo3::{Py, PyAny};

use crate::pii_impl::{self, KeyFamily, PiiRules, StructuredRule};
use crate::py::_borrow::{
    borrow_str_surrogate_safe, bounded_str_list, detached_try_transform_surrogate_safe,
};
use crate::py::_limit::{
    check_scrub_limit_pre_borrow, extract_max_input_chars_index, parse_limit_policy,
    refuse_report_limit_pre_borrow, resolve_max_input_chars, value_error,
};
use crate::py::char_span_dicts;

/// The `rules=`/`families=` extraction: the two list parameters are
/// walked BY HAND through the py layer's shared bounded walk
/// ([`bounded_str_list`], this module's fold-in of the local twin the
/// dedup obligation in `src/py/_borrow.rs` names) precisely because the
/// `Option<Vec<String>>` spelling they replaced let pyo3 size the Vec
/// from the argument's `__len__` before iterating it — a `Sequence`
/// whose `__len__` lies (2**62) blew up `Vec::with_capacity` as a
/// `PanicException` (capacity overflow), which `except Exception` cannot
/// catch: the one uncatchable crash class on the pyo3 boundary (the
/// `pages=` range bomb's class, the same fix shape: never trust a
/// reported size, walk under the shared cap) — the walk aborts with a
/// catchable `ValueError` at the cap instead.
///
/// The shared walk with this file's `String` element type folded in: the
/// four `rules=`/`families=` call sites extract through this one-liner so
/// the closure-style shared walk (`src/py/_borrow.rs`) stays the only
/// walk, and the refusal bytes stay the scrub boundary's.
fn bounded_str_vec(function: &str, param: &str, items: &Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    bounded_str_list(function, param, items, |handle| {
        out.push(handle.extract::<&str>()?.to_owned());
        Ok(())
    })?;
    Ok(out)
}

/// The `rules=` parameter's closed set, the same
/// closed-set-of-strings convention as `errors=`/`boundary=` (anything
/// else is a `ValueError` naming the accepted set, the
/// `unicodedata.normalize` form-argument convention). `None` is
/// `PII_RULES_DEFAULT` — the two contact rules plus the keys rule, and
/// NO structured rule (those are opt-in); duplicates dedupe and caller
/// order is irrelevant, so the parse folds the names straight into the
/// rule flags (the family mask is resolved separately:
/// `parse_key_families`).
pub(crate) fn parse_pii_rules(rules: Option<Vec<String>>) -> PyResult<PiiRules> {
    let Some(names) = rules else {
        return Ok(PiiRules::BOTH);
    };
    let mut parsed = PiiRules {
        email: false,
        phone: false,
        keys: false,
        key_families: pii_impl::KEY_FAMILY_MASK_ALL,
        structured: pii_impl::StructuredRules::NONE,
    };
    for name in &names {
        match name.as_str() {
            "contact_email" => parsed.email = true,
            "contact_phone" => parsed.phone = true,
            "api_keys" => parsed.keys = true,
            "iban" => parsed.structured = parsed.structured.with(pii_impl::StructuredRule::Iban),
            "credit_card" => {
                parsed.structured = parsed.structured.with(pii_impl::StructuredRule::CreditCard);
            }
            "us_ssn" => parsed.structured = parsed.structured.with(pii_impl::StructuredRule::UsSsn),
            "ipv4" => parsed.structured = parsed.structured.with(pii_impl::StructuredRule::Ipv4),
            _ => {
                let accepted = pii_impl::PII_RULES_ALL_NAMES
                    .iter()
                    .map(|n| format!("'{n}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(PyValueError::new_err(format!(
                    "rules must be one of ({accepted}), not {name:?}"
                )));
            }
        }
    }
    Ok(parsed)
}

/// The `families=` parameter's closed set: the `tors.KEY_FAMILIES` names,
/// spelled from the single
/// `KEY_FAMILY_NAMES` source so the unknown-name error can never drift
/// from the tuple. `None` is every family this version knows (the set
/// grows on new families — callers needing stability list names
/// explicitly); a list selects exactly those families (duplicates
/// dedupe, caller order irrelevant — the `rules=` discipline); `[]`
/// selects nothing and is refused (a silent no-op would be a
/// misconfiguration trap). The validation is unconditional — it runs at
/// the argument boundary even when `api_keys` is not in the active
/// rules, where a VALID selection is then simply ignored (an irrelevant
/// knob never errors late).
pub(crate) fn parse_key_families(families: Option<Vec<String>>) -> PyResult<u32> {
    let Some(names) = families else {
        return Ok(pii_impl::KEY_FAMILY_MASK_ALL);
    };
    if names.is_empty() {
        return Err(PyValueError::new_err(
            "families selects no key families; use None for all or list names",
        ));
    }
    let mut mask = 0u32;
    for name in &names {
        match KeyFamily::ALL.iter().find(|f| f.name() == name.as_str()) {
            Some(f) => mask |= f.bit(),
            None => {
                let accepted = pii_impl::KEY_FAMILY_NAMES
                    .iter()
                    .map(|n| format!("'{n}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(PyValueError::new_err(format!(
                    "families must be one of ({accepted}), not {name:?}"
                )));
            }
        }
    }
    Ok(mask)
}

/// `tors.scrub_pii`: replace contact material (email addresses, phone
/// numbers), credential material (the evidence-backed
/// api-key families) and — opt-in — checksum/structurally validated
/// identifiers (payment cards, US SSNs, IBANs, IPv4 addresses) inside
/// free text with correlation tokens —
/// `@domain~digest` for an email, `prefix~digest` for a phone number (a
/// `+`-led match keeps its dialling prefix, the first three code
/// points; a domestic match keeps the digest alone (its head digits
/// are the area code), `<family prefix>~digest` for a key, and
/// `cc`/`ssn`/`iban`/`ipv4` + `~digest` for a structured match — in one
/// GIL-released pass, the
/// scrub an error excerpt or rejection message needs before it reaches
/// telemetry, the one store a data purge cannot reach. The contact rules
/// are a port of a private consumer's telemetry-safety module, pinned
/// byte-identical to it at `salt=""` (tests/test_scrub_pii.py,
/// tests/test_scrub_pii_parity.py; see `src/pii_impl.rs` for the full
/// contract and its documented corners: the re-fire corner — re-scrub
/// once to a fixed point — and the salt trade-off).
///
/// `rules=None` applies `PII_RULES_DEFAULT` — the keys substitution FIRST
/// (a key's tail can spell a dash-separated domestic phone run and a
/// whole key an email local part, so the credential must be eaten before
/// the contact passes scan), then email, then the ONE opt-in structured
/// pass, then phone over its result (an email's local part may itself
/// contain a `+`-led digit run); `[]` applies no rules (the original object
/// for surrogate-free input); each name restricts to that rule. The four
/// structured rules are opt-in (`PII_RULES_STRUCTURED`, `PII_RULES_ALL`) and each
/// validates before it fires; the structured pass runs BEFORE the phone
/// pass, so the domestic group re-cut cannot rewrite a digit window
/// inside a spaced candidate (a spaced IBAN is one `iban~` token, not
/// two phone tokens) and a structured token's digest tail is a phone
/// breaker afterwards. `families=None` (the default) scrubs every key family
/// this version knows; a list selects exactly those families (the
/// `tors.KEY_FAMILIES` names — unknown names and `[]` are `ValueError`s,
/// and the selection is ignored when `api_keys` is not active).
/// `salt=None` resolves to ONE unified default tag,
/// `"tors/scrub_pii/v1"`, for EVERY rule — contacts, keys and the
/// structured rules share it (a fixed, non-secret, versioned
/// domain-separation tag: a KNOWN salt still leaves candidate-list
/// confirmation possible — the tokens are redaction, not
/// pseudonymization crypto; deployments that care pass their own salt,
/// and a consumer migrating from an unsalted scrubber passes `salt=""`
/// to keep its token values byte-identical for every rule). An explicit
/// `salt=` overrides that default uniformly.
///
/// Identity-return contract: `tors.scrub_pii(s, ...) is s` exactly when `s`
/// is surrogate-free and no active rule matches. Lone surrogates (legal in a
/// Python `str`, unencodable as UTF-8) are neutralized 1:1 to `U+FFFD` at the
/// argument
/// boundary, so the scrub is total over every Python `str` and the output is
/// always valid UTF-8, with every match around the replacement still taken.
/// A surrogate inside a config parameter (`salt=`, `rules=`, `families=`) is
/// still refused with `UnicodeEncodeError` — config arguments are strict,
/// text is total.
///
/// GIL model: `detached_transform_surrogate_safe`'s shape, the same as
/// `strip_controls` — the text borrow and the rule/salt/family
/// validation under the GIL, then the whole multi-rule pass (all four
/// scans, every splice, every digest — the keys pass rides the same
/// single detach, no new GIL class) under one `py.detach`, then either
/// the identity return (zero allocation, zero marshalling) or the O(output)
/// string marshalling.
///
/// `max_input_chars` caps the Unicode scalar values one call accepts and
/// `on_limit_exceeded` picks the answer past it: `"throw"` (the default)
/// raises `ValueError` with `.kind == "input_limit_exceeded"`, while
/// `"redact"` returns `overflow_replacement` (default `"***"`) without
/// reading the text at all. The cap is checked from the `str`'s own length
/// before the UTF-8 borrow, so an oversized text is never copied, and it is
/// enforced for `rules=[]` too.
#[pyfunction(signature = (text, rules = None, *, salt = None, families = None, max_input_chars = None, on_limit_exceeded = "throw", overflow_replacement = None))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn scrub_pii(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    rules: Option<Bound<'_, PyAny>>,
    salt: Option<&str>,
    families: Option<Bound<'_, PyAny>>,
    max_input_chars: Option<Bound<'_, PyAny>>,
    on_limit_exceeded: &str,
    overflow_replacement: Option<&str>,
) -> PyResult<Py<PyAny>> {
    let max_input_chars = extract_max_input_chars_index(py, max_input_chars)?;
    // The list params extract through the bounded manual walk
    // ([`bounded_str_list`]): pyo3's `Option<Vec<String>>` sizing from a
    // lying `__len__` was the uncatchable capacity-overflow class.
    let rules = match rules {
        None => None,
        Some(any) => Some(bounded_str_vec("scrub_pii", "rules", &any)?),
    };
    let families = match families {
        None => None,
        Some(any) => Some(bounded_str_vec("scrub_pii", "families", &any)?),
    };
    let mut rules = parse_pii_rules(rules)?;
    rules.key_families = parse_key_families(families)?;
    // salt=None is the one unified default tag; an explicit string (""
    // included) salts every rule alike.
    let salt = salt.unwrap_or(pii_impl::DEFAULT_SALT);
    let max_input_chars = resolve_max_input_chars(py, max_input_chars.as_ref())?;
    let limit_policy = parse_limit_policy(py, on_limit_exceeded, overflow_replacement)?;
    if let Some(answer) = check_scrub_limit_pre_borrow(py, &text, max_input_chars, &limit_policy)? {
        return Ok(answer);
    }
    detached_try_transform_surrogate_safe(
        py,
        text,
        move |s, _| pii_impl::scrub_pii_with_limit(s, rules, salt, max_input_chars, &limit_policy),
        |err| value_error(py, err),
    )
}

/// `tors.scrub_pii_report`: the same scrub as `tors.scrub_pii` for the
/// same arguments (`report["text"] == scrub_pii(...)`, byte-exact —
/// asserted by the fuzz target over arbitrary input), plus the
/// accounting: `redacted` (per-rule counts — including the structured
/// rules under their own names — plus per-family counts —
/// lowercase family names, absent types omitted), `skipped` (families
/// NOT in the active selection that would have matched anyway —
/// detection ran, redaction did not; the "we preserved a JWT, log it
/// separately" signal; always `{}` when `families=None`), and `spans`
/// (ordered by start, codepoint indices into the INPUT text, each
/// `{"type": ..., "start": ..., "end": ...}` with `type` a rule name
/// (`contact_email`, `contact_phone`, `iban`, `credit_card`, `us_ssn`,
/// `ipv4`) or `api_keys:<family>`). Empty input is the empty accounting:
/// `{"text": "", "redacted": {}, "skipped": {}, "spans": []}`.
///
/// Span coordinates are input coordinates: the keys pass runs on the
/// input directly, and the email/structured/phone passes' spans are
/// mapped back
/// through each substitution's offset map (see `src/pii_impl.rs`'s
/// `BackMap`: a token's verbatim head maps to its source bytes, its
/// digest half collapses to the replaced span's end — so a match that
/// began inside a prior token's digest is recorded from that token's
/// input end, and a match that ran into a token's verbatim head
/// overlaps the producing span; spans are ordered by start and MAY
/// overlap exactly there — the input bytes fed two tokens, and both
/// spans are recorded. Reconstruction from input + spans + the digest
/// construction reproduces `"text"`, pinned in
/// tests/test_scrub_pii.py). A lone surrogate is neutralized 1:1 in
/// characters before the scan, so these indices remain exact character
/// indices into the Python argument.
///
/// GIL model: the same single detach as `scrub_pii` — the text borrow
/// and the rule/salt/family validation under the GIL, the whole
/// recorded pipeline (every scan, every splice, every digest, the
/// offset-map folds, the byte-to-codepoint span rendering) under one
/// `py.detach`, then the O(output + spans) dict marshalling. The span
/// dict list is built through the shared `build_list_chunked` helper (the
/// same ~7ms / 4,096-item release cadence as `slice_to_list`), and each
/// span `type` is a static `&'static str` carried end to end with no
/// per-span owned `String` allocation.
///
/// `max_input_chars` caps the Unicode scalar values one call accepts. A
/// report always refuses an oversized text with `.kind ==
/// "input_limit_exceeded"`, whatever the scrub's overflow policy: an
/// accounting assembled from a text no pass examined would describe
/// redactions that never happened.
#[pyfunction(signature = (text, rules = None, *, salt = None, families = None, max_input_chars = None))]
pub fn scrub_pii_report(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    rules: Option<Bound<'_, PyAny>>,
    salt: Option<&str>,
    families: Option<Bound<'_, PyAny>>,
    max_input_chars: Option<Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    let max_input_chars = extract_max_input_chars_index(py, max_input_chars)?;
    // The same bounded extraction as `scrub_pii` (same walk, same cap, the
    // same refusal bytes): the report spelling is the scrub plus
    // accounting, and its boundary must be the scrub's boundary.
    let rules = match rules {
        None => None,
        Some(any) => Some(bounded_str_vec("scrub_pii_report", "rules", &any)?),
    };
    let families = match families {
        None => None,
        Some(any) => Some(bounded_str_vec("scrub_pii_report", "families", &any)?),
    };
    let mut rules = parse_pii_rules(rules)?;
    rules.key_families = parse_key_families(families)?;
    let salt = salt.unwrap_or(pii_impl::DEFAULT_SALT);
    let max_input_chars = resolve_max_input_chars(py, max_input_chars.as_ref())?;
    refuse_report_limit_pre_borrow(py, &text, max_input_chars)?;
    let view = borrow_str_surrogate_safe(&text)?;
    // The whole recorded pipeline under one detach: the scrub, the
    // counts, and the spans with byte offsets rendered to codepoint
    // indices (one linear walk — spans are few, inputs can be MiBs).
    // Neutralization is 1:1 in characters, so the rendered indices are
    // exact character indices into the Python argument.
    let (
        out_text,
        email_count,
        phone_count,
        key_counts,
        structured_counts,
        skipped_counts,
        char_spans,
    ) = py.detach(|| {
        let rep = pii_impl::scrub_pii_report(view.text(), rules, salt);
        let char_spans = render_char_spans(view.text(), &rep.spans);
        (
            rep.text,
            rep.email_count,
            rep.phone_count,
            rep.key_counts,
            rep.structured_counts,
            rep.skipped_counts,
            char_spans,
        )
    });
    let redacted = PyDict::new(py);
    if email_count > 0 {
        redacted.set_item("contact_email", email_count)?;
    }
    if phone_count > 0 {
        redacted.set_item("contact_phone", phone_count)?;
    }
    if key_counts.iter().sum::<usize>() > 0 {
        redacted.set_item("api_keys", key_counts.iter().sum::<usize>())?;
    }
    for (i, &c) in key_counts.iter().enumerate() {
        if c > 0 {
            redacted.set_item(KeyFamily::ALL[i].name(), c)?;
        }
    }
    for (i, &c) in structured_counts.iter().enumerate() {
        if c > 0 {
            redacted.set_item(StructuredRule::ALL[i].name(), c)?;
        }
    }
    let skipped = PyDict::new(py);
    for (i, &c) in skipped_counts.iter().enumerate() {
        if c > 0 {
            skipped.set_item(KeyFamily::ALL[i].name(), c)?;
        }
    }
    let spans = char_span_dicts(py, &char_spans)?;
    let report = PyDict::new(py);
    report.set_item("text", out_text)?;
    report.set_item("redacted", redacted)?;
    report.set_item("skipped", skipped)?;
    report.set_item("spans", spans)?;
    Ok(report.into_any().unbind())
}

/// Render the report's byte-offset spans as `(type, char_start,
/// char_end)` — the py layer's one shared renderer (`super::
/// render_char_spans`), this binding's static span→name lookup fed in. The
/// name stays a `&'static str` from `SpanKind::report_name` through the
/// renderer, so no span allocates an owned name.
fn render_char_spans(
    text: &str,
    spans: &[pii_impl::ReportSpan],
) -> Vec<(&'static str, usize, usize)> {
    let named = spans
        .iter()
        .map(|s| (s.start, s.end, s.kind.report_name()))
        .collect::<Vec<_>>();
    super::render_char_spans(text, &named)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::py::counting_alloc::measure_allocations;

    #[test]
    fn report_span_names_are_static_and_do_not_allocate_per_span() {
        let text = "a".repeat(2048);
        let spans: Vec<pii_impl::ReportSpan> = (0..1024)
            .map(|index| pii_impl::ReportSpan {
                kind: pii_impl::SpanKind::Key(KeyFamily::OpenAi),
                start: index,
                end: index + 1,
            })
            .collect();
        let (rendered, stats) = measure_allocations(|| render_char_spans(&text, &spans));
        assert_eq!(rendered.len(), 1024);
        assert_eq!(rendered[0], ("api_keys:openai", 0, 1));
        assert_eq!(rendered[1023], ("api_keys:openai", 1023, 1024));
        assert!(
            stats.bytes > 0,
            "the measured render allocates its result vectors"
        );
        assert!(
            stats.calls <= 64,
            "scrub_pii_report span rendering made {} allocations for 1024 spans; \
             per-span owned String names must stay gone",
            stats.calls
        );
    }
}
