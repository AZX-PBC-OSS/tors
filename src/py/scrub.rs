use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyString;
use pyo3::{Py, PyAny};

use crate::py::_borrow::{bounded_str_list, detached_transform_surrogate_safe};
use crate::scrub_impl::{self, RuleSet};

/// The `rules=` parameter's accepted spellings, the same
/// closed-set-of-strings convention as `errors=`/`boundary=` (the
/// `parse_errors_mode` shape). Anything else is a `ValueError` naming the
/// accepted set; the names dedupe and apply in canonical order
/// (`pg_detail_lines` → `uri_userinfo` → `auth_headers` → `oauth_tokens` →
/// `jwt_tokens` → `presigned_url_sigs` → the combined conninfo pass → the
/// unified secret pass), so caller order is irrelevant by construction.
fn parse_rules(rules: Option<Vec<String>>) -> PyResult<RuleSet> {
    let Some(names) = rules else {
        return Ok(RuleSet::DEFAULT);
    };
    let mut set = RuleSet::EMPTY;
    for name in &names {
        match name.as_str() {
            "pg_detail_lines" => set |= RuleSet::PG_DETAIL_LINES,
            "uri_userinfo" => set |= RuleSet::URI_USERINFO,
            "uri_query_creds" => set |= RuleSet::URI_QUERY_CREDS,
            "uri_query_creds_extended" => set |= RuleSet::URI_QUERY_CREDS_EXTENDED,
            "libpq_conninfo_creds" => set |= RuleSet::LIBPQ_CONNINFO_CREDS,
            "secret_tokens" => set |= RuleSet::SECRET_TOKENS,
            "auth_headers" => set |= RuleSet::AUTH_HEADERS,
            "oauth_tokens" => set |= RuleSet::OAUTH_TOKENS,
            "jwt_tokens" => set |= RuleSet::JWT_TOKENS,
            "presigned_url_sigs" => set |= RuleSet::PRESIGNED_URL_SIGS,
            "pem_key_truncated" => set |= RuleSet::PEM_KEY_TRUNCATED,
            other => {
                let accepted = crate::scrub_impl::LOG_RULES_ALL_NAMES
                    .iter()
                    .map(|n| format!("'{n}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(PyValueError::new_err(format!(
                    "rules must be one of ({accepted}), not {other:?}"
                )));
            }
        }
    }
    Ok(set)
}

/// `tors.scrub_log_text`: the exception-text scrub grammar as the
/// linear scans + splice under one `py.detach` — drop PostgreSQL DETAIL
/// lines (real-newline, ExceptionGroup gutters included, and
/// repr()-flattened, fail-closed), mask `scheme://user:password@host`
/// userinfo passwords, mask `Authorization` credentials and guarded
/// standalone `Bearer`/`Token`/`Basic` credentials, OAuth
/// token parameters, bare JWTs and presigned-URL signatures, mask
/// credential parameters in both spellings (URI query string and libpq
/// keyword/value conninfo, case-insensitively, `[ \t]*` allowed around
/// the `=`, quoted and unquoted values), and mask secret-token material
/// (the `secret_impl` high-precision grammars) — byte-identical to the
/// bounded fixed point of the consumer's compiled regexes (pinned by
/// `tests/test_scrub_log_text_parity.py`). The conninfo pass answers to
/// three names: `uri_query_creds` selects the `[?&]` anchor over the five
/// shared credential names, `uri_query_creds_extended` the SAME anchor
/// over the extended ops-standard key set (`sig`, `api_key`, `sas_token`,
/// ...; the shared five included — a superset lane),
/// `libpq_conninfo_creds` the libpq keyword lookbehind over the shared
/// five; any combination runs the pass ONCE.
///
/// `rules=None` (the default) runs `LOG_RULES_DEFAULT`, the ten
/// high-precision rules in canonical order; `LOG_RULES_ALL` adds the
/// opt-in `pem_key_truncated` lane; `rules=[]` is the identity;
/// duplicates dedupe and caller order is irrelevant (rule interaction is
/// why order is a contract, not a choice).
///
/// One-call contract: the chain repeats over its own output until the value
/// stops changing (capped at the core's round budget; a value still
/// changing at the cap fails closed to `"***"`), so the returned value is
/// fully redacted and stable and callers never reapply the scrub.
///
/// Identity-return contract: `tors.scrub_log_text(s, rules) is s` exactly
/// when `s` is surrogate-free and no rule fires in any round — including the
/// `***` fixed points,
/// where a rule fires and splices to an equal value: those return a fresh,
/// equal string.
///
/// Lone surrogates (legal in a Python `str`, unencodable as UTF-8) are
/// neutralized 1:1 to `U+FFFD` at the argument boundary, so the scrub is total
/// over every Python `str`: the rules still run over the replacement as the
/// printable character it is, and the output is always valid UTF-8 (a
/// surrogate-bearing input never returns the original object, even when no
/// rule fires).
///
/// GIL model: `detached_transform_surrogate_safe`'s shape. The argument
/// borrow and the O(rules) name walk (each entry the standard str-in borrow
/// class) run under the GIL; the whole bounded multi-round pass runs under
/// one `py.detach`; the residue is the single output string's marshalling, or
/// nothing at all on the identity lane.
#[pyfunction(signature = (text, rules = None))]
pub fn scrub_log_text(
    py: Python<'_>,
    text: Bound<'_, PyString>,
    rules: Option<Bound<'_, PyAny>>,
) -> PyResult<Py<PyAny>> {
    // The list param extracts through the bounded manual walk
    // ([`bounded_str_list`]): pyo3's `Option<Vec<String>>` sizing from a
    // lying `__len__` was the uncatchable capacity-overflow class (#112's
    // residue — `scrub_log_text("x", rules=LyingLenSequence())`). The
    // walk's per-item `push` closure carries the `String` element here
    // (the same element type `src/py/pii.rs`'s call sites fold in — see
    // that file's dedup note).
    let rules = match rules {
        None => None,
        Some(any) => {
            let mut out: Vec<String> = Vec::new();
            bounded_str_list("scrub_log_text", "rules", &any, |handle| {
                out.push(handle.extract::<&str>()?.to_owned());
                Ok(())
            })?;
            Some(out)
        }
    };
    let rules = parse_rules(rules)?;
    detached_transform_surrogate_safe(py, text, move |s, _| scrub_impl::scrub_log_text(s, rules))
}
