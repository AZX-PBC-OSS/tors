//! The parenthesized-value parser: a port of json_repair's
//! `parser_parenthesized.py` (upstream:
//! <https://github.com/mangiucugna/json_repair> by Stefano Baccianella, MIT,
//! pinned at commit 251d141786d0f6ec04d90188a338e2470, version 0.63.4):
//! the two quote/bracket/backslash classifier state machines that decide
//! whether a `(` starts an explicit Python tuple literal or a standalone
//! top-level value, and the parse entry that reuses the array loop with
//! `)` as the closer (the scalar-unwrap rule for single grouped values).
//! Every branch is ported 1:1 in upstream's order of checks.
//!
//! # Porting notes (the decisions this file's dynamics forced)
//!
//! - The classifier counters are `isize` where upstream decrements
//!   unconditionally (`top_level_parenthesized_can_start_value`'s `)` arm
//!   can drive `nested_parentheses` negative when the `)` sits inside
//!   brackets: plain Python ints upstream); the guarded decrements in
//!   `parenthesized_is_explicit_tuple` never go negative but use the same
//!   type for symmetry.
//! - `str.isdigit()` uses `char::is_ascii_digit` (documented divergence
//!   §9.3: Python's isdigit accepts non-ASCII Nd digits); `str.isspace`
//!   uses `crate::normalize_impl::is_py_whitespace`; `.lower()` over the
//!   inner-text tail is per-char `to_lowercase`.
//! - The classifiers are read-only scans (`&self`); no context pushes live
//!   here (the array context comes from the `parse_array` the parse entry
//!   calls, and the depth guard from `parse_json`'s `(` branch).
//!
//! # Test provenance
//!
//! The `#[cfg(test)]` battery ports the value-level assertions of
//! upstream's `tests/test_parse_array.py` that exercise
//! `parser_parenthesized.py` (the Python tuple literals, the
//! boolean/null-valued tuples, and the grouped-scalar unwrap cases, driven
//! through `Parser::parse`: what `repair_json(..., skip_json_loads=True,
//! return_objects=True)` runs), plus the two direct classifier batteries.
//! The assertions that intentionally live only in the pytest corpus
//! (`tests/test_json_repair.py`, agent C's): the serialized-string forms of
//! these inputs and every case whose behavior belongs to
//! `string.rs`/`parser.rs`/`object.rs`/`array.rs`'s own batteries.

use super::parser::Parser;
use super::{STRING_DELIMITERS, Value};
use crate::normalize_impl::is_py_whitespace;

impl Parser<'_> {
    /// parser_parenthesized.py's `parenthesized_is_explicit_tuple`: does the
    /// `(` at the cursor start an explicit Python tuple literal? Empty
    /// parentheses count as a tuple; a single grouped value like `(1)` does
    /// not; content at depth zero means "not the tuple's own separator".
    pub(crate) fn parenthesized_is_explicit_tuple(&self) -> bool {
        let start = self.index + 1;
        let mut i = start;
        let n = self.s.len();
        let mut nested_parentheses: isize = 0;
        let mut square_brackets: isize = 0;
        let mut braces: isize = 0;
        let mut in_quote: Option<char> = None;
        let mut backslashes = 0usize;
        let mut saw_top_level_content = false;

        while i < n {
            let ch = self.s[i];

            if ch == '\\' {
                backslashes += 1;
                i += 1;
                continue;
            }

            if let Some(quote) = in_quote {
                if ch == quote && backslashes.is_multiple_of(2) {
                    in_quote = None;
                }
                backslashes = 0;
                i += 1;
                continue;
            }

            if STRING_DELIMITERS.contains(&ch) && backslashes.is_multiple_of(2) {
                in_quote = Some(ch);
                // A quote at depth zero is content: '()' and '("")' differ.
                saw_top_level_content |=
                    nested_parentheses == 0 && square_brackets == 0 && braces == 0;
                backslashes = 0;
                i += 1;
                continue;
            }

            backslashes = 0;

            if !is_py_whitespace(ch)
                && ch != ','
                && ch != ')'
                && nested_parentheses == 0
                && square_brackets == 0
                && braces == 0
            {
                saw_top_level_content = true;
            }

            if ch == '(' {
                nested_parentheses += 1;
            } else if ch == ')' {
                if nested_parentheses == 0 && square_brackets == 0 && braces == 0 {
                    // The group closes: a tuple iff no content preceded it.
                    self.note_scan_distance(i - start);
                    return !saw_top_level_content;
                }
                if nested_parentheses > 0 {
                    nested_parentheses -= 1;
                }
            } else if ch == '[' {
                square_brackets += 1;
            } else if ch == ']' && square_brackets > 0 {
                square_brackets -= 1;
            } else if ch == '{' {
                braces += 1;
            } else if ch == '}' && braces > 0 {
                braces -= 1;
            } else if ch == ',' && nested_parentheses == 0 && square_brackets == 0 && braces == 0 {
                // A top-level comma is the tuple separator.
                self.note_scan_distance(i - start);
                return true;
            }

            i += 1;
        }

        // Never closed: a tuple iff nothing was inside.
        self.note_scan_distance(n - start);
        !saw_top_level_content
    }

    /// parser_parenthesized.py's `top_level_parenthesized_can_start_value`:
    /// does a top-level `(` look like a standalone value rather than inline
    /// prose? Keeps tuple support for direct inputs while avoiding
    /// regressions on surrounding text like `foo (clarification): {...}`.
    pub(crate) fn top_level_parenthesized_can_start_value(&self) -> bool {
        // Only whitespace between the '(' and the start of its line.
        let mut line_start = self.index;
        while line_start > 0 {
            let ch = self.s[line_start - 1];
            if matches!(ch, '\n' | '\r') {
                self.note_scan_distance(self.index - line_start);
                break;
            }
            if !is_py_whitespace(ch) {
                self.note_scan_distance(self.index - line_start);
                return false;
            }
            line_start -= 1;
        }
        if line_start == 0 {
            self.note_scan_distance(self.index);
        }

        let idx = self.scroll_whitespaces(1);
        self.note_scan_distance(idx - 1);
        let first_inner_char = self.get(idx as isize);
        let Some(first_inner_char) = first_inner_char else {
            return false;
        };

        let starts_like_value = matches!(first_inner_char, ')' | '{' | '[' | '(')
            || STRING_DELIMITERS.contains(&first_inner_char)
            // Python isdigit: ASCII digits only here (documented divergence
            // §9.3).
            || first_inner_char.is_ascii_digit()
            || matches!(first_inner_char, '-' | '.');
        // A value-shaped start already answers the gate: the literal prefix
        // fold (and its lowercase expansion) only runs for the remaining
        // word-like spellings, which keeps repeated `(` lines O(1) here.
        if !starts_like_value && !self.parenthesized_starts_like_literal(self.index + idx) {
            return false;
        }

        let start = self.index + 1;
        let mut i = start;
        let n = self.s.len();
        let mut nested_parentheses: isize = 0;
        let mut square_brackets: isize = 0;
        let mut braces: isize = 0;
        let mut in_quote: Option<char> = None;
        let mut backslashes = 0usize;

        while i < n {
            let ch = self.s[i];

            if ch == '\\' {
                backslashes += 1;
                i += 1;
                continue;
            }

            if let Some(quote) = in_quote {
                if ch == quote && backslashes.is_multiple_of(2) {
                    in_quote = None;
                }
                backslashes = 0;
                i += 1;
                continue;
            }

            if STRING_DELIMITERS.contains(&ch) && backslashes.is_multiple_of(2) {
                in_quote = Some(ch);
                backslashes = 0;
                i += 1;
                continue;
            }

            backslashes = 0;

            if ch == '(' {
                nested_parentheses += 1;
            } else if ch == ')' {
                if nested_parentheses == 0 && square_brackets == 0 && braces == 0 {
                    // The group closes at the top level: a standalone value
                    // iff only whitespace (or a line end) follows it.
                    i += 1;
                    while i < n {
                        let trailer = self.s[i];
                        if matches!(trailer, '\n' | '\r') {
                            self.note_scan_distance(i - start);
                            return true;
                        }
                        if !is_py_whitespace(trailer) {
                            self.note_scan_distance(i - start);
                            return false;
                        }
                        i += 1;
                    }
                    self.note_scan_distance(i - start);
                    return true;
                }
                // Upstream decrements unconditionally here: a ')' inside
                // brackets can drive the counter negative (plain ints
                // upstream, isize here).
                nested_parentheses -= 1;
            } else if ch == '[' {
                square_brackets += 1;
            } else if ch == ']' && square_brackets > 0 {
                square_brackets -= 1;
            } else if ch == '{' {
                braces += 1;
            } else if ch == '}' && braces > 0 {
                braces -= 1;
            }

            i += 1;
        }

        self.note_scan_distance(n - start);
        true
    }

    /// The literal half of the gate: does the group's inner text start with
    /// (`true` | `null` | `none` | `false`) under Python's `str.lower()`?
    ///
    /// Folds at most five input chars into a stack buffer and compares the
    /// first five lowercased output chars, so the heap `String` of the whole
    /// remaining suffix is gone and the check is O(1). Parity is exact:
    /// `char::to_lowercase` yields at least one output char per input char,
    /// so the first five output chars of the suffix always come from its
    /// first five input chars (multi-char expansions like `U+0130` included).
    fn parenthesized_starts_like_literal(&self, inner_start: usize) -> bool {
        let mut prefix = ['\0'; 5];
        let mut len = 0usize;
        'fold: for ch in self.s.iter_range(inner_start, inner_start + 5) {
            #[cfg(test)]
            fold_seam::bump();
            for lower in ch.to_lowercase() {
                if len == prefix.len() {
                    break 'fold;
                }
                prefix[len] = lower;
                len += 1;
            }
        }
        (len >= 4 && prefix[..4] == ['t', 'r', 'u', 'e'])
            || (len >= 4 && prefix[..4] == ['n', 'u', 'l', 'l'])
            || (len >= 4 && prefix[..4] == ['n', 'o', 'n', 'e'])
            || (len == 5 && prefix == ['f', 'a', 'l', 's', 'e'])
    }

    /// json_parser.py's `parse_parenthesized` (the parser_parenthesized.py
    /// entry): skip the `(`, parse the group with the array loop under `)`
    /// as the closer, keep the array for explicit tuples (and multi-item
    /// groups), and unwrap a single grouped value to the value itself.
    pub(crate) fn parse_parenthesized(
        &mut self,
        schema: Option<&Value>,
        path: &str,
    ) -> Result<Value, String> {
        let explicit_tuple = self.parenthesized_is_explicit_tuple();
        self.index += 1;
        let values = self.parse_array(schema, path, ')')?;
        if explicit_tuple {
            return Ok(values);
        }
        match values {
            // `values[0]`: the len-1 guard makes next() total (the
            // fallback is inert).
            Value::Array(items) if items.len() == 1 => Ok(items
                .into_iter()
                .next()
                .unwrap_or(Value::Str(String::new()))),
            values => Ok(values),
        }
    }
}

/// The test-only counting seam behind the literal-prefix pins: how many
/// input chars [`Parser::parenthesized_starts_like_literal`] folded for
/// this thread since `reset`, so a test can prove the fold inspects at most
/// five chars and is skipped entirely when `starts_like_value`
/// short-circuits. Per-thread because the suite's tests run in parallel.
/// Production builds compile none of this.
#[cfg(test)]
mod fold_seam {
    use std::cell::Cell;

    thread_local! {
        static FOLDED_INPUT_CHARS: Cell<usize> = const { Cell::new(0) };
    }

    pub fn reset() {
        FOLDED_INPUT_CHARS.with(|c| c.set(0));
    }

    pub fn folded_input_chars() -> usize {
        FOLDED_INPUT_CHARS.with(Cell::get)
    }

    pub fn bump() {
        FOLDED_INPUT_CHARS.with(|c| c.set(c.get() + 1));
    }
}

#[cfg(test)]
mod tests {
    use super::super::DEADLINE_FORCE_SCAN_CHARS;
    use super::*;

    fn parse_ok(raw: &str) -> Value {
        Parser::new(raw, false, None)
            .parse()
            .expect("plain parse should not fail")
    }

    fn s(text: &str) -> Value {
        Value::Str(text.to_string())
    }

    fn obj(entries: &[(&str, Value)]) -> Value {
        Value::Object(
            entries
                .iter()
                .map(|(key, value)| (key.to_string(), value.clone()))
                .collect(),
        )
    }

    fn a(items: Vec<Value>) -> Value {
        Value::Array(items)
    }

    #[test]
    fn parse_array_python_tuple_literals() {
        // test_parse_array.py::test_parse_array_python_tuple_literals
        assert_eq!(
            parse_ok(r#"("a", "b", "c")"#),
            a(vec![s("a"), s("b"), s("c")])
        );
        assert_eq!(
            parse_ok("((1, 2), (3, 4))"),
            a(vec![
                a(vec![Value::Int(1), Value::Int(2)]),
                a(vec![Value::Int(3), Value::Int(4)]),
            ])
        );
        assert_eq!(
            parse_ok(r#"{"coords": (1, 2), "ok": true}"#),
            obj(&[
                ("coords", a(vec![Value::Int(1), Value::Int(2)])),
                ("ok", Value::Bool(true)),
            ])
        );
        assert_eq!(parse_ok(r#"{"empty": ()}"#), obj(&[("empty", a(vec![]))]));
    }

    #[test]
    fn parse_array_python_tuple_literals_accept_boolean_and_null_values() {
        // test_parse_array.py::test_parse_array_python_tuple_literals_accept_boolean_and_null_values
        assert_eq!(
            parse_ok("(true, false, null)"),
            a(vec![Value::Bool(true), Value::Bool(false), Value::Null])
        );
        assert_eq!(
            parse_ok("(True, False, None)"),
            a(vec![Value::Bool(true), Value::Bool(false), Value::Null])
        );
        assert_eq!(
            parse_ok(r#"{"coords": (True, None)}"#),
            obj(&[("coords", a(vec![Value::Bool(true), Value::Null]))])
        );
    }

    #[test]
    fn parse_array_parenthesized_scalar_keeps_scalar_shape() {
        // test_parse_array.py::test_parse_array_parenthesized_scalar_keeps_scalar_shape
        assert_eq!(parse_ok("(1)"), Value::Int(1));
        assert_eq!(parse_ok(r#"("x")"#), s("x"));
        assert_eq!(
            parse_ok(r#"{"scalar_group": (1)}"#),
            obj(&[("scalar_group", Value::Int(1))])
        );
        assert_eq!(
            parse_ok(r#"{"string_group": ("x")}"#),
            obj(&[("string_group", s("x"))])
        );
    }

    #[test]
    fn parenthesized_tuple_classifier_handles_nested_delimiters_and_missing_close() {
        // test_parse_array.py::test_parenthesized_tuple_classifier_handles_nested_delimiters_and_missing_close
        let parser = Parser::new(r#"({"text": "a\b", "items": [1]})"#, false, None);
        assert!(!parser.parenthesized_is_explicit_tuple());

        let parser = Parser::new("(1", false, None);
        assert!(!parser.parenthesized_is_explicit_tuple());
    }

    #[test]
    fn top_level_parenthesized_value_gate_rejects_prose_and_accepts_jsonish_values() {
        // test_parse_array.py::test_top_level_parenthesized_value_gate_rejects_prose_and_accepts_standalone_jsonish_values
        let parser = Parser::new("(", false, None);
        assert!(!parser.top_level_parenthesized_can_start_value());

        let parser = Parser::new("(note)\n{\"key\": 1}", false, None);
        assert!(!parser.top_level_parenthesized_can_start_value());

        let parser = Parser::new("(1", false, None);
        assert!(parser.top_level_parenthesized_can_start_value());

        let parser = Parser::new(
            r#"(["a\b"], {"k": 1})
"#,
            false,
            None,
        );
        assert!(parser.top_level_parenthesized_can_start_value());
    }

    #[test]
    fn literal_gate_fold_matches_the_full_suffix_lowercase_prefix() {
        // Exact parity with the pre-fold `str.lower()` over the whole suffix:
        // every literal prefix, its uppercased form, and a multi-char
        // lowercase expansion (`U+0130` -> `i` + combining dot) or unrelated
        // char inserted at every position, which shifts the five-char
        // window.
        let mut cases: Vec<String> = vec![String::new()];
        for literal in ["true", "null", "none", "false"] {
            for end in 1..=literal.len() {
                let prefix = &literal[..end];
                cases.push(prefix.to_string());
                cases.push(prefix.to_uppercase());
                for expansion in ['İ', 'ẞ', 'K', 'x'] {
                    let chars: Vec<char> = prefix.chars().collect();
                    for pos in 0..=chars.len() {
                        let mut widened = chars.clone();
                        widened.insert(pos, expansion);
                        cases.push(widened.into_iter().collect());
                    }
                }
            }
        }
        for case in cases {
            let parser = Parser::new(&case, false, None);
            let reference = {
                let lower: String = case.chars().flat_map(char::to_lowercase).collect();
                let prefix4: String = lower.chars().take(4).collect();
                let prefix5: String = lower.chars().take(5).collect();
                prefix4 == "true" || prefix4 == "null" || prefix4 == "none" || prefix5 == "false"
            };
            assert_eq!(
                parser.parenthesized_starts_like_literal(0),
                reference,
                "prefix fold diverged from the full-suffix lowercase for {case:?}"
            );
        }
    }

    #[test]
    fn top_level_gate_folds_at_most_five_chars_and_skips_value_starts() {
        // Value-shaped groups answer the gate without touching the literal
        // fold, so a huge suffix costs nothing here.
        for raw in [
            format!("({})", "1".repeat(4096)),
            format!("(\"{}\")", "a".repeat(4096)),
            format!("([{}])", "a".repeat(4096)),
        ] {
            fold_seam::reset();
            let parser = Parser::new(&raw, false, None);
            let _ = parser.top_level_parenthesized_can_start_value();
            assert_eq!(
                fold_seam::folded_input_chars(),
                0,
                "value-shaped group must not fold: {:?}",
                &raw[..8]
            );
        }

        // A word-like group folds a bounded five-char window, never the
        // whole remaining suffix.
        fold_seam::reset();
        let raw = format!("({})", "a".repeat(4096));
        let parser = Parser::new(&raw, false, None);
        assert!(!parser.top_level_parenthesized_can_start_value());
        assert_eq!(fold_seam::folded_input_chars(), 5);
    }

    #[test]
    fn top_level_gate_reports_a_long_line_prefix_before_prose() {
        let raw = format!("x{}(", " ".repeat(4096));
        let mut parser = Parser::new(&raw, false, None);
        parser.index = raw.len() - 1;
        assert!(!parser.top_level_parenthesized_can_start_value());
        assert!(
            parser.scan_distance() >= DEADLINE_FORCE_SCAN_CHARS,
            "line prefix reported {} of {} traversed chars",
            parser.scan_distance(),
            raw.len()
        );
    }

    #[test]
    fn top_level_gate_reports_an_unterminated_whitespace_scan() {
        let raw = format!("({}", " ".repeat(4096));
        let parser = Parser::new(&raw, false, None);
        assert!(!parser.top_level_parenthesized_can_start_value());
        assert!(
            parser.scan_distance() >= DEADLINE_FORCE_SCAN_CHARS,
            "whitespace-only suffix reported {} of {} traversed chars",
            parser.scan_distance(),
            raw.len()
        );
    }

    #[test]
    fn parenthesized_classifiers_report_traversed_distance() {
        // Both classifiers are O(remaining) walkers: they must feed that
        // distance to the deadline meter (>= DEADLINE_FORCE_SCAN_CHARS is
        // exactly the condition that forces the next clock read), or a
        // repeated-`(` input bypasses `deadline_ms`.
        let raw = format!("({})", "a".repeat(4096));
        let parser = Parser::new(&raw, false, None);
        assert!(!parser.parenthesized_is_explicit_tuple());
        assert!(
            parser.scan_distance() >= DEADLINE_FORCE_SCAN_CHARS,
            "tuple classifier reported {} of {} traversed chars",
            parser.scan_distance(),
            raw.len()
        );

        let raw = format!("(true){}", " ".repeat(4096));
        let parser = Parser::new(&raw, false, None);
        assert!(parser.top_level_parenthesized_can_start_value());
        assert!(
            parser.scan_distance() >= DEADLINE_FORCE_SCAN_CHARS,
            "top-level gate reported {} of {} traversed chars",
            parser.scan_distance(),
            raw.len()
        );
    }
}
