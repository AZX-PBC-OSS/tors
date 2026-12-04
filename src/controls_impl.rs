//! Control-run scrub in two modes, the pure-Rust core of
//! `tors.strip_controls`.
//!
//! The default ([`ControlMode::C0`]) replaces every maximal run of C0
//! controls (`U+0000`–`U+001F`) and DEL (`U+007F`) with a single ASCII
//! space: the shape model-authored display text needs before it is stored
//! or served (a chatty or injected model cannot plant terminal control
//! sequences in a row the UI renders).
//! Three `ta_worker` prompt modules (`fit_prompts`, `enrich_prompts`,
//! `derive_prompts`) each carried their own copy of this exact regex
//! (`re.compile(r"[\x00-\x1f\x7f]+").sub(" ", ...)`) and this is that
//! pattern as one GIL-free primitive, pinned byte-identical to it.
//!
//! Two deliberate scope cuts of the default mode, both documented rather
//! than hidden:
//!
//! * `mode="c0"` (the default) does not touch C1 controls
//!   (`U+0080`–`U+009F`). The three call-site regexes do not cover them
//!   either (despite docstrings claiming "C0/C1"), so covering them in the
//!   default would silently change adopted behavior: a value the old regex
//!   passed through would come back scrubbed. The maximal scrub is its own
//!   pinned contract, [`ControlMode::Nonprintable`] / `mode="nonprintable"`,
//!   not a silent widening of this one.
//! * `\t`, `\n`, `\r` are C0 (`U+0009`, `U+000A`, `U+000D`) and are
//!   therefore scrubbed like any other control run: newlines included.
//!   That matches the regex exactly, and matches the call sites (each
//!   applies the scrub to single-line display text, then `.strip()`s): do
//!   not reach for this on multi-line prose you want to keep line-shaped.
//!
//! No new dependency: one forward pass over `chars`, O(n), allocating only
//! when the input actually contains a scrubbed character (the crate's `Cow`
//! identity convention: `tors.strip_controls(s) is s` exactly when `s`
//! holds no scrubbed character under the requested mode).

use std::borrow::Cow;

use crate::fold_impl::{MaskCursor, PrintabilityMask, is_printable_with};

/// The scrub modes `strip_controls` accepts.
///
/// A separate closed type (the [`CONTROL_MODE_NAMES`] spelled alongside it)
/// so the default keeps its adopted C0/DEL contract byte-identical and a
/// caller cannot widen it by accident; the maximal mode is its own pinned
/// contract, reached only by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlMode {
    /// Maximal runs of C0 (`U+0000`–`U+001F`) and DEL (`U+007F`) only: the
    /// adopted behavior, byte-identical to the ported call-site regex.
    C0,
    /// Maximal runs of every non-printable scalar — C0, DEL, C1
    /// (`U+0080`–`U+009F`), line/paragraph separators (`U+2028`, `U+2029`),
    /// format/bidi controls (`U+200B`, `U+202E`, `U+2066`–`U+2069`),
    /// non-ASCII spaces (`U+00A0`, `U+3000`, ...), unassigned and
    /// private-use scalars — collapsed to one ASCII space. The predicate is
    /// `crate::fold_impl::is_printable` over `fold_table::PRINTABLE_RANGES`,
    /// the crate's single printability oracle, already differentially pinned
    /// to CPython's `str.isprintable()`: zero new tables, zero new
    /// dependencies.
    Nonprintable,
}

/// The accepted mode names, in documentation order: the single spelling
/// both the parser and the error messages use.
pub const CONTROL_MODE_NAMES: &[&str] = &["c0", "nonprintable"];

impl ControlMode {
    /// Parse one of [`CONTROL_MODE_NAMES`]; `None` for anything else (the
    /// caller owns the error type and message).
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "c0" => Some(ControlMode::C0),
            "nonprintable" => Some(ControlMode::Nonprintable),
            _ => None,
        }
    }

    /// Whether `c` is in this mode's scrub set. `masked` marks a position
    /// whose original scalar was a lone surrogate: it is not printable, while
    /// the `U+FFFD` replacement now standing there is.
    fn is_scrubbed(self, c: char, masked: bool) -> bool {
        match self {
            ControlMode::C0 => matches!(c, '\0'..='\x1f' | '\x7f'),
            ControlMode::Nonprintable => !is_printable_with(c, masked),
        }
    }
}

/// Replace every maximal scrubbed run in `text` with a single ASCII space,
/// under the requested mode.
///
/// * No scrubbed character anywhere: `text` comes back unchanged
///   (`Cow::Borrowed`), the identity path.
/// * Otherwise each maximal run (one control or a hundred adjacent ones)
///   becomes exactly one `" "`, including runs at either edge (no
///   strip: `"a\x00"` becomes `"a "`, and edge whitespace is the caller's
///   `.strip()` to own, the way the three adopted call sites already do).
pub fn strip_controls_mode(text: &str, mode: ControlMode) -> Cow<'_, str> {
    strip_controls_mode_masked(text, mode, &[])
}

/// [`strip_controls_mode`] over text carrying a [`PrintabilityMask`]: the
/// masked positions (neutralized lone surrogates) join the non-printable run
/// under `nonprintable`, while `c0` keeps them as their `U+FFFD` replacement
/// (a surrogate is not a C0 control).
pub(crate) fn strip_controls_mode_masked<'a>(
    text: &'a str,
    mode: ControlMode,
    mask: PrintabilityMask<'_>,
) -> Cow<'a, str> {
    let mut cursor = MaskCursor::new(mask);
    let mut scrubbed = |index: usize, c: char| mode.is_scrubbed(c, cursor.masked(index));
    let Some((first_index, (first, _))) = text
        .char_indices()
        .enumerate()
        .find(|&(index, (_, c))| scrubbed(index, c))
    else {
        return Cow::Borrowed(text);
    };
    // `first` is a `char_indices` offset: a char boundary by construction.
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..first]);
    let mut in_run = false;
    for (index, c) in text[first..].chars().enumerate() {
        if scrubbed(first_index + index, c) {
            if !in_run {
                out.push(' ');
                in_run = true;
            }
        } else {
            out.push(c);
            in_run = false;
        }
    }
    Cow::Owned(out)
}

/// Replace every maximal C0/DEL run in `text` with a single ASCII space:
/// the adopted `ControlMode::C0` contract, unchanged.
pub fn strip_controls(text: &str) -> Cow<'_, str> {
    strip_controls_mode(text, ControlMode::C0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(text: &str) -> String {
        strip_controls(text).into_owned()
    }

    #[test]
    fn clean_input_is_identity() {
        let text = "plain text, café, emoji \u{1f600}, C1 \u{0085} untouched";
        assert!(matches!(strip_controls(text), Cow::Borrowed(_)));
    }

    #[test]
    fn empty_input_is_identity() {
        assert!(matches!(strip_controls(""), Cow::Borrowed(_)));
    }

    #[test]
    fn single_controls_become_single_spaces() {
        assert_eq!(owned("a\x00b"), "a b");
        assert_eq!(owned("a\x7fb"), "a b");
        assert_eq!(owned("a\x1fb"), "a b");
    }

    #[test]
    fn runs_collapse_to_one_space() {
        // The whole C0 range plus DEL in one run: one space, not 33.
        let mut run = String::from("a");
        for cp in 0x00..=0x1fu32 {
            run.push(char::from_u32(cp).unwrap());
        }
        run.push('\x7f');
        run.push('b');
        assert_eq!(owned(&run), "a b");
    }

    #[test]
    fn whitespace_controls_are_scrubbed_too() {
        // \t \n \r are C0: the regex this replaces eats them, so this does.
        assert_eq!(owned("a\tb"), "a b");
        assert_eq!(owned("a\nb"), "a b");
        assert_eq!(owned("a\rb"), "a b");
        assert_eq!(owned("a\r\nb"), "a b");
    }

    #[test]
    fn edge_runs_become_edge_spaces_without_stripping() {
        assert_eq!(owned("\x00abc"), " abc");
        assert_eq!(owned("abc\x00"), "abc ");
        assert_eq!(owned("\x00"), " ");
    }

    #[test]
    fn c1_controls_pass_through_untouched() {
        // U+0080–U+009F are not in the scrub set (the adopted regexes do
        // not cover them either): NEL, and the range endpoints, survive.
        assert!(matches!(strip_controls("\u{0080}"), Cow::Borrowed(_)));
        assert!(matches!(strip_controls("\u{0085}"), Cow::Borrowed(_)));
        assert!(matches!(strip_controls("\u{009f}"), Cow::Borrowed(_)));
        assert_eq!(owned("a\u{0085}b"), "a\u{0085}b");
    }

    #[test]
    fn adjacent_runs_stay_separate_across_clean_text() {
        assert_eq!(owned("a\x00b\x00c"), "a b c");
    }

    #[test]
    fn multibyte_text_around_controls_is_preserved() {
        assert_eq!(owned("caf\u{e9}\x00\u{1f600}"), "caf\u{e9} \u{1f600}");
    }

    // --- ControlMode::Nonprintable (mode = "nonprintable") ---

    fn owned_nonprintable(text: &str) -> String {
        strip_controls_mode(text, ControlMode::Nonprintable).into_owned()
    }

    #[test]
    fn c0_mode_is_the_unchanged_default() {
        // The explicit name parses to the same mode the bare call runs:
        // whatever the bare call does, the named default does.
        assert_eq!(
            strip_controls_mode("a\x00\u{0085}b", ControlMode::C0),
            strip_controls("a\x00\u{0085}b")
        );
        assert_eq!(owned("a\x00\u{0085}b"), "a \u{0085}b");
    }

    #[test]
    fn nonprintable_collapses_each_control_class() {
        // DEL, C1 endpoints, Zl/Zp, Cf bidi/ZWSP, non-ASCII Zs spaces.
        assert_eq!(owned_nonprintable("a\x7fb"), "a b");
        assert_eq!(owned_nonprintable("a\u{0080}\u{009f}b"), "a b");
        assert_eq!(owned_nonprintable("a\u{2028}\u{2029}b"), "a b");
        assert_eq!(
            owned_nonprintable("a\u{200b}\u{202e}\u{2066}\u{2069}b"),
            "a b"
        );
        assert_eq!(owned_nonprintable("a\u{00a0}\u{3000}b"), "a b");
    }

    #[test]
    fn nonprintable_collapses_mixed_runs_to_one_space() {
        // C0 + DEL + C1 + bidi + non-ASCII space in one run: one space.
        let run = "a\x00\x7f\u{0085}\u{202e}\u{00a0}b";
        assert_eq!(owned_nonprintable(run), "a b");
        // Adjacent runs stay separate across clean text, like C0.
        assert_eq!(owned_nonprintable("a\x00b\u{00a0}c"), "a b c");
    }

    #[test]
    fn nonprintable_keeps_ascii_space_and_printables() {
        let text = "score: 4, caf\u{e9}, \u{1f600}, \u{4e16}";
        assert!(matches!(
            strip_controls_mode(text, ControlMode::Nonprintable),
            Cow::Borrowed(_)
        ));
        assert_eq!(owned_nonprintable("a b"), "a b");

        // Printable does not mean visibly rendered: default-ignorable and
        // blank-width scalars still belong to this mode's identity set.
        let printable_renderless = "\u{034f}\u{115f}\u{1160}\u{2800}\u{3164}\u{fe0f}\u{ffa0}";
        assert!(matches!(
            strip_controls_mode(printable_renderless, ControlMode::Nonprintable),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn nonprintable_identity_is_borrowed_when_all_printable() {
        let text = "plain printable text \u{1f600}";
        assert!(matches!(
            strip_controls_mode(text, ControlMode::Nonprintable),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn nonprintable_edge_runs_become_edge_spaces_without_stripping() {
        assert_eq!(owned_nonprintable("\u{00a0}abc"), " abc");
        assert_eq!(owned_nonprintable("abc\u{2028}"), "abc ");
        assert_eq!(owned_nonprintable("\u{0085}"), " ");
    }

    #[test]
    fn nonprintable_collapses_multibyte_boundaries_cleanly() {
        // Astral and C1 scalars around printable multibyte text.
        assert_eq!(
            owned_nonprintable("caf\u{e9}\u{009f}\u{1f600}"),
            "caf\u{e9} \u{1f600}"
        );
        // Unassigned and private-use scalars are non-printable too.
        assert_eq!(owned_nonprintable("a\u{0378}\u{e000}b"), "a b");
    }

    #[test]
    fn nonprintable_is_idempotent() {
        let once = owned_nonprintable("a\x00\u{00a0}\u{202e}b");
        assert!(matches!(
            strip_controls_mode(&once, ControlMode::Nonprintable),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn from_name_round_trips_the_documented_names() {
        assert_eq!(ControlMode::from_name("c0"), Some(ControlMode::C0));
        assert_eq!(
            ControlMode::from_name("nonprintable"),
            Some(ControlMode::Nonprintable)
        );
        assert_eq!(ControlMode::from_name(""), None);
        assert_eq!(ControlMode::from_name("C0"), None);
        assert_eq!(ControlMode::from_name("nonprintable "), None);
    }

    #[test]
    fn control_mode_names_are_the_documented_set() {
        assert_eq!(CONTROL_MODE_NAMES, &["c0", "nonprintable"]);
        for name in CONTROL_MODE_NAMES {
            assert!(ControlMode::from_name(name).is_some(), "{name}");
        }
    }

    #[test]
    fn nonprintable_agrees_with_is_printable_per_scalar() {
        // The whole mode rests on the shared oracle: for every scrubbed
        // output boundary, the input scalar was exactly a non-printable one.
        for cp in [
            0x09u32, 0x1f, 0x20, 0x7f, 0x85, 0xa0, 0x2028, 0x202e, 0x3000, 0x1f600,
        ] {
            let c = char::from_u32(cp).unwrap();
            let scrubbed = ControlMode::Nonprintable.is_scrubbed(c, false);
            assert_eq!(scrubbed, !crate::fold_impl::is_printable(c), "U+{cp:04X}");
        }
    }

    #[test]
    fn masked_nonprintable_joins_the_run_while_c0_keeps_the_replacement() {
        // A neutralized lone surrogate is `U+FFFD` at a masked position: not a
        // C0 control, so `c0` keeps it; not printable, so `nonprintable`
        // collapses it with the surrounding run.
        assert_eq!(
            strip_controls_mode_masked("a\u{FFFD}b", ControlMode::Nonprintable, &[1]),
            "a b"
        );
        assert_eq!(
            strip_controls_mode_masked("a\u{FFFD}b", ControlMode::C0, &[1]),
            "a\u{FFFD}b"
        );
        // Adjacent masked positions join one run; a literal `U+FFFD` between
        // them would have split it.
        assert_eq!(
            strip_controls_mode_masked("a\u{FFFD}\u{FFFD}b", ControlMode::Nonprintable, &[1, 2]),
            "a b"
        );
        // Unmasked, the same scalar is printable: identity, borrowed.
        assert!(matches!(
            strip_controls_mode_masked("a\u{FFFD}b", ControlMode::Nonprintable, &[]),
            Cow::Borrowed(_)
        ));
    }
}
