//! `strip_controls` never panics on an arbitrary string, emits no C0/DEL
//! character (and, with `strip_ansi`, no escape sequence introducer), is
//! idempotent, and the identity path never lies: a borrowed return is
//! byte-identical to the input. Both modes (`c0`, `nonprintable`), both
//! replacement policies (`" "`, `""`), and both ANSI settings are driven over
//! the same corpus.
//!
//! The per-mode scrub sets themselves are the unit tests' oracle pins
//! (`src/controls_impl.rs`, differentially checked against
//! `fold_impl::is_printable`); the mode predicate is crate-private, so this
//! target pins the mode-agnostic structural invariants instead: identity
//! honesty, idempotence, no-C0/DEL survival, the byte-identical default lane,
//! and the superset relation between the modes (nonprintable scrubs a superset
//! of c0's set, so its output is never longer, per char).

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::controls_impl::{
    ControlMode, ControlReplacement, ControlScrubOptions, strip_controls_mode,
    strip_controls_with_options,
};

fn has_c0_or_del(s: &str) -> bool {
    s.chars().any(|c| matches!(c, '\0'..='\x1f' | '\x7f'))
}

/// Whether `c` introduces an 8-bit C1 sequence. Such a scalar always enters a
/// sequence state, so a `strip_ansi` output never holds one.
fn is_c1_introducer(c: char) -> bool {
    matches!(
        c,
        '\u{0090}' | '\u{0098}' | '\u{009b}' | '\u{009d}' | '\u{009e}' | '\u{009f}'
    )
}

fn options(
    mode: ControlMode,
    replacement: ControlReplacement,
    strip_ansi: bool,
) -> ControlScrubOptions {
    // The options struct is non-exhaustive outside its own crate.
    let mut options = ControlScrubOptions::default();
    options.mode = mode;
    options.replacement = replacement;
    options.strip_ansi = strip_ansi;
    options
}

/// The structural invariants every policy must keep on `s`; returns the
/// output's char count for the cross-mode check.
fn check_policy(options: ControlScrubOptions, s: &str) -> usize {
    let out = strip_controls_with_options(s, options);
    let got = out.as_ref();

    // Both modes scrub C0/DEL, so no output holds one whether or not ANSI
    // sequences were removed.
    assert!(
        !has_c0_or_del(got),
        "{options:?}: scrubbed output still holds a C0/DEL char on {s:?}: {got:?}"
    );
    if options.strip_ansi {
        assert!(
            !got.chars().any(is_c1_introducer),
            "{options:?}: a strip_ansi output still holds a C1 introducer on {s:?}: {got:?}"
        );
    }
    match &out {
        std::borrow::Cow::Borrowed(_) => {
            assert_eq!(
                got, s,
                "{options:?}: identity path borrowed a changed value"
            );
        }
        std::borrow::Cow::Owned(_) => {
            // An owned return always rewrote at least one run or removed at
            // least one sequence, so its text cannot equal the input.
            assert_ne!(got, s, "{options:?}: allocated an unchanged copy of {s:?}");
        }
    }

    // The adopted default lane is byte-identical to the pre-existing spelling.
    if !options.strip_ansi && options.replacement == ControlReplacement::Space {
        assert_eq!(
            got,
            strip_controls_mode(s, options.mode).as_ref(),
            "{options:?}: default policy diverged from strip_controls_mode on {s:?}"
        );
    }

    // Idempotence: the output is already clean, so a second pass borrows.
    assert!(
        matches!(
            strip_controls_with_options(got, options),
            std::borrow::Cow::Borrowed(_)
        ),
        "{options:?} is not idempotent on {s:?}"
    );
    got.chars().count()
}

fuzz_target!(|s: &str| {
    let replacements = [ControlReplacement::Space, ControlReplacement::Delete];
    for strip_ansi in [false, true] {
        for replacement in replacements {
            let c0_chars = check_policy(options(ControlMode::C0, replacement, strip_ansi), s);
            let nonprintable_chars = check_policy(
                options(ControlMode::Nonprintable, replacement, strip_ansi),
                s,
            );
            // Mode superset relation: nonprintable scrubs a superset of c0's
            // set, so its output can never be longer, per char.
            assert!(
                nonprintable_chars <= c0_chars,
                "nonprintable outgrew c0 on {s:?} (ansi={strip_ansi}, {replacement:?}): \
                 {nonprintable_chars} > {c0_chars} chars"
            );
        }
    }
});
