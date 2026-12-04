//! `strip_controls` never panics on an arbitrary string, emits no C0/DEL
//! character, is idempotent, and the identity path never lies: a borrowed
//! return is byte-identical to the input. Both modes (`c0`, `nonprintable`)
//! are driven over the same corpus. The per-mode scrub sets themselves are
//! the unit tests' oracle pins (`src/controls_impl.rs`, differentially
//! checked against `fold_impl::is_printable`); the mode predicate is
//! crate-private, so this target pins the mode-agnostic structural
//! invariants: identity honesty, idempotence, no-C0/DEL survival, and the
//! superset relation between the modes (nonprintable scrubs a superset of
//! c0's set, so its maximal runs are a coarsening: its output is never
//! longer, per char).

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::controls_impl::{ControlMode, strip_controls_mode};

fn has_c0_or_del(s: &str) -> bool {
    s.chars().any(|c| matches!(c, '\0'..='\x1f' | '\x7f'))
}

/// The structural invariants every mode must keep on `s`; returns the
/// output's char count for the cross-mode check.
fn check_mode(mode: ControlMode, name: &str, s: &str) -> usize {
    let out = strip_controls_mode(s, mode);
    let got = out.as_ref();

    // The scrub contract, C0/DEL half: both modes scrub C0/DEL, so no
    // output of either mode holds one.
    assert!(
        !has_c0_or_del(got),
        "{name}: scrubbed output still holds a C0/DEL char on {s:?}: {got:?}"
    );
    match &out {
        std::borrow::Cow::Borrowed(_) => {
            assert_eq!(got, s, "{name}: identity path borrowed a changed value");
        }
        std::borrow::Cow::Owned(_) => {
            // An owned return always rewrote at least one run: its text
            // cannot equal the input (a scrubbed char is never a space, and
            // the space it becomes is a real edit).
            assert_ne!(got, s, "{name}: allocated an unchanged copy of {s:?}");
        }
    }

    // Idempotence: the output is already clean, so a second pass borrows.
    assert!(
        matches!(
            strip_controls_mode(got, mode),
            std::borrow::Cow::Borrowed(_)
        ),
        "{name} is not idempotent on {s:?}"
    );
    got.chars().count()
}

fuzz_target!(|s: &str| {
    let c0_chars = check_mode(ControlMode::C0, "c0", s);
    let nonprintable_chars = check_mode(ControlMode::Nonprintable, "nonprintable", s);

    // Mode superset relation: nonprintable scrubs a superset of c0's set
    // (every C0/DEL position plus the non-printable ones c0 kept). Each
    // extra scrubbed position turns a kept scalar into run material — at
    // worst a run of its own, still a net removal — so the output can never
    // be longer, per char, than c0's.
    assert!(
        nonprintable_chars <= c0_chars,
        "nonprintable outgrew c0 on {s:?}: {nonprintable_chars} > {c0_chars} chars"
    );
});
