//! Control-run scrub under a closed mode and replacement policy, with optional
//! ANSI/VT500 sequence removal: the pure-Rust core of `tors.strip_controls`.
//!
//! The default options ([`ControlMode::C0`], [`ControlReplacement::Space`])
//! replace every maximal run of C0 controls (`U+0000`–`U+001F`) and DEL
//! (`U+007F`) with a single ASCII space: the shape model-authored display text
//! needs before it is stored or served (a chatty or injected model cannot
//! plant terminal control sequences in a row the UI renders).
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
//! Two policies extend the same single pass, both closed sets so a caller
//! cannot invent behavior:
//!
//! * [`ControlReplacement::Delete`] (`replacement=""`) deletes a scrubbed
//!   run instead of writing a space, for text with no display contract at
//!   all. The default ([`ControlReplacement::Space`]) is the adopted shape.
//! * `strip_ansi` removes ANSI/VT500 escape sequences: CSI, OSC (terminated by
//!   BEL, `ESC \`, or the 8-bit `U+009C` ST), DCS, SOS/PM/APC, two-byte
//!   escapes, and their 8-bit C1 equivalents. The transitions come from
//!   `anstyle-parse`'s ECMA-48 (Paul Williams) table, driven directly through
//!   `state_change`: no `Parser`, no parameter buffer, no allocation beyond
//!   the output. An unterminated sequence at end of input is dropped. A
//!   non-ASCII scalar is classified as a whole scalar, never as a UTF-8
//!   continuation byte, so `'Ü'` (`C3 9C`) stays text and a stray `0x9C`
//!   byte cannot terminate a sequence. A scrubbed run interrupted by a
//!   deleted sequence stays one run (`"\x00\x1b[31m\x00"` becomes `" "`).
//!
//! One forward pass over `chars`, O(n), allocating only when the input
//! actually changes (the crate's `Cow` identity convention: `tors.strip_controls(s)
//! is s` exactly when `s` survives the requested scrub unchanged).
//!
//! The same module owns [`strip_unstorable`], the narrower deletion policy a
//! storage boundary needs: it removes only `U+0000` and masked lone UTF-16
//! surrogates, the two scalar classes a PostgreSQL `text`/`varchar`/`jsonb`
//! string value cannot hold, and keeps every other scalar (newlines, tabs,
//! the remaining C0/C1 controls, literal `U+FFFD`, all ordinary Unicode)
//! verbatim. It is deliberately not a scrub: nothing is replaced, and the
//! printability table is not consulted, because valid text may be
//! non-printable and still storable.

use std::borrow::Cow;

use anstyle_parse::state::{Action, State, state_change};
use memchr::{memchr, memchr2};

use crate::fold_impl::{MaskCursor, PrintabilityMask, is_printable_with};

/// The scrub modes `strip_controls` accepts.
///
/// A separate closed type (the [`CONTROL_MODE_NAMES`] spelled alongside it)
/// so the default keeps its adopted C0/DEL contract byte-identical and a
/// caller cannot widen it by accident; the maximal mode is its own pinned
/// contract, reached only by name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ControlMode {
    /// Maximal runs of C0 (`U+0000`–`U+001F`) and DEL (`U+007F`) only: the
    /// adopted behavior, byte-identical to the ported call-site regex.
    #[default]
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

/// What a scrubbed run becomes: one ASCII space (the default) or nothing.
///
/// A closed typed policy rather than a free string. The two values are the
/// whole contract, so a caller cannot amplify output by supplying a longer
/// replacement for every control character. The boundary spellings are `" "`
/// and `""` ([`CONTROL_REPLACEMENT_NAMES`]); every other string is refused
/// at the boundary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ControlReplacement {
    /// One ASCII space per maximal scrubbed run.
    #[default]
    Space,
    /// Delete the scrubbed characters, emitting nothing for a run.
    Delete,
}

/// The accepted replacement names, in documentation order.
pub const CONTROL_REPLACEMENT_NAMES: &[&str] = &[" ", ""];

impl ControlReplacement {
    /// Parse one of [`CONTROL_REPLACEMENT_NAMES`]; `None` for anything else
    /// (the caller owns the error type and message).
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            " " => Some(ControlReplacement::Space),
            "" => Some(ControlReplacement::Delete),
            _ => None,
        }
    }
}

/// One control scrub: the mode, the replacement policy, and whether ANSI/VT500
/// sequences are removed.
///
/// [`Default`] is the adopted contract (C0/DEL, one space, no ANSI parsing),
/// which is exactly what `strip_controls(text)` has always run. The struct is
/// non-exhaustive, so external code builds it from [`Default`] and assigns the
/// fields it changes; a later additive option then stays a compatible change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ControlScrubOptions {
    /// Which scalars are scrubbed.
    pub mode: ControlMode,
    /// What a scrubbed run becomes.
    pub replacement: ControlReplacement,
    /// Whether ANSI/VT500 escape sequences are removed from the text.
    pub strip_ansi: bool,
}

/// The output of one walk, which stays the input borrow until the walk's
/// first change.
///
/// The buffer is allocated lazily, at the first character the walk actually
/// changes: everything before that point is still the untouched input prefix,
/// so a walk that changes nothing never allocates and returns a borrow.
struct LazyOutput<'a> {
    text: &'a str,
    out: Option<String>,
}

impl<'a> LazyOutput<'a> {
    fn new(text: &'a str) -> Self {
        Self { text, out: None }
    }

    /// Drop one scalar: copy the still-untouched prefix up to `byte` and
    /// start the output. `byte` is a char boundary by construction (it comes
    /// from `char_indices`).
    fn drop_scalar(&mut self, byte: usize) {
        if self.out.is_none() {
            let mut out = String::with_capacity(self.text.len());
            out.push_str(&self.text[..byte]);
            self.out = Some(out);
        }
    }

    /// Keep one scalar: appended once the output has started, a no-op before
    /// that (the scalar is still part of the borrowed prefix).
    fn keep(&mut self, c: char) {
        if let Some(out) = &mut self.out {
            out.push(c);
        }
    }

    fn finish(self) -> Cow<'a, str> {
        match self.out {
            Some(out) => Cow::Owned(out),
            None => Cow::Borrowed(self.text),
        }
    }
}

/// One scrub walk: the lazy output plus the run and replacement state that
/// turns a maximal scrubbed run into one replacement.
struct ScrubSink<'a> {
    out: LazyOutput<'a>,
    in_run: bool,
    replacement: ControlReplacement,
}

impl<'a> ScrubSink<'a> {
    fn new(text: &'a str, replacement: ControlReplacement) -> Self {
        Self {
            out: LazyOutput::new(text),
            in_run: false,
            replacement,
        }
    }

    /// Keep one scalar.
    fn keep(&mut self, c: char) {
        self.out.keep(c);
        self.in_run = false;
    }

    /// Scrub one scalar: write the replacement once per maximal run.
    fn scrub(&mut self, byte: usize) {
        if self.in_run {
            return;
        }
        self.out.drop_scalar(byte);
        if self.replacement == ControlReplacement::Space {
            self.out.keep(' ');
        }
        self.in_run = true;
    }

    /// Drop one scalar (a byte of a removed ANSI/VT500 sequence). The run
    /// state is deliberately untouched: a control run continues across a
    /// deleted sequence.
    fn discard(&mut self, byte: usize) {
        self.out.drop_scalar(byte);
    }

    fn finish(self) -> Cow<'a, str> {
        self.out.finish()
    }
}

/// The sequence a C1 scalar introduces, or `None` for every other scalar.
fn c1_sequence_state(c: char) -> Option<State> {
    match c {
        '\u{0090}' => Some(State::DcsEntry),
        '\u{0098}' => Some(State::SosPmApcString),
        '\u{009b}' => Some(State::CsiEntry),
        '\u{009d}' => Some(State::OscString),
        '\u{009e}' | '\u{009f}' => Some(State::SosPmApcString),
        _ => None,
    }
}

/// Classify one non-ASCII scalar against the current VT500 state.
fn scrub_non_ascii(
    state: &mut State,
    c: char,
    masked: bool,
    mode: ControlMode,
    sink: &mut ScrubSink<'_>,
    byte: usize,
) {
    match *state {
        State::Ground => scrub_ground_scalar(state, c, masked, mode, sink, byte),
        // An ASCII escape sequence cannot be continued by a non-ASCII scalar.
        // The sequence is abandoned and the scalar is classified as if it had
        // arrived in Ground, so text right after a truncated introducer is
        // never swallowed.
        State::Escape
        | State::EscapeIntermediate
        | State::CsiEntry
        | State::CsiParam
        | State::CsiIntermediate
        | State::CsiIgnore => {
            *state = State::Ground;
            scrub_ground_scalar(state, c, masked, mode, sink, byte);
        }
        // Every string sequence owns its payload: only the terminator and a
        // nested C1 introducer mean anything, everything else is dropped
        // whole.
        State::OscString
        | State::DcsEntry
        | State::DcsParam
        | State::DcsIntermediate
        | State::DcsPassthrough
        | State::DcsIgnore
        | State::SosPmApcString => {
            if c == '\u{009c}' {
                *state = State::Ground;
            } else if let Some(sequence) = c1_sequence_state(c) {
                *state = sequence;
            }
            sink.discard(byte);
        }
        // The walk never stores either state: `Anywhere` is the transition
        // table's "no state change" marker, consumed before it can be stored,
        // and `Utf8` belongs to byte-wise parsers, while this walk hands the
        // table already-decoded scalars.
        State::Anywhere | State::Utf8 => sink.discard(byte),
    }
}

/// Classify one non-ASCII scalar under Ground rules.
fn scrub_ground_scalar(
    state: &mut State,
    c: char,
    masked: bool,
    mode: ControlMode,
    sink: &mut ScrubSink<'_>,
    byte: usize,
) {
    if let Some(sequence) = c1_sequence_state(c) {
        *state = sequence;
        sink.discard(byte);
    } else if mode.is_scrubbed(c, masked) {
        sink.scrub(byte);
    } else {
        sink.keep(c);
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
    strip_controls_with_options(
        text,
        ControlScrubOptions {
            mode,
            ..ControlScrubOptions::default()
        },
    )
}

/// [`strip_controls_mode`] over text carrying a [`PrintabilityMask`]: the
/// masked positions (neutralized lone surrogates) join the non-printable run
/// under `nonprintable`, while `c0` keeps them as their `U+FFFD` replacement
/// (a surrogate is not a C0 control).
pub fn strip_controls_mode_masked<'a>(
    text: &'a str,
    mode: ControlMode,
    mask: PrintabilityMask<'_>,
) -> Cow<'a, str> {
    strip_controls_with_options_masked(
        text,
        ControlScrubOptions {
            mode,
            ..ControlScrubOptions::default()
        },
        mask,
    )
}

/// `strip_controls` with an explicit [`ControlScrubOptions`]: the mode, the
/// replacement policy, and whether ANSI/VT500 sequences are stripped.
///
/// A scrub that changes nothing returns `Cow::Borrowed(text)`, whichever
/// policies are selected: clean text with `strip_ansi` set is still the
/// identity when the scan finds no sequence to remove.
pub fn strip_controls_with_options<'a>(
    text: &'a str,
    options: ControlScrubOptions,
) -> Cow<'a, str> {
    strip_controls_with_options_masked(text, options, &[])
}

/// [`strip_controls_with_options`] over text carrying a [`PrintabilityMask`].
///
/// The mask is consulted once per scalar in ascending order, so it stays
/// aligned with the text whether or not sequences are being removed.
pub fn strip_controls_with_options_masked<'a>(
    text: &'a str,
    options: ControlScrubOptions,
    mask: PrintabilityMask<'_>,
) -> Cow<'a, str> {
    if options.strip_ansi && memchr2(0x1b, 0xc2, text.as_bytes()).is_some() {
        strip_ansi_masked(text, options, mask)
    } else {
        strip_plain_masked(text, options, mask)
    }
}

/// The no-sequence walk: every scalar is classified by the mode alone.
fn strip_plain_masked<'a>(
    text: &'a str,
    options: ControlScrubOptions,
    mask: PrintabilityMask<'_>,
) -> Cow<'a, str> {
    let mut cursor = MaskCursor::new(mask);
    let mut sink = ScrubSink::new(text, options.replacement);
    for (index, (byte, c)) in text.char_indices().enumerate() {
        if options.mode.is_scrubbed(c, cursor.masked(index)) {
            sink.scrub(byte);
        } else {
            sink.keep(c);
        }
    }
    sink.finish()
}

/// The sequence-aware walk: [`strip_plain_masked`] with the VT500 transition
/// table in front, so sequence bytes are deleted while every other scalar
/// still reaches the mode's scrub predicate.
///
/// `memchr2` has already established that the text holds an ESC byte or a
/// `0xC2` lead byte, so the scan can start here; a `0xC2` may introduce an
/// ordinary `U+0080`–`U+00BF` scalar instead of a C1 control, which is why
/// the walk classifies decoded scalars rather than bytes.
fn strip_ansi_masked<'a>(
    text: &'a str,
    options: ControlScrubOptions,
    mask: PrintabilityMask<'_>,
) -> Cow<'a, str> {
    let mut cursor = MaskCursor::new(mask);
    let mut sink = ScrubSink::new(text, options.replacement);
    let mode = options.mode;
    let mut state = State::Ground;
    for (index, (byte, c)) in text.char_indices().enumerate() {
        let masked = cursor.masked(index);
        if c.is_ascii() {
            let (next, action) = state_change(state, c as u8);
            if next != State::Anywhere {
                state = next;
            }
            match action {
                Action::Print | Action::Execute => {
                    if mode.is_scrubbed(c, masked) {
                        sink.scrub(byte);
                    } else {
                        sink.keep(c);
                    }
                }
                // Every other action is sequence machinery (parameters,
                // intermediates, dispatch, string payload, cancellation): the
                // scalar belongs to the sequence and is dropped.
                Action::Nop
                | Action::Clear
                | Action::Collect
                | Action::CsiDispatch
                | Action::EscDispatch
                | Action::Hook
                | Action::Ignore
                | Action::OscEnd
                | Action::OscPut
                | Action::OscStart
                | Action::Param
                | Action::Put
                | Action::Unhook
                | Action::BeginUtf8 => sink.discard(byte),
            }
        } else {
            scrub_non_ascii(&mut state, c, masked, mode, &mut sink, byte);
        }
    }
    sink.finish()
}

/// Replace every maximal C0/DEL run in `text` with a single ASCII space:
/// the adopted `ControlMode::C0` contract, unchanged.
pub fn strip_controls(text: &str) -> Cow<'_, str> {
    strip_controls_mode(text, ControlMode::C0)
}

/// Delete every scalar a PostgreSQL `text`/`varchar`/`jsonb` string value
/// cannot hold: `U+0000` and the [`PrintabilityMask`] positions (lone UTF-16
/// surrogates the FFI boundary neutralized to `U+FFFD`).
///
/// Every other scalar is kept verbatim: `\n`, `\r`, `\t`, the rest of C0
/// (`U+0001`–`U+001F`) and DEL, C1 controls, a literal `U+FFFD`, and all
/// ordinary Unicode, astral scalars included. This is the storage-safety
/// primitive, not a display scrub: nothing is replaced, and the printability
/// oracle is not consulted, because non-printable text can still be storable.
/// Reach for [`strip_controls`] when control runs must become spaces.
///
/// Text with neither a NUL nor a masked position comes back as
/// `Cow::Borrowed`, which the bindings turn into the argument object itself.
pub fn strip_unstorable(text: &str) -> Cow<'_, str> {
    strip_unstorable_masked(text, &[])
}

/// [`strip_unstorable`] over text carrying a [`PrintabilityMask`].
///
/// Only an actual deletion starts the output buffer, so a mask that points
/// past the text (or a text with no NUL) still returns the input borrow.
pub fn strip_unstorable_masked<'a>(text: &'a str, mask: PrintabilityMask<'_>) -> Cow<'a, str> {
    if mask.is_empty() && memchr(0, text.as_bytes()).is_none() {
        return Cow::Borrowed(text);
    }
    let mut cursor = MaskCursor::new(mask);
    let mut out = LazyOutput::new(text);
    for (index, (byte, c)) in text.char_indices().enumerate() {
        let masked = cursor.masked(index);
        if c == '\0' || masked {
            out.drop_scalar(byte);
        } else {
            out.keep(c);
        }
    }
    out.finish()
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
    fn nonprintable_drops_exactly_the_non_printable_ascii_scalars() {
        for cp in 0u8..=0x7f {
            let c = char::from(cp);
            let text = c.to_string();
            let expected = if matches!(c, ' '..='~') {
                text
            } else {
                " ".to_string()
            };
            assert_eq!(
                owned_nonprintable(&c.to_string()),
                expected,
                "{c:?} U+{cp:04X}"
            );
        }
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

    // --- ANSI/VT500 sequence removal (strip_ansi) ---

    fn scrubbed(
        text: &str,
        mode: ControlMode,
        strip_ansi: bool,
        replacement: ControlReplacement,
    ) -> String {
        strip_controls_with_options(
            text,
            ControlScrubOptions {
                mode,
                replacement,
                strip_ansi,
            },
        )
        .into_owned()
    }

    fn ansi_c0(text: &str) -> String {
        scrubbed(text, ControlMode::C0, true, ControlReplacement::Space)
    }

    #[test]
    fn ansi_sequences_are_removed_in_one_pass() {
        // CSI, private and multi-parameter forms, colour and cursor control.
        assert_eq!(ansi_c0("render\x1b[31mred\x1b[0m!"), "renderred!");
        assert_eq!(ansi_c0("a\x1b[1;31;48;5;232mred"), "ared");
        assert_eq!(ansi_c0("a\x1b[?25lb"), "ab");
        // OSC terminated by BEL and by the two-byte `ESC \\` ST.
        assert_eq!(ansi_c0("a\x1b]0;title\x07b"), "ab");
        assert_eq!(ansi_c0("a\x1b]8;;https://example.com\x1b\\link"), "alink");
        // DCS, SOS, PM and APC, each closed by `ESC \\`.
        assert_eq!(ansi_c0("a\x1bP1;2|payload\x1b\\b"), "ab");
        assert_eq!(ansi_c0("a\x1bXpayload\x1b\\b"), "ab");
        assert_eq!(ansi_c0("a\x1b^payload\x1b\\b"), "ab");
        assert_eq!(ansi_c0("a\x1b_payload\x1b\\b"), "ab");
        // Two-byte escapes keep their final byte out of the output too.
        assert_eq!(ansi_c0("a\x1bMb"), "ab");
        assert_eq!(ansi_c0("a\x1b7b"), "ab");
    }

    #[test]
    fn eight_bit_c1_introducers_are_removed_with_their_sequences() {
        assert_eq!(ansi_c0("a\u{009b}31mb"), "ab");
        assert_eq!(ansi_c0("a\u{009b}?25lb"), "ab");
        assert_eq!(ansi_c0("a\u{009d}0;title\u{009c}b"), "ab");
        assert_eq!(ansi_c0("a\u{0090}payload\u{009c}b"), "ab");
        assert_eq!(ansi_c0("a\u{0098}payload\u{009c}b"), "ab");
        assert_eq!(ansi_c0("a\u{009e}payload\u{009c}b"), "ab");
        assert_eq!(ansi_c0("a\u{009f}payload\u{009c}b"), "ab");
    }

    #[test]
    fn unterminated_sequences_are_dropped_at_end_of_input() {
        assert_eq!(ansi_c0("keep\x1b[31"), "keep");
        assert_eq!(ansi_c0("keep\x1b]0;title"), "keep");
        assert_eq!(ansi_c0("keep\u{009d}payload"), "keep");
        assert_eq!(ansi_c0("keep\x1b"), "keep");
    }

    #[test]
    fn a_control_run_continues_across_a_deleted_sequence() {
        // The run writer is untouched by sequence bytes: the two NULs around
        // the colour escape are one run, not two.
        assert_eq!(ansi_c0("\x00\x1b[31m\x00"), " ");
        assert_eq!(ansi_c0("\x00\x1b[31m\x00b"), " b");
        assert_eq!(
            scrubbed(
                "\x00\x1b[31m\x00b",
                ControlMode::C0,
                true,
                ControlReplacement::Delete
            ),
            "b"
        );
    }

    #[test]
    fn c0_controls_execute_inside_sequences_without_ending_them() {
        // The VT500 table executes C0 in every state; a newline does not
        // cancel the escape, so the `b` after it is still sequence material
        // and only the newline's replacement survives.
        assert_eq!(ansi_c0("foo\x1b\nbar"), "foo ar");
        assert_eq!(ansi_c0("a\x1b[3\x001mb"), "a b");
    }

    #[test]
    fn can_and_sub_cancel_sequences_and_are_scrubbed() {
        for cancel in ['\x18', '\x1a'] {
            assert_eq!(ansi_c0(&format!("a\x1b[31{cancel}b")), "a b");
            assert_eq!(ansi_c0(&format!("a\x1b]title{cancel}b")), "a b");
        }
    }

    #[test]
    fn c1_introducers_restart_string_sequences() {
        // An OSC payload ends when a C1 CSI starts a fresh sequence; the old
        // payload and the CSI machinery both stay out of the text.
        assert_eq!(ansi_c0("a\x1b]old\u{009b}31mred"), "ared");
        // The same Anywhere rule replaces a DCS with an OSC, whose ST returns
        // the walk to Ground without exposing either payload.
        assert_eq!(ansi_c0("a\x1bPold\u{009d}new\u{009c}b"), "ab");
    }

    #[test]
    fn non_ascii_scalars_are_classified_as_whole_scalars() {
        // Text around and after sequences survives; a continuation byte that
        // happens to equal an 8-bit C1 code never acts as one.
        assert_eq!(ansi_c0("\u{00dc}\x1b[31mred"), "\u{00dc}red");
        assert_eq!(
            ansi_c0("\u{041b}\u{0110}\x1b[31mtext"),
            "\u{041b}\u{0110}text"
        );
        assert_eq!(ansi_c0("\u{00a9}\x1b[31mtext"), "\u{00a9}text");
        assert_eq!(ansi_c0("caf\u{00e9} \x1b[1mtest"), "caf\u{00e9} test");
        // A payload scalar is dropped with its sequence, and `'Ü'`'s `0x9C`
        // continuation byte does not terminate the OSC early: if it did, the
        // rest of the payload would print.
        assert_eq!(ansi_c0("\x1b]0;\u{00dc}title\x07after"), "after");
        // A sequence interrupted by a non-ASCII scalar restarts in Ground.
        assert_eq!(
            ansi_c0("\u{00f6}\x1b\u{1f600}hello"),
            "\u{00f6}\u{1f600}hello"
        );
        assert_eq!(ansi_c0("\x1b\u{009b}31mhi"), "hi");
        // Each ASCII CSI substate abandons the sequence at a non-ASCII scalar
        // and reprocesses that scalar as ordinary text.
        for prefix in ["\x1b[", "\x1b[1", "\x1b[1?", "\x1b[1 "] {
            assert_eq!(ansi_c0(&format!("a{prefix}\u{00e9}b")), "a\u{00e9}b");
        }
        assert_eq!(ansi_c0("a\x1b(\u{00e9}b"), "a\u{00e9}b");
    }

    #[test]
    fn strip_ansi_keeps_the_mode_classification_outside_sequences() {
        // Sequence bytes are deleted, but every other scalar still reaches the
        // mode predicate. The last case trips the ANSI scan with a `0xC2` lead
        // byte yet holds no introducer, so it must scrub exactly as it does
        // without `strip_ansi`.
        for mode in [ControlMode::C0, ControlMode::Nonprintable] {
            for text in ["a\x00b\x7fc", "a\u{00a0}\u{2028}b", "caf\u{e9}\u{00bf}"] {
                assert_eq!(
                    scrubbed(text, mode, true, ControlReplacement::Space),
                    scrubbed(text, mode, false, ControlReplacement::Space),
                    "{mode:?} on {text:?}"
                );
            }
        }
        // C0 and DEL around a removed sequence keep their replacement policy.
        assert_eq!(ansi_c0("a\tb\x7f\x1b[31mc"), "a b c");
        assert_eq!(
            scrubbed(
                "a\tb\x7f\x1b[31mc",
                ControlMode::C0,
                true,
                ControlReplacement::Delete
            ),
            "abc"
        );
    }

    #[test]
    fn the_default_policy_is_byte_identical_to_the_non_ansi_call() {
        for text in [
            "plain",
            "a\x00b\x1fc\x7fd",
            "render\x1b[31mred\x00\x00text",
            "a\u{0085}\u{00a0}b",
            "\u{009c}standalone\u{009b}not-a-sequence",
        ] {
            for mode in [ControlMode::C0, ControlMode::Nonprintable] {
                assert_eq!(
                    scrubbed(text, mode, false, ControlReplacement::Space),
                    strip_controls_mode(text, mode),
                    "{mode:?} on {text:?}"
                );
            }
        }
    }

    #[test]
    fn the_replacement_policy_deletes_scrubbed_characters() {
        for mode in [ControlMode::C0, ControlMode::Nonprintable] {
            let delete =
                |text: &str, ansi: bool| scrubbed(text, mode, ansi, ControlReplacement::Delete);
            assert_eq!(delete("a\x00b", false), "ab");
            assert_eq!(delete("a\x00\x00\x1fb", false), "ab");
            assert_eq!(delete("\x00abc", false), "abc");
            assert_eq!(delete("abc\x7f", false), "abc");
            assert_eq!(delete("\x00", false), "");
            assert_eq!(delete("\x1b[31mred", true), "red");
            assert_eq!(delete("a\x00\x1b[31mb\x00c", true), "abc");
        }
        // `nonprintable` also deletes C1, separators, bidi controls and
        // non-ASCII spaces, so deletion must cover those too.
        assert_eq!(
            scrubbed(
                "a\u{0085}\u{2028}\u{202e}\u{00a0}b",
                ControlMode::Nonprintable,
                false,
                ControlReplacement::Delete
            ),
            "ab"
        );
    }

    #[test]
    fn a_clean_input_stays_borrowed_under_every_policy() {
        for replacement in [ControlReplacement::Space, ControlReplacement::Delete] {
            for mode in [ControlMode::C0, ControlMode::Nonprintable] {
                for text in ["", "plain text \u{1f600}", "\u{00a9}\u{00bf}"] {
                    assert!(matches!(
                        strip_controls_with_options(
                            text,
                            ControlScrubOptions {
                                mode,
                                replacement,
                                strip_ansi: true,
                            }
                        ),
                        Cow::Borrowed(_)
                    ));
                }
            }
        }
        // A standalone 8-bit ST is C1, which `c0` deliberately leaves alone:
        // its `0xC2` lead byte triggers the scan, the scalar passes, and the
        // result is still the input borrow.
        assert!(matches!(
            strip_controls_with_options(
                "\u{009c}",
                ControlScrubOptions {
                    strip_ansi: true,
                    ..ControlScrubOptions::default()
                }
            ),
            Cow::Borrowed(_)
        ));
        // The `0xC2` lead byte alone is not an introducer: a non-C1 scalar in
        // its range reaches the mode predicate and passes under `c0`.
        assert!(matches!(
            strip_controls_with_options(
                "\u{00bf}",
                ControlScrubOptions {
                    strip_ansi: true,
                    ..ControlScrubOptions::default()
                }
            ),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn ansi_output_is_idempotent() {
        for text in [
            "render\x1b[31mred\x00\x00text",
            "\x00\x1b[31m\x00",
            "a\u{009b}31m\u{00dc}b",
            "\x1b]0;title\x07tail",
            "unterminated\x1b[31",
        ] {
            for replacement in [ControlReplacement::Space, ControlReplacement::Delete] {
                let once = scrubbed(text, ControlMode::C0, true, replacement);
                assert!(matches!(
                    strip_controls_with_options(
                        &once,
                        ControlScrubOptions {
                            replacement,
                            strip_ansi: true,
                            ..ControlScrubOptions::default()
                        }
                    ),
                    Cow::Borrowed(_)
                ));
            }
        }
    }

    #[test]
    fn a_masked_surrogate_keeps_its_mode_classification_with_ansi() {
        let text = "a\u{FFFD}\x1b[31mb";
        assert_eq!(
            strip_controls_with_options_masked(
                text,
                ControlScrubOptions {
                    mode: ControlMode::Nonprintable,
                    strip_ansi: true,
                    ..ControlScrubOptions::default()
                },
                &[1]
            ),
            "a b"
        );
        assert_eq!(
            strip_controls_with_options_masked(
                text,
                ControlScrubOptions {
                    mode: ControlMode::C0,
                    strip_ansi: true,
                    ..ControlScrubOptions::default()
                },
                &[1]
            ),
            "a\u{FFFD}b"
        );
    }

    #[test]
    fn replacement_names_round_trip_the_documented_set() {
        assert_eq!(CONTROL_REPLACEMENT_NAMES, &[" ", ""]);
        assert_eq!(
            ControlReplacement::from_name(" "),
            Some(ControlReplacement::Space)
        );
        assert_eq!(
            ControlReplacement::from_name(""),
            Some(ControlReplacement::Delete)
        );
        for name in ["  ", "_", "\\n", "delete"] {
            assert_eq!(ControlReplacement::from_name(name), None, "{name:?}");
        }
    }

    #[test]
    fn default_options_are_the_adopted_contract() {
        let options = ControlScrubOptions::default();
        assert_eq!(options.mode, ControlMode::C0);
        assert_eq!(options.replacement, ControlReplacement::Space);
        assert!(!options.strip_ansi);
    }

    // --- Storage-safety deletion (strip_unstorable) ---

    fn unstorable(text: &str) -> String {
        strip_unstorable(text).into_owned()
    }

    #[test]
    fn unstorable_deletes_every_nul() {
        assert_eq!(unstorable("\0"), "");
        assert_eq!(unstorable("a\0b"), "ab");
        assert_eq!(unstorable("\0ab"), "ab");
        assert_eq!(unstorable("ab\0"), "ab");
        assert_eq!(unstorable("a\0\0b"), "ab");
    }

    #[test]
    fn unstorable_keeps_every_other_scalar_verbatim() {
        // Newlines, tabs, CR, the rest of C0, DEL, C1, a literal U+FFFD, and
        // ordinary BMP/astral text are all storable: none is touched.
        let text = concat!(
            "line\none\ttwo\rthree\x01\x1f\x7f",
            "\u{0085}\u{fffd}caf\u{e9}\u{1f600}\u{4e16}"
        );
        assert_eq!(unstorable(text), text);
        assert!(matches!(strip_unstorable(text), Cow::Borrowed(_)));
    }

    #[test]
    fn unstorable_clean_input_is_a_borrowed_identity() {
        for text in ["", "plain text \u{1f600}", "a\nb\tc\x01d\x7fe\u{fffd}"] {
            assert!(
                matches!(strip_unstorable(text), Cow::Borrowed(_)),
                "{text:?}"
            );
        }
        // A non-empty mask over a text it does not point into still borrows:
        // only a real deletion starts the output buffer.
        assert!(matches!(
            strip_unstorable_masked("plain", &[99]),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn unstorable_deletes_masked_positions() {
        assert_eq!(strip_unstorable_masked("a\u{fffd}b", &[1]), "ab");
        assert_eq!(strip_unstorable_masked("\u{fffd}\u{fffd}", &[0, 1]), "");
        assert_eq!(
            strip_unstorable_masked("a\u{fffd}b\u{fffd}c", &[1, 3]),
            "abc"
        );
    }

    #[test]
    fn unstorable_mask_stays_aligned_across_deletions() {
        // `a \0 b U+FFFD c \0 d U+FFFD e`: the mask names input character
        // indices 3 and 7, which are still the two replacements after the
        // earlier NULs are deleted.
        assert_eq!(
            strip_unstorable_masked("a\0b\u{fffd}c\0d\u{fffd}e", &[3, 7]),
            "abcde"
        );
    }

    #[test]
    fn unstorable_combines_nul_and_masked_positions() {
        assert_eq!(strip_unstorable_masked("\0a\u{fffd}b\0", &[2]), "ab");
    }

    #[test]
    fn unstorable_mask_counts_scalars_across_multibyte_text() {
        // The masked replacement follows a two-byte scalar and a four-byte
        // astral scalar. Byte or UTF-16 coordinates would delete the wrong
        // position; the mask names scalar index 2.
        assert_eq!(strip_unstorable_masked("é😀\u{fffd}x\0", &[2]), "é😀x");
    }

    #[test]
    fn unstorable_is_idempotent() {
        let once = strip_unstorable_masked("\0a\u{fffd}b\0c", &[2]).into_owned();
        assert_eq!(once, "abc");
        assert!(matches!(strip_unstorable(&once), Cow::Borrowed(_)));
    }

    #[test]
    fn unstorable_and_the_display_scrub_answer_different_questions() {
        // Deletion keeps a storable newline and tab; the display scrub folds
        // the whole control run into one space.
        assert_eq!(unstorable("a\0\n\tb"), "a\n\tb");
        assert_eq!(owned("a\0\n\tb"), "a b");
    }
}
