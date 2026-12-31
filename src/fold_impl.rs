//! Evasion-resistant character folding: the pure-Rust core of
//! `tors.has_visible_ink`, `tors.strip_invisible`, `tors.fold_with_offsets`,
//! and `tors.unfold_spans`.
//!
//! The problem: text that reaches a scanner can carry characters that render
//! as nothing (zero-width spaces, default-ignorable format characters,
//! blank-width fillers, bare combining joiners) or that render as something
//! else entirely (fullwidth letters, compatibility ideographs, ideographic
//! punctuation). A detector that never sees the original bytes is defeated by
//! an attacker who inserts one `U+200B`; a detector that folds the text loses
//! the ability to say *where* in the original string the match was, which is
//! what a redactor needs to splice a mask without corrupting the text.
//! `fold_with_offsets` answers both: it folds, and it reports, for every
//! output character, the index of the input character it came from, so a
//! folded-span hit maps back to an original-span redaction
//! (`unfold_spans`).
//!
//! # Modes
//!
//! Seven modes, each a fixed table or transformation, plus the search-only
//! `compact_alnum`, no configuration:
//!
//! - `minimal` strips exactly eight codepoints — `U+200B..=U+200F`,
//!   `U+2060`, `U+FEFF`, `U+00AD` — and changes nothing else.
//! - `default_ignorable` strips exactly the 17 Unicode 16.0.0
//!   `Default_Ignorable_Code_Point` ranges.
//! - `renderless` strips every scalar that renders nothing:
//!   `!is_printable(c) || is_default_ignorable(c)` plus the blank-width
//!   fillers and combining joiners that UCD classifies as printable
//!   (`U+2800`, `U+16FE4`, `U+13441`, `U+13442`, and `U+2D7F`, `U+1107F`,
//!   `U+113D0`, `U+11A47`, `U+11A99`, `U+11F42`, `U+1BC9D`). C0/C1 controls
//!   (`\t`, `\n`, `\r`, `NUL`, `DEL`) are non-printable and therefore
//!   stripped; ASCII space (`0x20`) is printable and kept.
//! - `ascii_printable` keeps only `0x20..=0x7E`: every non-ASCII scalar and
//!   every ASCII control character is dropped. This is the skeleton mode for
//!   identifiers wrapped in decoration (a token with zero-width characters or
//!   fullwidth lookalikes spliced in).
//! - `nfkc_invisible` (behind the `fold` feature) drops the `minimal` set,
//!   then applies per-scalar Unicode 17.0.0 NFKC (`unicode-normalization`
//!   0.1.25), optionally mapping the ideographic full stop `U+3002` to `.`
//!   so a fullwidth sentence end folds to the ASCII one a regex-shaped
//!   detector expects.
//! - `nfkc_default_ignorable` (behind the `fold` feature) drops the 17
//!   Unicode 16.0.0 `Default_Ignorable_Code_Point` ranges (and filters any
//!   default-ignorable expansion product), then applies per-scalar NFKC and
//!   optionally folds the ideographic full stop. ASCII whitespace (` `, `\t`,
//!   `\n`, `\r`), other C0/C1 controls, literal `U+FFFD`, neutralized lone
//!   surrogates, non-DI fillers (`U+2800`), and Turkish `İ`/`ı` stay intact,
//!   so multiline documents keep their whitespace boundaries while hidden
//!   format characters (`U+2063`, `U+034F`, `U+3164`, `U+FFA0`, Unicode Tags)
//!   and compatibility lookalikes fold away.
//! - `nfkc_renderless` (behind the `fold` feature) is the combined evasion
//!   fold: it drops every renderless scalar **and literal `U+FFFD`** (so
//!   replacement characters inserted by attackers or lossy upstream decoders
//!   cannot split identifiers or secrets), then applies per-scalar NFKC and
//!   drops any renderless scalar an expansion produces, maps the Turkish
//!   dotted and dotless I (`U+0130`, `U+0131`) to ASCII `i`, and (like
//!   `nfkc_invisible` and `nfkc_default_ignorable`) optionally folds the
//!   ideographic full stop. Every non-printable separator is dropped exactly
//!   as `renderless` drops it (`U+00A0` included), while printable NFKC
//!   expansions (`ﬁ` -> `fi`) survive whole. Literal `U+FFFD` stays
//!   UCD-printable in `renderless`, `nfkc_invisible`, `nfkc_default_ignorable`,
//!   `has_visible_ink`, `strip_invisible`, and `strip_controls`.
//! - `compact_alnum` keeps only Unicode letters (`Lu`, `Ll`, `Lt`, `Lm`, `Lo`)
//!   and decimal digits (`Nd`), dropping every mark, separator, punctuation
//!   character, and other number. It is a separate, non-normalizing search
//!   mode: it performs no NFKC or other base-mode normalization (fullwidth
//!   `ＡＢＣ` stays fullwidth and `Nl` Roman numerals like `Ⅰ` are dropped
//!   rather than normalized). It lives on [`FoldMode`] rather than [`Mode`]
//!   because deleting punctuation is meaningless to the redactor's folded
//!   lanes.
//!
//! # Options
//!
//! [`fold_with_options`] adds three optional stage flags on top of the seven
//! base [`Mode`]s, run in this fixed order after the base mode's own filtering
//! and (for the NFKC modes) per-scalar normalization: `fold_typographic` (the
//! 15 unambiguous dashes and quotes, never the primes), `casefold` (Unicode
//! default full case folding, `C + F` with no Turkic rows), and
//! `collapse_whitespace` (runs of `is_py_whitespace` to one ASCII space,
//! without trimming).
//!
//! `compact_alnum` is a separate non-normalizing search mode rather than a
//! fourth composable stage: it does not combine with the NFKC modes, refuses
//! `fold_fullstop`, `fold_typographic`, and `collapse_whitespace`, and allows
//! `casefold`, running its letter-and-digit filter after `casefold` so folding
//! `İ` drops its combining dot instead of leaking it into the compacted text.
//! An option the mode cannot carry is [`FoldOptionsError::IncompatibleOption`],
//! refused before any text is read. The legacy [`fold_with_offsets`] is the
//! same pipeline with no stage selected.
//!
//! # Tables
//!
//! The printable-scalar and letters-and-digits tables are generated
//! (`src/fold_table.rs`, `tools/gen_fold_table.py`) from Unicode 16.0.0 general
//! categories; `tests/test_fold.py` differentially pins them against CPython's
//! `str.isprintable()` and `str.isalpha() or str.isdecimal()` across BMP and
//! astral samples. The case-folding tables are generated
//! (`src/casefold_table.rs`, `tools/gen_casefold_table.py`) from the pinned
//! Unicode 17.0.0 `CaseFolding.txt`: the key matcher's simple `C + S` map and
//! the full `C + F` map the `casefold` option applies. The
//! `Default_Ignorable_Code_Point` ranges, the blank-width fillers, and the
//! non-DI joiners are the pinned Unicode 16.0.0 sets, spelled literally here
//! so a table edit is visible in review. These are `tors`'s own tables,
//! distinct from the `unicode-normalization` crate's Unicode 17.0.0 NFKC
//! tables (`0.1.25`, held by `tors`, asserted by
//! `normalization_tables_are_pinned_at_ucd_17_0_0` below).
//!
//! # Offsets
//!
//! `fold_with_offsets` returns, per output character, the input character
//! index it was produced from. The vector is non-decreasing (folding is a
//! stable left-to-right rewrite, never a reorder), which is what makes
//! `unfold_spans`'s `(origins[start], origins[end - 1] + 1)` mapping a valid
//! non-empty span for every non-empty folded span. `origins` is `None` when
//! the fold is the identity or when offsets were not requested
//! (`with_offsets: false`): for an identity fold, the folded text is the input
//! by construction, so folded indices *are* input indices and the O(n) index
//! vector would carry no information.
//!
//! `fold_with_options` adds `origin_ends`, the collapse companion: one past the
//! last source scalar each output scalar covers, allocated only when a
//! whitespace run actually collapsed across several scalars (a retained space's
//! entry covers the whole run), and otherwise `None` because `origins[k] + 1` is
//! already exact.
//!
//! The output is built in one pass and only diverges from the input at the
//! first scalar that does not fold to itself; until then nothing is allocated,
//! which is how an identity fold stays a `Cow::Borrowed` without comparing the
//! whole output back against the input.
//!
//! # Expansion bombs
//!
//! NFKC is not length-preserving: `U+FDFA` (ARABIC LIGATURE SALLALLAHOU
//! ALAYHE WASALLAM) expands to 18 scalars, so a modest input of them would
//! expand 18x inside the fold. `max_chars` is the caller's bound on the
//! folded output's length. It is checked before every emitted scalar — after
//! the optional stages, so it bounds the final output rather than an
//! intermediate — so a bomb aborts at the cap instead of allocating past it.
//! Exceeding the cap is a `FoldError::MaxCharsExceeded`, which the pyo3 layer
//! surfaces as `ValueError`.
//!
//! # Lone surrogates
//!
//! A Python `str` may hold lone surrogates (`U+D800`..=`U+DFFF`), which UTF-8
//! cannot encode; a JavaScript string may too, and `wasm-bindgen`'s encoder
//! substitutes `U+FFFD` for each. Both boundaries therefore convert every lone
//! surrogate to a single `U+FFFD` (1:1, so character indices stay character
//! indices) and hand the replacement positions in as a [`PrintabilityMask`].
//! `U+FFFD` is printable while the surrogate it replaced was not, so
//! printability-sensitive `*_masked` entries classify masked positions as
//! non-printable; other modes apply their ordinary `U+FFFD` rules. Plain Rust
//! callers pass `&[]`.
//!
//! # Feature gating
//!
//! The table-only modes are pure table lookups with no dependency of their
//! own, which is what lets a lean WASM-safe `redaction,utf16` build ship them
//! without pulling `unicode-normalization`; `redaction` without `fold` is the
//! table-only configuration. The NFKC modes need the UCD normalization tables
//! and are therefore gated behind the `fold` feature, which carries that
//! dependency. A standalone `fold` build always compiles NFKC in: `fold` has
//! no separate table-only flag, and `lib.rs` enables this module for either
//! `redaction` or `fold`.

use std::borrow::Cow;

#[cfg(feature = "fold")]
use unicode_normalization::UnicodeNormalization;

use crate::casefold_table::{FullFold, full_fold};
use crate::char_class_impl::is_py_whitespace;
use crate::fold_table::{ALNUM_RANGES, PRINTABLE_RANGES};

/// The `minimal` mode's eight codepoints, as four inclusive ranges: soft
/// hyphen, the zero-width space/joiners/marks block, the word joiner, and the
/// zero-width no-break space (BOM).
const MINIMAL_RANGES: [(u32, u32); 4] = [
    (0x00AD, 0x00AD),
    (0x200B, 0x200F),
    (0x2060, 0x2060),
    (0xFEFF, 0xFEFF),
];

/// The 17 Unicode 16.0.0 `Default_Ignorable_Code_Point` ranges.
const DEFAULT_IGNORABLE_RANGES: [(u32, u32); 17] = [
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

/// The blank-width fillers that are *not* already Default_Ignorable,
/// matched directly rather than scanned out of a slice. The remaining four
/// of the pinned filler set (`U+115F`, `U+1160`, `U+3164`, `U+FFA0`: the
/// Hangul fillers) sit inside [`DEFAULT_IGNORABLE_RANGES`] and need no
/// separate entry.
fn is_non_di_blank_filler(cp: u32) -> bool {
    matches!(cp, 0x2800 | 0x16FE4 | 0x13441 | 0x13442)
}

/// The combining joiners UCD classifies as marks (printable), not Default
/// Ignorable, that still render nothing on their own.
fn is_non_di_joiner(cp: u32) -> bool {
    matches!(
        cp,
        0x2D7F | 0x1107F | 0x113D0 | 0x11A47 | 0x11A99 | 0x11F42 | 0x1BC9D
    )
}

/// The ideographic full stop, folded to `.` by the NFKC modes when
/// `fold_fullstop` is on.
#[cfg(feature = "fold")]
const IDEOGRAPHIC_FULL_STOP: char = '\u{3002}';
#[cfg(feature = "fold")]
const ASCII_FULL_STOP: char = '.';

/// Whether `cp` falls in a sorted, disjoint, inclusive range table.
fn in_ranges(cp: u32, ranges: &[(u32, u32)]) -> bool {
    let after = ranges.partition_point(|&(start, _)| start <= cp);
    after > 0 && cp <= ranges[after - 1].1
}

/// Whether `c` is one of the eight `minimal`-mode codepoints. No minimal
/// codepoint is ASCII, so ASCII skips the table.
fn is_minimal(c: char) -> bool {
    !c.is_ascii() && in_ranges(c as u32, &MINIMAL_RANGES)
}

/// Whether `c` is a Unicode 16.0.0 Default Ignorable Code Point. No Default
/// Ignorable codepoint is ASCII, so ASCII skips the table.
fn is_default_ignorable(c: char) -> bool {
    !c.is_ascii() && in_ranges(c as u32, &DEFAULT_IGNORABLE_RANGES)
}

/// Whether `c` is a Unicode 16.0.0 printable scalar (the `str.isprintable()`
/// set: no Other or Separator category, ASCII space excepted).
///
/// Crate-visible as the crate's single printability oracle over
/// [`PRINTABLE_RANGES`]: a surface that needs the `str.isprintable()` set
/// shares this table instead of growing a second one.
pub(crate) fn is_printable(c: char) -> bool {
    // The printable table's only ASCII entry is `0x20..=0x7E`: controls and
    // DEL are non-printable, and space is the excepted printable separator.
    if c.is_ascii() {
        return matches!(c, ' '..='~');
    }
    in_ranges(c as u32, PRINTABLE_RANGES)
}

/// [`is_printable`] over a position whose original scalar may have been a lone
/// surrogate (`masked`): a surrogate is never printable, while the `U+FFFD`
/// standing in for it is, so the mask must win over the replacement scalar.
pub(crate) fn is_printable_with(c: char, masked: bool) -> bool {
    !masked && is_printable(c)
}

/// Character (not byte) indices in a UTF-8 text whose original scalar was a
/// lone surrogate: the FFI boundaries' 1:1 neutralization record.
///
/// Each lone surrogate became `U+FFFD` at the boundary that took it in, so the
/// text is valid UTF-8 and the mask and text share one scalar coordinate space.
/// Callers must supply the indices ascending and duplicate-free — the
/// classification walks forward once over them — and pass `&[]` for text with
/// no neutralized surrogate (the Rust API, and every surrogate-free Python or
/// JavaScript input).
pub type PrintabilityMask<'a> = &'a [usize];

/// A forward cursor over a [`PrintabilityMask`], asked once per character
/// index in ascending order (every caller walks its text left to right).
/// Sorted indices keep the mask's cost proportional to the number of
/// surrogates rather than to the text, and the ordinary empty mask is one
/// pointer comparison per character.
#[derive(Clone, Copy)]
pub(crate) struct MaskCursor<'a> {
    mask: PrintabilityMask<'a>,
    next: usize,
}

impl<'a> MaskCursor<'a> {
    pub(crate) fn new(mask: PrintabilityMask<'a>) -> Self {
        Self { mask, next: 0 }
    }

    /// Whether the character at `index` is masked. Callers visit indices in
    /// ascending order; an index a walk skipped past is stepped over rather
    /// than reported on a later character.
    pub(crate) fn masked(&mut self, index: usize) -> bool {
        while self.next < self.mask.len() && self.mask[self.next] < index {
            self.next += 1;
        }
        self.next < self.mask.len() && self.mask[self.next] == index
    }
}

/// Whether `c` renders nothing: non-printable, default-ignorable, or one of
/// the printable-but-blank fillers and combining joiners. `masked` marks a
/// position whose original scalar was a lone surrogate, which renders nothing
/// whatever printable replacement now occupies the index.
fn is_renderless(c: char, masked: bool) -> bool {
    // No filler, joiner, or Default Ignorable codepoint is ASCII, so ASCII
    // reduces to printability with the mask winning.
    if c.is_ascii() {
        return masked || !matches!(c, ' '..='~');
    }
    let cp = c as u32;
    !is_printable_with(c, masked)
        || is_default_ignorable(c)
        || is_non_di_blank_filler(cp)
        || is_non_di_joiner(cp)
}

/// Whether `c` is in the `ascii_printable` mode's kept set.
fn is_ascii_printable(c: char) -> bool {
    matches!(c, ' '..='~')
}

/// Whether `c` is a Unicode letter or decimal digit (`Lu`, `Ll`, `Lt`, `Lm`,
/// `Lo`, `Nd`): the `compact_alnum` mode's kept set. The alnum table's ASCII
/// entries are exactly the ASCII letters and digits, so ASCII skips the
/// table.
fn is_alnum(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric();
    }
    in_ranges(c as u32, ALNUM_RANGES)
}

/// The typographic scalars `fold_typographic` maps to their ASCII spelling:
/// the seven unambiguous dashes and the eight unambiguous quote shapes.
///
/// Deliberately excludes the primes `U+2032`/`U+2033`: they carry measurement
/// and derivative meaning, and NFKC already expands `U+2033` to two primes.
fn fold_typographic(c: char) -> char {
    match c {
        '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
        '\u{2018}'..='\u{201B}' => '\'',
        '\u{201C}'..='\u{201F}' => '"',
        _ => c,
    }
}

/// The three modes `strip_invisible` accepts: the table-only stripping
/// rules. A separate type from [`Mode`] so the smaller closed set is what
/// the function's signature says, and a caller cannot pass
/// `ascii_printable` (which strips printable text) to the predicate-shaped
/// spelling by accident.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StripMode {
    /// Exactly the eight `minimal` codepoints.
    Minimal,
    /// Exactly the Default Ignorable Code Point ranges.
    DefaultIgnorable,
    /// Everything that renders nothing; `has_visible_ink` also rejects whitespace.
    Renderless,
}

/// The accepted `strip_invisible` mode names, in documentation order: the
/// single spelling both the parser and the error messages use.
pub const STRIP_MODE_NAMES: &[&str] = &["renderless", "default_ignorable", "minimal"];

impl StripMode {
    /// Parse one of [`STRIP_MODE_NAMES`]; `None` for anything else (the
    /// caller owns the error type and message).
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "renderless" => Some(StripMode::Renderless),
            "default_ignorable" => Some(StripMode::DefaultIgnorable),
            "minimal" => Some(StripMode::Minimal),
            _ => None,
        }
    }

    /// Whether the mode drops `c` at a position whose original scalar may have
    /// been a lone surrogate (`masked`). Only `renderless` reasons from
    /// printability, so only it consults the mask: a surrogate is not in the
    /// `minimal` or `default_ignorable` sets, and those modes keep it as its
    /// `U+FFFD` replacement.
    fn strips(self, c: char, masked: bool) -> bool {
        match self {
            StripMode::Minimal => is_minimal(c),
            StripMode::DefaultIgnorable => is_default_ignorable(c),
            StripMode::Renderless => is_renderless(c, masked),
        }
    }
}

/// The seven modes `fold_with_offsets` accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// One of the table-only stripping rules, with offsets.
    Strip(StripMode),
    /// Keep only `0x20..=0x7E`.
    AsciiPrintable,
    /// Drop the `minimal` set, then per-scalar NFKC (and optionally fold the
    /// ideographic full stop). Compiled only under the `fold` feature, the
    /// one that carries the `unicode-normalization` dependency.
    #[cfg(feature = "fold")]
    NfkcInvisible,
    /// Drop the 17 Unicode 16.0.0 `Default_Ignorable_Code_Point` ranges (and
    /// any default-ignorable expansion product), then per-scalar NFKC (and
    /// optionally fold the ideographic full stop), preserving ASCII
    /// whitespace, C0/C1 controls, literal `U+FFFD`, non-DI fillers, and
    /// Turkish `İ`/`ı`. Compiled only under the `fold` feature, like
    /// [`Mode::NfkcInvisible`].
    #[cfg(feature = "fold")]
    NfkcDefaultIgnorable,
    /// Drop every renderless scalar and literal `U+FFFD`, then per-scalar NFKC
    /// (dropping any renderless expansion), folding the Turkish dotted/dotless
    /// I to ASCII `i` and optionally the ideographic full stop. Compiled only
    /// under the `fold` feature, like [`Mode::NfkcInvisible`].
    #[cfg(feature = "fold")]
    NfkcRenderless,
}

/// The accepted `fold_with_offsets` mode names, in documentation order.
#[cfg(feature = "fold")]
pub const MODE_NAMES: &[&str] = &[
    "nfkc_invisible",
    "nfkc_default_ignorable",
    "nfkc_renderless",
    "renderless",
    "default_ignorable",
    "minimal",
    "ascii_printable",
];

/// The accepted `fold_with_offsets` mode names, in documentation order. This
/// build carries the table-only modes: the NFKC modes are compiled only under
/// the `fold` feature.
#[cfg(not(feature = "fold"))]
pub const MODE_NAMES: &[&str] = &[
    "renderless",
    "default_ignorable",
    "minimal",
    "ascii_printable",
];

impl Mode {
    /// Parse one of [`MODE_NAMES`]; `None` for anything else.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "renderless" => Some(Mode::Strip(StripMode::Renderless)),
            "default_ignorable" => Some(Mode::Strip(StripMode::DefaultIgnorable)),
            "minimal" => Some(Mode::Strip(StripMode::Minimal)),
            "ascii_printable" => Some(Mode::AsciiPrintable),
            #[cfg(feature = "fold")]
            "nfkc_invisible" => Some(Mode::NfkcInvisible),
            #[cfg(feature = "fold")]
            "nfkc_default_ignorable" => Some(Mode::NfkcDefaultIgnorable),
            #[cfg(feature = "fold")]
            "nfkc_renderless" => Some(Mode::NfkcRenderless),
            _ => None,
        }
    }

    /// Whether `fold_fullstop` means something in this mode (only the NFKC
    /// modes fold anything to the ASCII full stop). The pyo3 layer resolves
    /// `fold_fullstop=None` from this.
    pub fn folds_fullstop(self) -> bool {
        match self {
            Mode::Strip(_) | Mode::AsciiPrintable => false,
            #[cfg(feature = "fold")]
            Mode::NfkcInvisible | Mode::NfkcDefaultIgnorable | Mode::NfkcRenderless => true,
        }
    }
}

/// The modes `fold_with_options` accepts: one of the seven legacy [`Mode`]s, or
/// the search-only `compact_alnum` filter.
///
/// A wrapper rather than a new [`Mode`] variant: `Mode` is a public exhaustive
/// enum, so growing it would break every downstream match. `FoldMode` is
/// `#[non_exhaustive]`, so a future search mode is additive here.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldMode {
    /// A legacy mode: exactly the tables and NFKC normalization
    /// [`fold_with_offsets`] applies.
    Base(Mode),
    /// Keep only Unicode letters (`Lu`, `Ll`, `Lt`, `Lm`, `Lo`) and decimal
    /// digits (`Nd`), in input order, dropping everything else. Runs after
    /// `casefold`, so `İ` folds to `i` plus a combining dot and the dot is then
    /// dropped instead of leaking into the compacted text.
    CompactAlnum,
}

/// The accepted `fold_with_options` mode names, in documentation order: the
/// legacy set plus `compact_alnum`. The NFKC modes are compiled only under the
/// `fold` feature.
#[cfg(feature = "fold")]
pub const FOLD_MODE_NAMES: &[&str] = &[
    "nfkc_invisible",
    "nfkc_default_ignorable",
    "nfkc_renderless",
    "renderless",
    "default_ignorable",
    "minimal",
    "ascii_printable",
    "compact_alnum",
];

/// The accepted `fold_with_options` mode names, in documentation order: the
/// table-only legacy modes plus `compact_alnum` in a build without `fold`.
#[cfg(not(feature = "fold"))]
pub const FOLD_MODE_NAMES: &[&str] = &[
    "renderless",
    "default_ignorable",
    "minimal",
    "ascii_printable",
    "compact_alnum",
];

impl FoldMode {
    /// Parse one of [`FOLD_MODE_NAMES`]; `None` for anything else.
    pub fn from_name(name: &str) -> Option<Self> {
        if name == "compact_alnum" {
            return Some(FoldMode::CompactAlnum);
        }
        Mode::from_name(name).map(FoldMode::Base)
    }

    /// Whether `fold_fullstop` means something in this mode.
    pub fn folds_fullstop(self) -> bool {
        match self {
            FoldMode::Base(base) => base.folds_fullstop(),
            FoldMode::CompactAlnum => false,
        }
    }
}

/// A folded string plus both offset maps back to its source.
///
/// `origin_ends` is the whitespace-collapse companion of `origins`: one past
/// the last source scalar an output scalar covers. It is `None` whenever every
/// output scalar covers exactly its `origins` entry (the implicit
/// `origins[k] + 1`), which is every fold without `collapse_whitespace` and
/// every collapsed fold whose whitespace runs were already single scalars.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldedWithEnds<'a> {
    /// The folded text. `Cow::Borrowed` exactly when the fold is the identity.
    pub text: Cow<'a, str>,
    /// Per output character, the input character index it came from; `None`
    /// when the fold is the identity or offsets were not requested.
    pub origins: Option<Vec<usize>>,
    /// Per output character, one past the last input character it covers;
    /// `None` when every entry would be its `origins` entry plus one.
    pub origin_ends: Option<Vec<usize>>,
    /// The folded text's length in characters.
    pub chars: usize,
}

/// The optional stages [`fold_with_options`] runs after the base mode's
/// filtering, plus the two arguments [`fold_with_offsets`] already takes.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoldOptions {
    /// `None` takes the mode's own default (true for the NFKC modes).
    pub fold_fullstop: Option<bool>,
    /// Apply Unicode default full case folding (`C + F`, no Turkic rows).
    pub casefold: bool,
    /// Collapse runs of Python whitespace to one ASCII space, without
    /// trimming the ends.
    pub collapse_whitespace: bool,
    /// Map the unambiguous typographic dashes and quotes to ASCII.
    pub fold_typographic: bool,
    /// Bound on the folded output's character count.
    pub max_chars: Option<usize>,
    /// Report the offset maps. False skips them; `unfold_spans` then refuses a
    /// non-identity fold rather than passing spans through unmapped.
    pub with_offsets: bool,
}

impl Default for FoldOptions {
    fn default() -> Self {
        Self {
            fold_fullstop: None,
            casefold: false,
            collapse_whitespace: false,
            fold_typographic: false,
            max_chars: None,
            with_offsets: true,
        }
    }
}

impl FoldOptions {
    /// The defaults: no optional stage, no cap, offsets requested, and
    /// `fold_fullstop` from the mode.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set `fold_fullstop` explicitly instead of taking the mode's default.
    pub fn with_fold_fullstop(mut self, fold_fullstop: bool) -> Self {
        self.fold_fullstop = Some(fold_fullstop);
        self
    }

    /// Apply Unicode default full case folding.
    pub fn with_casefold(mut self, casefold: bool) -> Self {
        self.casefold = casefold;
        self
    }

    /// Collapse Python-whitespace runs to one ASCII space.
    pub fn with_collapse_whitespace(mut self, collapse_whitespace: bool) -> Self {
        self.collapse_whitespace = collapse_whitespace;
        self
    }

    /// Map the unambiguous typographic dashes and quotes to ASCII.
    pub fn with_fold_typographic(mut self, fold_typographic: bool) -> Self {
        self.fold_typographic = fold_typographic;
        self
    }

    /// Bound the folded output's character count.
    pub fn with_max_chars(mut self, max_chars: Option<usize>) -> Self {
        self.max_chars = max_chars;
        self
    }

    /// Report (true) or skip (false) the offset maps.
    pub fn with_offsets(mut self, with_offsets: bool) -> Self {
        self.with_offsets = with_offsets;
        self
    }
}

/// The refusals [`fold_with_options`] can produce: a legacy [`FoldError`], or an
/// option the mode cannot carry.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldOptionsError {
    /// The refusal [`fold_with_offsets`] would have returned.
    Legacy(FoldError),
    /// An optional stage that makes no sense for the selected mode.
    IncompatibleOption {
        /// The `FoldOptions` field that was set.
        option: &'static str,
        /// The mode that cannot carry it.
        mode: &'static str,
    },
}

impl std::fmt::Display for FoldOptionsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FoldOptionsError::Legacy(error) => error.fmt(f),
            FoldOptionsError::IncompatibleOption { option, mode } => {
                write!(f, "{option}=true is not supported with mode={mode:?}")
            }
        }
    }
}

impl std::error::Error for FoldOptionsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FoldOptionsError::Legacy(error) => Some(error),
            FoldOptionsError::IncompatibleOption { .. } => None,
        }
    }
}

impl From<FoldError> for FoldOptionsError {
    fn from(error: FoldError) -> Self {
        FoldOptionsError::Legacy(error)
    }
}

/// A folded string plus the offset map back to its source.
#[derive(Debug)]
pub struct Folded<'a> {
    /// The folded text. `Cow::Borrowed` exactly when the fold is the
    /// identity, so the caller can return the original object untouched.
    pub text: Cow<'a, str>,
    /// Per output character, the input character index it came from;
    /// `None` when the fold is the identity (folded indices *are* input
    /// indices) or when the caller asked for no offsets.
    pub origins: Option<Vec<usize>>,
    /// The folded text's length in characters. Carried so a consumer
    /// validating span bounds needs no second walk of the output.
    pub chars: usize,
}

/// The refusals `fold_with_offsets` can produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldError {
    /// The folded output would be longer than the caller's `max_chars`.
    MaxCharsExceeded {
        /// The cap the output ran past.
        max: usize,
    },
    /// `fold_fullstop=True` was passed with a mode that does not fold the
    /// ideographic full stop.
    FullstopRequiresNfkc,
}

impl std::fmt::Display for FoldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FoldError::MaxCharsExceeded { max } => {
                write!(f, "folded output exceeds max_chars ({max})")
            }
            FoldError::FullstopRequiresNfkc => write!(
                f,
                "fold_fullstop=True requires mode='nfkc_invisible', mode='nfkc_default_ignorable', or mode='nfkc_renderless'"
            ),
        }
    }
}

impl std::error::Error for FoldError {}

/// Refuse a folded output longer than `max_chars`.
fn check_cap(count: usize, max_chars: Option<usize>) -> Result<(), FoldError> {
    match max_chars {
        Some(max) if count > max => Err(FoldError::MaxCharsExceeded { max }),
        _ => Ok(()),
    }
}

/// `tors.strip_invisible`'s core: delete every scalar `mode` drops, the
/// crate's `Cow` identity convention (`Cow::Borrowed` exactly when nothing
/// was dropped, so the pyo3 layer returns the original `str` object).
pub fn strip_invisible(text: &str, mode: StripMode) -> Cow<'_, str> {
    strip_invisible_masked(text, mode, &[])
}

/// [`strip_invisible`] over text carrying a [`PrintabilityMask`]: the masked
/// positions (neutralized lone surrogates) classify as non-printable.
pub fn strip_invisible_masked<'a>(
    text: &'a str,
    mode: StripMode,
    mask: PrintabilityMask<'_>,
) -> Cow<'a, str> {
    let mut cursor = MaskCursor::new(mask);
    let mut drops = |index: usize, c: char| mode.strips(c, cursor.masked(index));
    let Some((first_index, (first, _))) = text
        .char_indices()
        .enumerate()
        .find(|&(index, (_, c))| drops(index, c))
    else {
        return Cow::Borrowed(text);
    };
    // `first` is a `char_indices` offset: a char boundary by construction.
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..first]);
    for (index, c) in text[first..].chars().enumerate() {
        if !drops(first_index + index, c) {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// `tors.has_visible_ink`'s core: does `text` hold a scalar that renders as
/// something other than whitespace — i.e. `!is_renderless(c) &&
/// !c.is_whitespace()`? Empty and all-invisible/all-space text answers
/// `false`.
pub fn has_visible_ink(text: &str) -> bool {
    has_visible_ink_masked(text, &[])
}

/// [`has_visible_ink`] over text carrying a [`PrintabilityMask`]: a masked
/// position renders nothing even though its `U+FFFD` replacement would.
pub fn has_visible_ink_masked(text: &str, mask: PrintabilityMask<'_>) -> bool {
    let mut cursor = MaskCursor::new(mask);
    text.chars()
        .enumerate()
        .any(|(index, c)| !is_renderless(c, cursor.masked(index)) && !c.is_whitespace())
}

/// `tors.fold_with_offsets`'s core: fold `text` under `mode`, reporting each
/// output character's source index unless `with_offsets` is false.
///
/// `fold_fullstop` is only meaningful for the NFKC modes; passing it `true`
/// for any other mode is [`FoldError::FullstopRequiresNfkc`] rather than a
/// silently ignored argument. `max_chars` bounds the folded output's length
/// (see the module docs' expansion-bomb section).
pub fn fold_with_offsets(
    text: &str,
    mode: Mode,
    fold_fullstop: bool,
    max_chars: Option<usize>,
    with_offsets: bool,
) -> Result<Folded<'_>, FoldError> {
    fold_with_offsets_masked(text, mode, fold_fullstop, max_chars, with_offsets, &[])
}

/// Refuse `fold_fullstop` for a mode that does not fold the ideographic full
/// stop, without touching any text: the argument check [`fold_with_offsets`]
/// performs first, exposed so a caller can validate its fold options ahead of
/// every other refusal.
pub fn check_fold_options(mode: Mode, fold_fullstop: bool) -> Result<(), FoldError> {
    if fold_fullstop && !mode.folds_fullstop() {
        return Err(FoldError::FullstopRequiresNfkc);
    }
    Ok(())
}

/// [`fold_with_offsets`] over text carrying a [`PrintabilityMask`]:
/// printability-sensitive modes treat masked positions (neutralized lone
/// surrogates) as non-printable, and the output is valid UTF-8 (`U+FFFD` where
/// a mode keeps them) with exact 1:1 source indices.
pub fn fold_with_offsets_masked<'a>(
    text: &'a str,
    mode: Mode,
    fold_fullstop: bool,
    max_chars: Option<usize>,
    with_offsets: bool,
    mask: PrintabilityMask<'_>,
) -> Result<Folded<'a>, FoldError> {
    check_fold_options(mode, fold_fullstop)?;
    let options = FoldOptions {
        fold_fullstop: Some(fold_fullstop),
        max_chars,
        with_offsets,
        ..FoldOptions::default()
    };
    fold_pipeline(text, FoldMode::Base(mode), &options, fold_fullstop, mask).map(|folded| Folded {
        text: folded.text,
        origins: folded.origins,
        chars: folded.chars,
    })
}

/// [`fold_with_offsets`]'s option-carrying counterpart: fold `text` under
/// `mode` with the three optional stage flags (`fold_typographic`, `casefold`,
/// and `collapse_whitespace`), reporting both offset maps.
///
/// For the seven base [`Mode`]s, the three optional stage flags run in fixed
/// order after the base mode's filtering and (for the NFKC modes) per-scalar
/// normalization: `fold_typographic`, then `casefold`, then
/// `collapse_whitespace`. The separate `compact_alnum` mode performs no base
/// normalization (fullwidth letters stay fullwidth and `Nl` numerals such as
/// `Ⅰ` are dropped rather than normalized) and runs its letter-and-digit filter
/// after optional `casefold`, so `İ`'s combining dot never leaks into the
/// compacted text.
pub fn fold_with_options<'a>(
    text: &'a str,
    mode: FoldMode,
    options: &FoldOptions,
) -> Result<FoldedWithEnds<'a>, FoldOptionsError> {
    fold_with_options_masked(text, mode, options, &[])
}

/// [`fold_with_options`] over text carrying a [`PrintabilityMask`]: masked
/// positions (neutralized lone surrogates) classify as non-printable wherever
/// the base mode reasons from printability.
pub fn fold_with_options_masked<'a>(
    text: &'a str,
    mode: FoldMode,
    options: &FoldOptions,
    mask: PrintabilityMask<'_>,
) -> Result<FoldedWithEnds<'a>, FoldOptionsError> {
    let fold_fullstop = resolve_fold_options(mode, options)?;
    fold_pipeline(text, mode, options, fold_fullstop, mask).map_err(FoldOptionsError::Legacy)
}

/// The `fold_fullstop` a call folds with, refusing an option the mode cannot
/// carry.
///
/// The legacy fullstop rule stays exactly [`check_fold_options`]'s, so a base
/// mode refuses `fold_fullstop=True` with the same [`FoldError`] it always has.
fn resolve_fold_options(mode: FoldMode, options: &FoldOptions) -> Result<bool, FoldOptionsError> {
    let fold_fullstop = options
        .fold_fullstop
        .unwrap_or_else(|| mode.folds_fullstop());
    if fold_fullstop {
        match mode {
            FoldMode::Base(base) => check_fold_options(base, true)?,
            FoldMode::CompactAlnum => {
                return Err(FoldOptionsError::IncompatibleOption {
                    option: "fold_fullstop",
                    mode: "compact_alnum",
                });
            }
        }
    }
    if mode == FoldMode::CompactAlnum {
        for (option, set) in [
            ("collapse_whitespace", options.collapse_whitespace),
            ("fold_typographic", options.fold_typographic),
        ] {
            if set {
                return Err(FoldOptionsError::IncompatibleOption {
                    option,
                    mode: "compact_alnum",
                });
            }
        }
    }
    if mode == FoldMode::Base(Mode::AsciiPrintable) && options.fold_typographic {
        return Err(FoldOptionsError::IncompatibleOption {
            option: "fold_typographic",
            mode: "ascii_printable",
        });
    }
    Ok(fold_fullstop)
}

/// What the base mode does to each input scalar before the optional stages.
#[derive(Clone, Copy)]
enum BaseMode {
    /// A table mode: keep the scalar or drop it.
    Table(TableRule),
    /// A per-scalar NFKC mode.
    #[cfg(feature = "fold")]
    Nfkc(NfkcRules),
    /// Keep every scalar for `compact_alnum` (no base filtering or NFKC
    /// normalization); its letter-and-digit filter runs after optional
    /// `casefold`.
    Keep,
}

/// The two table-mode rules, as a predicate over one scalar.
#[derive(Clone, Copy)]
enum TableRule {
    /// One of the `strip_invisible` rules.
    Strip(StripMode),
    /// `ascii_printable`: keep only `0x20..=0x7E`.
    AsciiPrintable,
}

impl TableRule {
    /// Whether `c` is dropped. `masked` marks a neutralized lone surrogate,
    /// which `ascii_printable` drops anyway (`U+FFFD` is not ASCII).
    fn drops(self, c: char, masked: bool) -> bool {
        match self {
            TableRule::Strip(strip) => strip.strips(c, masked),
            TableRule::AsciiPrintable => !is_ascii_printable(c),
        }
    }
}

/// The base stage `mode` selects.
fn base_mode(mode: FoldMode) -> BaseMode {
    match mode {
        FoldMode::Base(Mode::Strip(strip)) => BaseMode::Table(TableRule::Strip(strip)),
        FoldMode::Base(Mode::AsciiPrintable) => BaseMode::Table(TableRule::AsciiPrintable),
        #[cfg(feature = "fold")]
        FoldMode::Base(Mode::NfkcInvisible) => BaseMode::Nfkc(NfkcRules::Invisible),
        #[cfg(feature = "fold")]
        FoldMode::Base(Mode::NfkcDefaultIgnorable) => BaseMode::Nfkc(NfkcRules::DefaultIgnorable),
        #[cfg(feature = "fold")]
        FoldMode::Base(Mode::NfkcRenderless) => BaseMode::Nfkc(NfkcRules::Renderless),
        FoldMode::CompactAlnum => BaseMode::Keep,
    }
}

/// Small inline scratch buffer for one input scalar's folded sequence (almost
/// always 1 scalar; up to 3 for full casefold and up to 18 for NFKC `U+FDFA`).
///
/// Keeps identity, ASCII, typographic, and full-casefold paths free of scratch
/// heap allocations, spilling to a reused `Vec<char>` only when a scalar
/// expands past four codepoints. Invariant: `spill.is_empty() || len == 0`.
struct CharBuf {
    inline: [char; 4],
    len: usize,
    spill: Vec<char>,
}

impl CharBuf {
    const fn new() -> Self {
        Self {
            inline: ['\0'; 4],
            len: 0,
            spill: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.len = 0;
        self.spill.clear();
    }

    fn push(&mut self, c: char) {
        if self.spill.is_empty() && self.len < self.inline.len() {
            self.inline[self.len] = c;
            self.len += 1;
            return;
        }
        if self.spill.is_empty() {
            self.spill.extend_from_slice(&self.inline[..self.len]);
            self.len = 0;
        }
        self.spill.push(c);
    }

    fn extend(&mut self, iter: impl IntoIterator<Item = char>) {
        for c in iter {
            self.push(c);
        }
    }

    fn as_slice(&self) -> &[char] {
        if self.spill.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.spill
        }
    }

    fn retain(&mut self, mut keep: impl FnMut(char) -> bool) {
        if self.spill.is_empty() {
            let mut write = 0;
            for read in 0..self.len {
                let c = self.inline[read];
                if keep(c) {
                    self.inline[write] = c;
                    write += 1;
                }
            }
            self.len = write;
        } else {
            self.spill.retain(|&c| keep(c));
        }
    }
}

/// The one fold loop every entry point shares: the base mode's filtering and
/// per-scalar normalization (or pass-through for `compact_alnum`), then the
/// three optional stage flags (`fold_typographic`, `casefold`, and
/// `collapse_whitespace`), with `compact_alnum`'s letter-and-digit filter
/// running after `casefold`, all feeding one [`FoldSink`]. The sink owns the
/// expansion cap, both offset maps, and the collapse-run bookkeeping, so no
/// stage can bypass them.
#[cfg_attr(
    not(feature = "fold"),
    allow(
        unused_variables,
        reason = "the fullstop flag only has meaning in the NFKC modes, which this build does not compile"
    )
)]
fn fold_pipeline<'a>(
    text: &'a str,
    mode: FoldMode,
    options: &FoldOptions,
    fold_fullstop: bool,
    mask: PrintabilityMask<'_>,
) -> Result<FoldedWithEnds<'a>, FoldError> {
    let base = base_mode(mode);
    let compact = mode == FoldMode::CompactAlnum;
    let mut sink = FoldSink::new(text, options);
    let mut cursor = MaskCursor::new(mask);
    // Reused per-scalar inline scratch buffers: the base stage writes
    // `sequence`, and each optional stage reads it and writes `staged`, then
    // the two swap. Identity and 1-to-1 folds never touch the heap.
    let mut sequence = CharBuf::new();
    let mut staged = CharBuf::new();
    for (index, (byte, c)) in text.char_indices().enumerate() {
        let masked = cursor.masked(index);
        sequence.clear();
        match base {
            BaseMode::Table(rule) => {
                if rule.drops(c, masked) {
                    sink.drop_scalar(index, byte);
                    continue;
                }
                sequence.push(c);
            }
            BaseMode::Keep => sequence.push(c),
            #[cfg(feature = "fold")]
            BaseMode::Nfkc(rules) => {
                if rules.drops(c, masked) {
                    sink.drop_scalar(index, byte);
                    continue;
                }
                if c.is_ascii() {
                    // NFKC is the identity on every ASCII scalar, and a scalar
                    // that survived `drops` cannot be dropped as its own
                    // expansion product (`masked` only adds droppability), so
                    // the folded scalar is the character itself. Skipping the
                    // normalization iterator keeps a mostly-ASCII log cheap:
                    // one `\n` already leaves the pure-ASCII fast lane, and a
                    // per-character `nfkc()` would otherwise dominate the fold.
                    sequence.push(c);
                } else {
                    for normalized in std::iter::once(c).nfkc() {
                        // NFKC may rewrite a scalar into a sequence: drop any
                        // expansion product the rule set removes, so a blank
                        // cannot leak back in after the input scalar was kept.
                        // An expansion product is never a neutralized surrogate
                        // position, so it is unmasked.
                        if rules.drops_expansion_products() && rules.drops(normalized, false) {
                            continue;
                        }
                        sequence.push(fold_nfkc_scalar(rules, normalized, fold_fullstop));
                    }
                }
            }
        }
        if options.fold_typographic {
            staged.clear();
            staged.extend(sequence.as_slice().iter().copied().map(fold_typographic));
            std::mem::swap(&mut sequence, &mut staged);
        }
        if options.casefold {
            staged.clear();
            for &folded in sequence.as_slice() {
                match full_fold(folded) {
                    FullFold::Char(folded) => staged.push(folded),
                    FullFold::Multi(target) => staged.extend(target.chars()),
                }
            }
            std::mem::swap(&mut sequence, &mut staged);
        }
        if compact {
            sequence.retain(is_alnum);
        }
        let emitted = sequence.as_slice();
        let Some(&first) = emitted.first() else {
            // Every product of this scalar was dropped by an optional stage.
            sink.drop_scalar(index, byte);
            continue;
        };
        let identical = emitted.len() == 1 && first == c;
        for &folded in emitted {
            sink.push_output(folded, index, byte, identical)?;
        }
    }
    Ok(sink.finish())
}

/// The NFKC modes' per-scalar rewrite of one normalization product: the
/// ideographic full stop the caller asked for, or the Turkish dotted/dotless I
/// `nfkc_renderless` folds to ASCII `i`.
#[cfg(feature = "fold")]
fn fold_nfkc_scalar(rules: NfkcRules, folded: char, fold_fullstop: bool) -> char {
    if fold_fullstop && folded == IDEOGRAPHIC_FULL_STOP {
        ASCII_FULL_STOP
    } else if rules.folds_turkish_i() && matches!(folded, '\u{0130}' | '\u{0131}') {
        // CPython `re.IGNORECASE` case-folding outliers NFKC leaves
        // non-ASCII: both Turkish I spellings fold to the ASCII letter, so
        // `admİn` and `admın` both reach the `admin` a detector scans for.
        // Every other letter keeps its case (this is a case-outlier fold, not
        // `str.casefold`).
        'i'
    } else {
        folded
    }
}

/// The folded output under construction, with both offset maps and the
/// whitespace-collapse run state.
///
/// The output is built lazily: until the first input scalar that does not fold
/// to just itself, `out` holds nothing and the folded text is still `text`. The
/// first deviation copies the identical prefix (whose byte range is the current
/// scalar's offset) and appends from there. That keeps an identity fold
/// allocation-free in one pass, and it is how the fold knows it produced
/// `Cow::Borrowed` without comparing the whole output back against the input.
struct FoldSink<'a> {
    text: &'a str,
    out: String,
    origins: Option<Vec<usize>>,
    origin_ends: Option<Vec<usize>>,
    chars: usize,
    /// Whether the output has diverged from the input yet. While false,
    /// `chars` equals the number of input scalars consumed and every output
    /// scalar is its input scalar.
    changed: bool,
    with_offsets: bool,
    collapse_whitespace: bool,
    /// Whether the last emitted scalar is a collapsed whitespace run that a
    /// following whitespace scalar extends.
    open_whitespace_run: bool,
    max_chars: Option<usize>,
}

impl<'a> FoldSink<'a> {
    fn new(text: &'a str, options: &FoldOptions) -> Self {
        Self {
            text,
            out: String::new(),
            origins: None,
            origin_ends: None,
            chars: 0,
            changed: false,
            with_offsets: options.with_offsets,
            collapse_whitespace: options.collapse_whitespace,
            open_whitespace_run: false,
            max_chars: options.max_chars,
        }
    }

    /// Start the owned output at input scalar `source` (byte offset `byte`),
    /// copying the identical prefix. A no-op once the output has diverged.
    fn start(&mut self, source: usize, byte: usize) {
        if self.changed {
            return;
        }
        debug_assert_eq!(
            self.chars, source,
            "the identical prefix holds one output scalar per input scalar"
        );
        self.out.push_str(&self.text[..byte]);
        self.origins = self.with_offsets.then(|| (0..source).collect());
        self.changed = true;
    }

    /// Record that input scalar `source` (byte offset `byte`) folded away.
    ///
    /// A dropped scalar does not close an open whitespace run: the run is a run
    /// of the *output*, where the dropped scalar never appeared, so the spaces
    /// on either side of it are adjacent.
    fn drop_scalar(&mut self, source: usize, byte: usize) {
        self.start(source, byte);
    }

    /// Append one emitted scalar. `identical` says this is the only output
    /// scalar of its source and equals the input scalar.
    fn push_output(
        &mut self,
        c: char,
        source: usize,
        byte: usize,
        identical: bool,
    ) -> Result<(), FoldError> {
        if !self.collapse_whitespace || !is_py_whitespace(c) {
            self.open_whitespace_run = false;
            return self.push_scalar(c, source, byte, identical);
        }
        if self.open_whitespace_run {
            self.extend_whitespace_run(source, byte);
            return Ok(());
        }
        // A run's first scalar becomes exactly one ASCII space.
        self.push_scalar(' ', source, byte, identical && c == ' ')?;
        self.open_whitespace_run = true;
        Ok(())
    }

    fn push_scalar(
        &mut self,
        c: char,
        source: usize,
        byte: usize,
        identical: bool,
    ) -> Result<(), FoldError> {
        check_cap(self.chars + 1, self.max_chars)?;
        if !self.changed {
            if identical {
                self.chars += 1;
                return Ok(());
            }
            self.start(source, byte);
        }
        self.out.push(c);
        if let Some(origins) = self.origins.as_mut() {
            origins.push(source);
        }
        if let Some(ends) = self.origin_ends.as_mut() {
            ends.push(source + 1);
        }
        self.chars += 1;
        Ok(())
    }

    /// Extend the retained space of an open run to cover input scalar `source`,
    /// allocating `origin_ends` and backfilling the prefix with `origin + 1` on
    /// the first run that actually spans more than one scalar.
    fn extend_whitespace_run(&mut self, source: usize, byte: usize) {
        self.start(source, byte);
        if self.origin_ends.is_none()
            && let Some(origins) = self.origins.as_ref()
        {
            self.origin_ends = Some(origins.iter().map(|&origin| origin + 1).collect());
        }
        if let Some(last) = self.origin_ends.as_mut().and_then(|ends| ends.last_mut()) {
            *last = source + 1;
        }
    }

    fn finish(self) -> FoldedWithEnds<'a> {
        if self.changed {
            return FoldedWithEnds {
                text: Cow::Owned(self.out),
                origins: self.origins,
                origin_ends: self.origin_ends,
                chars: self.chars,
            };
        }
        // Nothing diverged: the output is the input, and folded indices are
        // source indices.
        FoldedWithEnds {
            text: Cow::Borrowed(self.text),
            origins: None,
            origin_ends: None,
            chars: self.chars,
        }
    }
}

/// The per-scalar NFKC rule sets behind the three NFKC modes. The loop is
/// shared: the modes differ only in what they drop and whether they fold the
/// Turkish I outliers, so the offset-map, expansion-cap, and identity logic
/// exist once.
#[cfg(feature = "fold")]
#[derive(Clone, Copy)]
enum NfkcRules {
    /// `nfkc_invisible`: drop the `minimal` set from the input only.
    Invisible,
    /// `nfkc_default_ignorable`: drop every `Default_Ignorable_Code_Point`
    /// from the input and from each expansion, preserving ASCII whitespace,
    /// controls, literal `U+FFFD`, non-DI fillers, and Turkish `İ`/`ı`.
    DefaultIgnorable,
    /// `nfkc_renderless`: drop every renderless scalar and literal `U+FFFD`
    /// from the input and from each expansion, and fold the Turkish
    /// dotted/dotless I to `i`.
    Renderless,
}

#[cfg(feature = "fold")]
impl NfkcRules {
    /// Whether the mode drops `c` on input. `masked` marks a position whose
    /// original scalar was a lone surrogate; `NfkcRules::Renderless` also
    /// drops literal `U+FFFD` so replacement characters cannot split tokens
    /// during evasion-resistant folding (while table-only `renderless` keeps
    /// literal `U+FFFD` strictly UCD-printable).
    fn drops(self, c: char, masked: bool) -> bool {
        match self {
            NfkcRules::Invisible => is_minimal(c),
            NfkcRules::DefaultIgnorable => is_default_ignorable(c),
            NfkcRules::Renderless => c == '\u{FFFD}' || is_renderless(c, masked),
        }
    }

    /// Whether an expansion product that [`Self::drops`] accepts is dropped
    /// too. `nfkc_invisible` keeps expansions whole (its NFKC output is
    /// pinned to contain no `minimal` scalar); `nfkc_default_ignorable`
    /// filters expansion products as defense-in-depth closure across UCD
    /// upgrades; `nfkc_renderless` must not let a blank expansion product
    /// leak back in.
    fn drops_expansion_products(self) -> bool {
        matches!(self, NfkcRules::DefaultIgnorable | NfkcRules::Renderless)
    }

    /// Whether the Turkish dotted/dotless I fold to ASCII `i`.
    fn folds_turkish_i(self) -> bool {
        matches!(self, NfkcRules::Renderless)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `minimal` mode's eight codepoints, spelled out for the assertions.
    const MINIMAL_CODEPOINTS: [char; 8] = [
        '\u{200B}', '\u{200C}', '\u{200D}', '\u{200E}', '\u{200F}', '\u{2060}', '\u{FEFF}',
        '\u{00AD}',
    ];

    fn strip(text: &str, mode: StripMode) -> String {
        strip_invisible(text, mode).into_owned()
    }

    fn fold(text: &str, mode: Mode) -> String {
        fold_with_offsets(text, mode, false, None, false)
            .expect("uncapped, offsets-free fold")
            .text
            .into_owned()
    }

    #[test]
    fn range_tables_are_sorted_disjoint_and_in_bounds() {
        for table in [
            &MINIMAL_RANGES[..],
            &DEFAULT_IGNORABLE_RANGES[..],
            PRINTABLE_RANGES,
        ] {
            for window in table.windows(2) {
                assert!(
                    window[0].1 < window[1].0,
                    "unsorted or overlapping: {window:?}"
                );
            }
            let (_, last) = table[table.len() - 1];
            assert!(last <= char::MAX as u32);
        }
    }

    #[test]
    fn minimal_strips_exactly_its_eight_codepoints() {
        for c in MINIMAL_CODEPOINTS {
            assert_eq!(strip(&c.to_string(), StripMode::Minimal), "", "{c:?}");
        }
        // The neighbours on both sides of every minimal-mode range boundary.
        for c in [
            '\u{00AC}', '\u{00AE}', '\u{200A}', '\u{2010}', '\u{205F}', '\u{2061}', '\u{FEFE}',
            '\u{FF00}',
        ] {
            assert_eq!(
                strip(&c.to_string(), StripMode::Minimal),
                c.to_string(),
                "{c:?} is not a minimal codepoint and must survive"
            );
        }
        // Printable text, controls, and other categories all pass through.
        let text = "a\t\u{0007}\u{0301}\u{3000}\u{1F600}\u{115F}";
        assert_eq!(strip(text, StripMode::Minimal), text);
    }

    #[test]
    fn default_ignorable_strips_every_range_and_nothing_else() {
        for &(start, end) in &DEFAULT_IGNORABLE_RANGES {
            for cp in start..=end {
                let c = char::from_u32(cp).expect("table holds valid scalars");
                assert_eq!(
                    strip(&c.to_string(), StripMode::DefaultIgnorable),
                    "",
                    "{cp:#06x} is a Default Ignorable Code Point"
                );
            }
        }
        // ASCII, printable non-ASCII, and the four non-DI fillers and seven
        // joiners are not DI: this mode keeps them all.
        let kept = "a\u{2800}\u{16FE4}\u{13441}\u{13442}\u{2D7F}\u{1107F}\u{113D0}\u{11A47}\u{11A99}\u{11F42}\u{1BC9D}\u{1F600}\u{3000}";
        assert_eq!(strip(kept, StripMode::DefaultIgnorable), kept);
    }

    #[test]
    fn renderless_strips_controls_di_fillers_and_joiners_but_keeps_space() {
        for c in ['\t', '\n', '\r', '\0', '\u{1F}', '\u{7F}', '\u{85}'] {
            assert_eq!(strip(&c.to_string(), StripMode::Renderless), "", "{c:?}");
        }
        assert_eq!(strip(" ", StripMode::Renderless), " ");
        for c in ['\u{2800}', '\u{16FE4}', '\u{13441}', '\u{13442}'] {
            assert_eq!(strip(&c.to_string(), StripMode::Renderless), "", "{c:?}");
        }
        for c in [
            '\u{2D7F}',
            '\u{1107F}',
            '\u{113D0}',
            '\u{11A47}',
            '\u{11A99}',
            '\u{11F42}',
            '\u{1BC9D}',
        ] {
            assert_eq!(strip(&c.to_string(), StripMode::Renderless), "", "{c:?}");
        }
        for &(start, end) in &DEFAULT_IGNORABLE_RANGES {
            for cp in [start, end] {
                let c = char::from_u32(cp).expect("table holds valid scalars");
                assert_eq!(
                    strip(&c.to_string(), StripMode::Renderless),
                    "",
                    "{cp:#06x}"
                );
            }
        }
        assert_eq!(
            strip("caf\u{e9} \u{1F600}", StripMode::Renderless),
            "caf\u{e9} \u{1F600}"
        );
    }

    /// The pinned non-DI filler and joiner codepoints, spelled out as the
    /// classification oracle for the exhaustive predicate parity test.
    const NON_DI_BLANK_FILLERS: [u32; 4] = [0x2800, 0x16FE4, 0x13441, 0x13442];
    const NON_DI_JOINERS: [u32; 7] = [0x2D7F, 0x1107F, 0x113D0, 0x11A47, 0x11A99, 0x11F42, 0x1BC9D];

    #[test]
    fn predicates_match_their_tables_on_every_scalar_masked_and_unmasked() {
        for cp in 0u32..=char::MAX as u32 {
            let Some(c) = char::from_u32(cp) else {
                continue;
            };
            let printable = in_ranges(cp, PRINTABLE_RANGES);
            let default_ignorable = in_ranges(cp, &DEFAULT_IGNORABLE_RANGES);
            let minimal = in_ranges(cp, &MINIMAL_RANGES);
            let alnum = in_ranges(cp, ALNUM_RANGES);
            let filler_or_joiner =
                NON_DI_BLANK_FILLERS.contains(&cp) || NON_DI_JOINERS.contains(&cp);
            let renderless = !printable || default_ignorable || filler_or_joiner;

            assert_eq!(is_printable(c), printable, "printable {c:?} U+{cp:#06X}");
            assert_eq!(
                is_printable_with(c, false),
                printable,
                "unmasked {c:?} U+{cp:#06X}"
            );
            assert!(
                !is_printable_with(c, true),
                "a masked position is never printable: {c:?} U+{cp:#06X}"
            );
            assert_eq!(
                is_default_ignorable(c),
                default_ignorable,
                "DI {c:?} U+{cp:#06X}"
            );
            assert_eq!(is_minimal(c), minimal, "minimal {c:?} U+{cp:#06X}");
            assert_eq!(is_alnum(c), alnum, "alnum {c:?} U+{cp:#06X}");
            assert_eq!(
                is_renderless(c, false),
                renderless,
                "renderless {c:?} U+{cp:#06X}"
            );
            assert!(
                is_renderless(c, true),
                "a masked position always renders nothing: {c:?} U+{cp:#06X}"
            );
        }
    }

    #[test]
    fn ascii_scalars_classify_identically_through_the_public_apis() {
        for cp in 0u8..=0x7f {
            let c = char::from(cp);
            let text = c.to_string();
            let renderless = !matches!(c, ' '..='~');

            assert_eq!(
                strip(&text, StripMode::Renderless).is_empty(),
                renderless,
                "strip_invisible {c:?} U+{cp:#06X}"
            );
            assert_eq!(
                has_visible_ink(&text),
                !renderless && !c.is_whitespace(),
                "has_visible_ink {c:?} U+{cp:#06X}"
            );
            let options = FoldOptions::default();
            let folded = |mode| {
                fold_with_options(&text, mode, &options)
                    .expect("uncapped fold")
                    .text
                    .into_owned()
            };
            assert_eq!(
                folded(FoldMode::Base(Mode::Strip(StripMode::Renderless))),
                if renderless {
                    String::new()
                } else {
                    text.clone()
                },
                "renderless fold {c:?} U+{cp:#06X}"
            );
            assert_eq!(
                folded(FoldMode::CompactAlnum).is_empty(),
                !c.is_ascii_alphanumeric(),
                "compact_alnum {c:?} U+{cp:#06X}"
            );
        }
    }

    #[test]
    fn ascii_printable_keeps_exactly_the_ascii_graphic_range() {
        let all: String = (0u8..=0x7f).map(char::from).collect();
        let expected: String = (0x20u8..=0x7e).map(char::from).collect();
        assert_eq!(fold(&all, Mode::AsciiPrintable), expected);
        assert_eq!(
            fold("a\u{e9}\u{3000}\u{1F600}z", Mode::AsciiPrintable),
            "az"
        );
    }

    #[test]
    fn strip_invisible_is_identity_when_nothing_is_dropped() {
        let text = "plain, caf\u{e9}, \u{1F600}";
        assert!(matches!(
            strip_invisible(text, StripMode::Renderless),
            Cow::Borrowed(_)
        ));
        let dirty = format!("{text}\u{200B}");
        assert!(matches!(
            strip_invisible(&dirty, StripMode::Renderless),
            Cow::Owned(_)
        ));
    }

    #[test]
    fn has_visible_ink_matches_the_pinned_oracles() {
        for blank in [
            "",
            "   \t\r\n",
            "\u{3164}\u{2800}\u{200b}\u{034f}",
            "\u{00a0}",
        ] {
            assert!(!has_visible_ink(blank), "{blank:?}");
        }
        for ink in [
            "a",
            " \u{3164}my agent\u{200b} ",
            "\u{65E5}\u{672C}\u{8A9E}",
        ] {
            assert!(has_visible_ink(ink), "{ink:?}");
        }
    }

    #[test]
    fn fold_offsets_map_each_output_character_to_its_source() {
        let text = "a\u{200B}b\u{200B}\u{2800}c";
        let folded = fold_with_offsets(text, Mode::Strip(StripMode::Renderless), false, None, true)
            .expect("uncapped fold");
        assert_eq!(folded.text, "abc");
        assert_eq!(folded.origins.expect("offsets requested"), vec![0, 2, 5]);
        assert_eq!(folded.chars, 3);
    }

    #[test]
    fn identity_folds_report_no_origins_and_no_owned_text() {
        let text = "caf\u{e9}";
        let folded = fold_with_offsets(text, Mode::Strip(StripMode::Minimal), false, None, true)
            .expect("uncapped fold");
        assert!(matches!(folded.text, Cow::Borrowed(_)));
        assert_eq!(folded.origins, None);
        assert_eq!(folded.chars, 4);
    }

    #[test]
    fn with_offsets_false_omits_the_index_vector() {
        let folded = fold_with_offsets(
            "a\u{200B}b",
            Mode::Strip(StripMode::Minimal),
            false,
            None,
            false,
        )
        .expect("uncapped fold");
        assert_eq!(folded.text, "ab");
        assert_eq!(folded.origins, None);
    }

    #[test]
    fn max_chars_bounds_the_table_folds() {
        assert_eq!(
            fold_with_offsets("abc", Mode::Strip(StripMode::Minimal), false, Some(3), true)
                .expect("exactly at the cap")
                .text,
            "abc"
        );
        assert_eq!(
            fold_with_offsets("abc", Mode::Strip(StripMode::Minimal), false, Some(2), true)
                .unwrap_err(),
            FoldError::MaxCharsExceeded { max: 2 }
        );
        // The cap counts output characters, so dropping invisible scalars can
        // bring an over-long input under the cap.
        assert_eq!(
            fold_with_offsets(
                "a\u{200B}\u{200B}b",
                Mode::Strip(StripMode::Minimal),
                false,
                Some(2),
                true
            )
            .expect("invisibles are dropped before counting")
            .text,
            "ab"
        );
        assert_eq!(
            fold_with_offsets(
                "\u{e9}\u{e9}",
                Mode::Strip(StripMode::Minimal),
                false,
                Some(1),
                true
            )
            .unwrap_err(),
            FoldError::MaxCharsExceeded { max: 1 }
        );
    }

    #[test]
    fn empty_capped_table_fold_allocates_no_output_buffer() {
        let input = "\u{200B}".repeat(1024);
        let folded = fold_with_offsets(
            &input,
            Mode::Strip(StripMode::Minimal),
            false,
            Some(0),
            true,
        )
        .expect("an entirely dropped output fits a zero cap");
        assert_eq!(folded.chars, 0);
        assert_eq!(folded.text.into_owned().capacity(), 0);
        assert_eq!(folded.origins.expect("offsets requested").capacity(), 0);
    }

    #[test]
    fn fold_fullstop_is_refused_on_the_table_modes() {
        for mode in [
            Mode::Strip(StripMode::Minimal),
            Mode::Strip(StripMode::DefaultIgnorable),
            Mode::Strip(StripMode::Renderless),
            Mode::AsciiPrintable,
        ] {
            assert_eq!(
                fold_with_offsets("a", mode, true, None, false).unwrap_err(),
                FoldError::FullstopRequiresNfkc
            );
        }
    }

    #[test]
    fn every_accepted_mode_name_parses_and_unknowns_refuse() {
        assert_eq!(STRIP_MODE_NAMES.len(), 3);
        assert_eq!(STRIP_MODE_NAMES[0], "renderless");
        for name in STRIP_MODE_NAMES {
            assert!(StripMode::from_name(name).is_some(), "{name}");
        }
        assert_eq!(MODE_NAMES.len(), if cfg!(feature = "fold") { 7 } else { 4 });
        for name in MODE_NAMES {
            assert!(Mode::from_name(name).is_some(), "{name}");
        }
        #[cfg(feature = "fold")]
        {
            assert_eq!(
                Mode::from_name("nfkc_default_ignorable"),
                Some(Mode::NfkcDefaultIgnorable)
            );
            assert_eq!(
                Mode::from_name("nfkc_renderless"),
                Some(Mode::NfkcRenderless)
            );
        }
        assert_eq!(Mode::from_name("nfkc"), None);
        assert_eq!(StripMode::from_name("ascii_printable"), None);
        assert_eq!(StripMode::from_name("nfkc_default_ignorable"), None);
    }

    #[cfg(feature = "fold")]
    mod nfkc {
        use super::*;

        /// The NFKC lanes' normalization tables are `unicode-normalization`
        /// 0.1.25's, i.e. Unicode 17.0.0 — deliberately not the same UCD as
        /// `tors`'s own printable/DI tables (16.0.0, matching CPython 3.14)
        /// and deliberately pinned exactly, so any crate bump that changes
        /// the UCD version fails here until the parity tests' calibration
        /// (`tests/test_parity.py::_TORS_UCD_MAJOR`) and the UCD claims in
        /// the docs are reviewed and moved with it.
        #[test]
        fn normalization_tables_are_pinned_at_ucd_17_0_0() {
            assert_eq!(unicode_normalization::UNICODE_VERSION, (17, 0, 0));
        }

        #[test]
        fn folds_compatibility_forms_and_strips_the_minimal_set() {
            assert_eq!(fold("\u{FF21}\u{FF22}\u{FF23}", Mode::NfkcInvisible), "ABC");
            assert_eq!(fold("a\u{200B}b\u{00AD}c", Mode::NfkcInvisible), "abc");
            // U+FDFA is the 18x expansion: the whole sequence folds out.
            assert_eq!(
                fold("\u{FDFA}", Mode::NfkcInvisible).chars().count(),
                18,
                "the pinned expansion size"
            );
            // Per-scalar: a combining mark does not recompose with the base
            // that precedes it in the input.
            assert_eq!(
                fold("e\u{0301}", Mode::NfkcInvisible),
                "e\u{0301}",
                "per-scalar NFKC never recomposes across scalars"
            );
        }

        #[test]
        fn fullstop_folding_is_opt_out_for_the_modes_that_own_it() {
            for mode in [
                Mode::NfkcInvisible,
                Mode::NfkcDefaultIgnorable,
                Mode::NfkcRenderless,
            ] {
                assert_eq!(fold("\u{3002}", mode), "\u{3002}");
                let dotted =
                    fold_with_offsets("\u{3002}x", mode, true, None, true).expect("uncapped fold");
                assert_eq!(dotted.text, ".x");
                assert_eq!(dotted.origins.expect("offsets requested"), vec![0, 1]);
            }
        }

        #[test]
        fn offsets_track_expansions_back_to_one_source_character() {
            let text = "\u{FDFA}\u{200B}a";
            let folded = fold_with_offsets(text, Mode::NfkcInvisible, false, None, true)
                .expect("uncapped fold");
            assert_eq!(folded.chars, 19);
            let origins = folded.origins.expect("offsets requested");
            assert_eq!(origins.len(), 19);
            assert!(origins[..18].iter().all(|&origin| origin == 0));
            assert_eq!(origins[18], 2);
        }

        #[test]
        fn a_mixed_ascii_line_keeps_every_ascii_scalar_on_the_per_scalar_path() {
            // Every scalar is folded on its own, so a line mixing ASCII with
            // fullwidth and NFKC-expanding scalars must keep each surviving
            // ASCII scalar as itself, with exact origins, alongside the
            // expansion. A multiline log is the common case, and a regression
            // here would silently rewrite its bytes.
            let text = "GET /a\nｓｅｔ－ｃｏｏｋｉｅ\tﬁle";
            let folded = fold_with_offsets(text, Mode::NfkcInvisible, true, None, true)
                .expect("uncapped fold");
            assert_eq!(folded.text, "GET /a\nset-cookie\tfile");
            let mut expected = (0..=17).collect::<Vec<_>>();
            // `ﬁ` is source scalar 18 and expands to two folded scalars.
            expected.extend([18, 18, 19, 20]);
            assert_eq!(folded.origins.expect("offsets requested"), expected);
        }

        #[test]
        fn empty_capped_nfkc_fold_allocates_no_output_buffers() {
            let input = "\u{200B}".repeat(1024);
            let folded = fold_with_offsets(&input, Mode::NfkcInvisible, false, Some(0), true)
                .expect("an entirely dropped output fits a zero cap");
            assert_eq!(folded.chars, 0);
            assert_eq!(folded.text.into_owned().capacity(), 0);
            assert_eq!(folded.origins.expect("offsets requested").capacity(), 0);
        }

        #[test]
        fn max_chars_aborts_inside_the_expansion_loop() {
            // Two 18x expansions overflow a cap of 20 on the 21st output
            // character, not after the whole 36-character expansion exists.
            assert_eq!(
                fold_with_offsets(
                    "\u{FDFA}\u{FDFA}",
                    Mode::NfkcInvisible,
                    false,
                    Some(20),
                    true
                )
                .unwrap_err(),
                FoldError::MaxCharsExceeded { max: 20 }
            );
            assert_eq!(
                fold_with_offsets("\u{FDFA}", Mode::NfkcInvisible, false, Some(18), true)
                    .expect("exactly at the cap")
                    .chars,
                18
            );
            // A long bomb aborts almost immediately: the input is 10,000
            // scalars (180,000 output characters uncapped).
            assert_eq!(
                fold_with_offsets(
                    &"\u{FDFA}".repeat(10_000),
                    Mode::NfkcInvisible,
                    false,
                    Some(64),
                    true
                )
                .unwrap_err(),
                FoldError::MaxCharsExceeded { max: 64 }
            );
        }

        #[test]
        fn pure_ascii_takes_the_zero_allocation_path() {
            let folded =
                fold_with_offsets("plain ascii", Mode::NfkcInvisible, true, Some(11), true)
                    .expect("cap exactly fits");
            assert!(matches!(folded.text, Cow::Borrowed(_)));
            assert_eq!(folded.origins, None);
            assert_eq!(
                fold_with_offsets("plain ascii", Mode::NfkcInvisible, true, Some(10), true)
                    .unwrap_err(),
                FoldError::MaxCharsExceeded { max: 10 }
            );
        }

        #[test]
        fn nfkc_never_reintroduces_minimal_scalars_after_they_are_dropped() {
            // Treating a rewrite as the identity may discard the origin map
            // only if no scalar dropped before normalization can be reintroduced by another
            // scalar's expansion. Exhaustively pin that closure property
            // against the held normalization tables: it is the
            // `NfkcRules::Invisible` lane's half of the shared fold's
            // identity argument (the renderless lane filters expansion
            // products). The full stop needs no analogous check: every
            // expansion passes through its rewrite, so no U+3002 survives to
            // reach the identity comparison.
            let mut normalized = String::new();
            for cp in 0..=char::MAX as u32 {
                let Some(c) = char::from_u32(cp) else {
                    continue;
                };
                if is_minimal(c) {
                    continue;
                }
                normalized.clear();
                normalized.extend(std::iter::once(c).nfkc());
                assert!(
                    !normalized.chars().any(is_minimal),
                    "U+{cp:04X} reintroduces a minimal scalar"
                );
            }
        }

        #[test]
        fn identity_nfkc_reports_no_origins() {
            let text = "caf\u{e9}";
            let folded = fold_with_offsets(text, Mode::NfkcInvisible, false, None, true)
                .expect("uncapped fold");
            assert!(matches!(folded.text, Cow::Borrowed(_)));
            assert_eq!(folded.origins, None);
        }
    }

    #[cfg(feature = "fold")]
    mod nfkc_default_ignorable {
        use super::*;

        #[test]
        fn nfkc_never_reintroduces_default_ignorable_scalars_after_they_are_dropped() {
            // Exhaustively pin the closure property at the shipped UCD pair:
            // no non-DI scalar's NFKC expansion (UCD 17.0.0,
            // `unicode-normalization` 0.1.25) produces a
            // Default_Ignorable_Code_Point in `tors`'s own Unicode 16.0.0 DI
            // table. `NfkcRules::DefaultIgnorable` also filters expansion
            // products as defense in depth so identity and idempotence hold
            // across UCD upgrades.
            let mut normalized = String::new();
            for cp in 0..=char::MAX as u32 {
                let Some(c) = char::from_u32(cp) else {
                    continue;
                };
                if is_default_ignorable(c) {
                    continue;
                }
                normalized.clear();
                normalized.extend(std::iter::once(c).nfkc());
                assert!(
                    !normalized.chars().any(is_default_ignorable),
                    "U+{cp:04X} reintroduces a Default_Ignorable_Code_Point"
                );
            }
        }

        #[test]
        fn drops_all_default_ignorables_and_folds_nfkc_with_exact_origins() {
            for &(start, end) in &DEFAULT_IGNORABLE_RANGES {
                for cp in start..=end {
                    let c = char::from_u32(cp).expect("table holds valid scalars");
                    assert_eq!(
                        fold(&c.to_string(), Mode::NfkcDefaultIgnorable),
                        "",
                        "U+{cp:04X} is Default_Ignorable_Code_Point"
                    );
                }
            }
            // U+2063 (INVISIBLE SEPARATOR) is DI outside `minimal`.
            let card = fold_with_offsets(
                "4111\u{2063}1111\u{2063}1111\u{2063}1111",
                Mode::NfkcDefaultIgnorable,
                true,
                None,
                true,
            )
            .expect("uncapped fold");
            assert_eq!(card.text, "4111111111111111");
            assert_eq!(
                card.origins.expect("offsets requested"),
                vec![0, 1, 2, 3, 5, 6, 7, 8, 10, 11, 12, 13, 15, 16, 17, 18]
            );
            assert_eq!(card.chars, 16);

            // U+034F (CGJ), Unicode Tags U+E0041, Hangul fillers U+3164/U+FFA0.
            assert_eq!(
                fold(
                    "a\u{034F}b\u{E0041}c\u{3164}d\u{FFA0}\u{FF25}",
                    Mode::NfkcDefaultIgnorable
                ),
                "abcdE"
            );
            // Spacing diaeresis NFKC-expands to ASCII space + combining diaeresis.
            let diaeresis =
                fold_with_offsets("a\u{00A8}b", Mode::NfkcDefaultIgnorable, true, None, true)
                    .expect("uncapped fold");
            assert_eq!(diaeresis.text, "a \u{0308}b");
            assert_eq!(
                diaeresis.origins.expect("offsets requested"),
                vec![0, 1, 1, 2]
            );
            assert_eq!(diaeresis.chars, 4);

            // U+FDFA 18-scalar NFKC expansion survives whole.
            assert_eq!(
                fold("\u{FDFA}", Mode::NfkcDefaultIgnorable).chars().count(),
                18
            );
        }

        #[test]
        fn preserves_whitespace_controls_replacement_non_di_fillers_and_turkish_i() {
            // Multiline ASCII with spaces, tabs, CR/LF, and C0 controls is the
            // identity for this mode: the argument is reused, with no text
            // allocation.
            let ascii_multiline = "line1 \t\r\nline2\x00\x07\x1b\x7f";
            let fast = fold_with_offsets(
                ascii_multiline,
                Mode::NfkcDefaultIgnorable,
                true,
                Some(ascii_multiline.len()),
                true,
            )
            .expect("cap exactly fits");
            assert!(matches!(fast.text, Cow::Borrowed(_)));
            assert_eq!(fast.origins, None);
            assert_eq!(fast.chars, ascii_multiline.len());
            assert_eq!(
                fold_with_offsets(
                    ascii_multiline,
                    Mode::NfkcDefaultIgnorable,
                    true,
                    Some(ascii_multiline.len() - 1),
                    true,
                )
                .unwrap_err(),
                FoldError::MaxCharsExceeded {
                    max: ascii_multiline.len() - 1
                }
            );

            // Mixed ASCII controls/newlines + NFKC lookalike preserve controls.
            let newline =
                fold_with_offsets("a\n\u{FF21}", Mode::NfkcDefaultIgnorable, true, None, true)
                    .expect("uncapped fold");
            assert_eq!(newline.text, "a\nA");
            assert_eq!(newline.origins.expect("offsets requested"), vec![0, 1, 2]);

            let nul = fold_with_offsets(
                "a\x00\u{FF21}",
                Mode::NfkcDefaultIgnorable,
                true,
                None,
                true,
            )
            .expect("uncapped fold");
            assert_eq!(nul.text, "a\x00A");
            assert_eq!(nul.origins.expect("offsets requested"), vec![0, 1, 2]);

            // C1 control U+0085, literal U+FFFD, non-DI blank filler U+2800,
            // and Turkish İ/ı are all preserved (not dropped or case-folded).
            for kept in [
                "a\u{0085}b",
                "a\u{FFFD}b",
                "a\u{2800}b",
                "adm\u{0130}n",
                "adm\u{0131}n",
            ] {
                let folded = fold_with_offsets(kept, Mode::NfkcDefaultIgnorable, true, None, true)
                    .expect("uncapped fold");
                assert_eq!(folded.text, kept, "{kept:?}");
                assert!(matches!(folded.text, Cow::Borrowed(_)), "{kept:?}");
                assert_eq!(folded.origins, None, "{kept:?}");
            }
            // Non-breaking space NFKC-normalizes to ASCII space rather than
            // gluing tokens together.
            assert_eq!(
                fold("pass\u{00A0}word", Mode::NfkcDefaultIgnorable),
                "pass word"
            );
        }

        #[test]
        fn fullstop_variants_fold_after_nfkc_when_enabled_and_normalize_to_u3002_when_disabled() {
            for variant in ["\u{3002}", "\u{FE12}", "\u{FF61}"] {
                let folded =
                    fold_with_offsets(variant, Mode::NfkcDefaultIgnorable, true, None, true)
                        .expect("uncapped fold");
                assert_eq!(folded.text, ".", "{variant:?}");
                assert_eq!(folded.origins.expect("offsets requested"), vec![0]);

                let kept =
                    fold_with_offsets(variant, Mode::NfkcDefaultIgnorable, false, None, true)
                        .expect("uncapped fold");
                assert_eq!(
                    kept.text, "\u{3002}",
                    "{variant:?} with fold_fullstop=false"
                );
                if variant == "\u{3002}" {
                    assert!(matches!(kept.text, Cow::Borrowed(_)));
                    assert_eq!(kept.origins, None);
                } else {
                    assert!(matches!(kept.text, Cow::Owned(_)));
                    assert_eq!(kept.origins.expect("offsets requested"), vec![0]);
                }
            }
            assert!(Mode::NfkcDefaultIgnorable.folds_fullstop());
        }

        #[test]
        fn max_chars_with_offsets_false_and_identity_contract() {
            assert_eq!(
                fold_with_offsets(
                    "\u{FDFA}",
                    Mode::NfkcDefaultIgnorable,
                    false,
                    Some(17),
                    true
                )
                .unwrap_err(),
                FoldError::MaxCharsExceeded { max: 17 }
            );
            assert_eq!(
                fold_with_offsets(
                    "\u{FDFA}",
                    Mode::NfkcDefaultIgnorable,
                    false,
                    Some(18),
                    true
                )
                .expect("exact cap")
                .chars,
                18
            );
            assert_eq!(
                fold_with_offsets(
                    &"\u{FDFA}".repeat(10_000),
                    Mode::NfkcDefaultIgnorable,
                    false,
                    Some(64),
                    true
                )
                .unwrap_err(),
                FoldError::MaxCharsExceeded { max: 64 }
            );

            // with_offsets=false omits the index vector on non-identity fold.
            let no_offsets = fold_with_offsets(
                "a\u{2063}\u{FF22}",
                Mode::NfkcDefaultIgnorable,
                true,
                None,
                false,
            )
            .expect("uncapped fold");
            assert_eq!(no_offsets.text, "aB");
            assert_eq!(no_offsets.origins, None);
            assert_eq!(no_offsets.chars, 2);

            // Non-ASCII identity stays borrowed with no origins.
            let identity = fold_with_offsets(
                "caf\u{e9} \u{1F600}",
                Mode::NfkcDefaultIgnorable,
                true,
                None,
                true,
            )
            .expect("uncapped fold");
            assert!(matches!(identity.text, Cow::Borrowed(_)));
            assert_eq!(identity.origins, None);
            assert_eq!(identity.chars, 6);

            // Entirely dropped output fits a zero cap with zero capacity.
            let empty_input = "\u{2063}".repeat(1024);
            let empty = fold_with_offsets(
                &empty_input,
                Mode::NfkcDefaultIgnorable,
                true,
                Some(0),
                true,
            )
            .expect("zero cap fits empty output");
            assert_eq!(empty.chars, 0);
            assert_eq!(empty.text.into_owned().capacity(), 0);
            assert_eq!(empty.origins.expect("offsets requested").capacity(), 0);
        }
    }

    #[cfg(feature = "fold")]
    mod nfkc_renderless {
        use super::*;

        #[test]
        fn drops_every_renderless_class_and_keeps_printable_expansions() {
            for c in [
                '\u{3164}',
                '\u{FFA0}',
                '\u{115F}',
                '\u{1160}', // Hangul fillers
                '\u{2800}',
                '\u{16FE4}',
                '\u{13441}',
                '\u{13442}', // blank fillers
                '\u{200B}',
                '\u{00AD}',
                '\u{034F}', // minimal / DI
                '\u{202E}',
                '\u{2066}', // bidi format controls
                '\t',
                '\n',
                '\0',
                '\u{7F}',
                '\u{85}', // C0 / DEL / C1
                '\u{2028}',
                '\u{2029}', // Zl / Zp
            ] {
                assert_eq!(
                    fold(&c.to_string(), Mode::NfkcRenderless),
                    "",
                    "U+{:04X} renders nothing",
                    c as u32
                );
            }
            assert_eq!(
                fold("a\u{3164}\u{2800}b\u{200B}c", Mode::NfkcRenderless),
                "abc"
            );
            // A non-breaking space is renderless as an input scalar (a
            // non-printable separator), so it is dropped the same way
            // `renderless` drops it — not rewritten to an ASCII space.
            assert_eq!(fold("pass\u{00A0}word", Mode::NfkcRenderless), "password");
            // Printable NFKC expansions survive whole.
            assert_eq!(fold("\u{FB01}", Mode::NfkcRenderless), "fi");
            assert_eq!(fold("\u{FDFA}", Mode::NfkcRenderless).chars().count(), 18);
        }

        #[test]
        fn folds_turkish_i_outliers_and_nfkc_lookalikes() {
            assert_eq!(fold("\u{0130}", Mode::NfkcRenderless), "i", "İ");
            assert_eq!(fold("\u{0131}", Mode::NfkcRenderless), "i", "ı");
            assert_eq!(fold("\u{212A}", Mode::NfkcRenderless), "K", "K");
            assert_eq!(fold("\u{017F}", Mode::NfkcRenderless), "s", "ſ");
            assert_eq!(
                fold("\u{FF21}\u{FF22}\u{FF23}", Mode::NfkcRenderless),
                "ABC"
            );
            assert_eq!(fold("adm\u{0130}n", Mode::NfkcRenderless), "admin");
            assert_eq!(fold("adm\u{0131}n", Mode::NfkcRenderless), "admin");
            // Only the outliers are case-folded: ordinary case is preserved.
            assert_eq!(
                fold("Istanbul ISTANBUL", Mode::NfkcRenderless),
                "Istanbul ISTANBUL"
            );
        }

        #[test]
        fn pure_ascii_printable_is_borrowed_and_ascii_controls_are_dropped() {
            let folded =
                fold_with_offsets("plain ascii", Mode::NfkcRenderless, true, Some(11), true)
                    .expect("cap exactly fits");
            assert!(matches!(folded.text, Cow::Borrowed(_)));
            assert_eq!(folded.origins, None);
            assert_eq!(folded.chars, 11);
            assert_eq!(
                fold_with_offsets("plain ascii", Mode::NfkcRenderless, true, Some(10), true)
                    .unwrap_err(),
                FoldError::MaxCharsExceeded { max: 10 }
            );
            // An ASCII control is renderless, so it is dropped rather than
            // borrowed through, with exact source offsets.
            let dropped = fold_with_offsets("a\tb", Mode::NfkcRenderless, false, None, true)
                .expect("uncapped fold");
            assert_eq!(dropped.text, "ab");
            assert_eq!(dropped.origins.expect("offsets requested"), vec![0, 2]);
        }

        #[test]
        fn max_chars_aborts_inside_the_expansion_loop() {
            assert_eq!(
                fold_with_offsets("\u{FDFA}", Mode::NfkcRenderless, false, Some(17), true)
                    .unwrap_err(),
                FoldError::MaxCharsExceeded { max: 17 }
            );
            assert_eq!(
                fold_with_offsets("\u{FDFA}", Mode::NfkcRenderless, false, Some(18), true)
                    .expect("exactly at the cap")
                    .chars,
                18
            );
            assert_eq!(
                fold_with_offsets(
                    &"\u{FDFA}".repeat(10_000),
                    Mode::NfkcRenderless,
                    false,
                    Some(64),
                    true
                )
                .unwrap_err(),
                FoldError::MaxCharsExceeded { max: 64 }
            );
        }

        #[test]
        fn origins_track_expansions_and_dropped_scalars() {
            let text = "\u{FDFA}\u{3164}\u{0130}a\u{200B}";
            let folded = fold_with_offsets(text, Mode::NfkcRenderless, false, None, true)
                .expect("uncapped fold");
            assert_eq!(folded.text.chars().count(), 20);
            assert_eq!(folded.chars, 20);
            let origins = folded.origins.expect("offsets requested");
            assert_eq!(origins.len(), 20);
            assert!(
                origins[..18].iter().all(|&origin| origin == 0),
                "the 18x expansion maps back to its one source scalar"
            );
            assert_eq!(&origins[18..], &[2, 3]);
            assert!(
                origins.windows(2).all(|pair| pair[0] <= pair[1]),
                "origins are non-decreasing"
            );
        }

        #[test]
        fn empty_capped_fold_allocates_no_output_buffers() {
            let input = "\u{200B}".repeat(1024);
            let folded = fold_with_offsets(&input, Mode::NfkcRenderless, false, Some(0), true)
                .expect("an entirely dropped output fits a zero cap");
            assert_eq!(folded.chars, 0);
            assert_eq!(folded.text.into_owned().capacity(), 0);
            assert_eq!(folded.origins.expect("offsets requested").capacity(), 0);
        }

        #[test]
        fn identity_folds_are_borrowed_and_report_no_origins() {
            let text = "caf\u{e9} \u{1F600}";
            let folded = fold_with_offsets(text, Mode::NfkcRenderless, false, None, true)
                .expect("uncapped fold");
            assert!(matches!(folded.text, Cow::Borrowed(_)));
            assert_eq!(folded.origins, None);
            assert_eq!(folded.chars, 6);
        }

        #[test]
        fn drops_literal_replacement_char_with_exact_origins() {
            let folded = fold_with_offsets(
                "pass\u{FFFD}word_hash",
                Mode::NfkcRenderless,
                false,
                None,
                true,
            )
            .expect("uncapped fold");
            assert_eq!(folded.text, "password_hash");
            assert_eq!(
                folded.origins.expect("offsets requested"),
                vec![0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13]
            );
            assert_eq!(folded.chars, 13);
            // Table-only `renderless` and `nfkc_invisible` keep literal U+FFFD.
            assert_eq!(
                fold("pass\u{FFFD}word_hash", Mode::Strip(StripMode::Renderless)),
                "pass\u{FFFD}word_hash"
            );
            assert_eq!(
                fold("pass\u{FFFD}word_hash", Mode::NfkcInvisible),
                "pass\u{FFFD}word_hash"
            );
        }

        #[test]
        fn only_the_nfkc_modes_accept_fold_fullstop() {
            assert!(Mode::NfkcRenderless.folds_fullstop());
            assert!(fold_with_offsets("x", Mode::NfkcRenderless, true, None, false).is_ok());
            assert_eq!(
                fold_with_offsets("x", Mode::AsciiPrintable, true, None, false).unwrap_err(),
                FoldError::FullstopRequiresNfkc
            );
        }
    }

    /// The masked entries: a text where `U+FFFD` stands in for a neutralized
    /// lone surrogate, so the mask (not the printable replacement) decides
    /// classification. The pyo3 boundary builds this exact shape; these tests
    /// pin the core half without Python.
    mod masked {
        use super::*;

        #[test]
        fn the_cursor_answers_only_the_masked_indices() {
            let mut cursor = MaskCursor::new(&[1, 3]);
            assert!(!cursor.masked(0));
            assert!(cursor.masked(1));
            assert!(cursor.masked(3));
            assert!(!cursor.masked(4));
            // An index the walk skipped past cannot resurface on a later one.
            let mut cursor = MaskCursor::new(&[1]);
            assert!(!cursor.masked(2));
            assert!(!MaskCursor::new(&[]).masked(0));
        }

        #[test]
        fn has_visible_ink_treats_masked_positions_as_invisible() {
            assert!(!has_visible_ink_masked("\u{FFFD}", &[0]));
            assert!(!has_visible_ink_masked("  \u{FFFD}\t", &[2]));
            assert!(has_visible_ink_masked("\u{FFFD}a", &[0]));
            // The literal scalar stays printable: the mask is positional.
            assert!(has_visible_ink_masked("\u{FFFD}", &[]));
            assert!(has_visible_ink_masked("\u{FFFD}\u{FFFD}", &[0]));
        }

        #[test]
        fn strip_invisible_drops_masked_positions_only_where_printability_decides() {
            assert_eq!(
                strip_invisible_masked("a\u{FFFD}b", StripMode::Renderless, &[1]),
                "ab"
            );
            assert_eq!(
                strip_invisible_masked("a\u{FFFD}b", StripMode::Minimal, &[1]),
                "a\u{FFFD}b"
            );
            assert_eq!(
                strip_invisible_masked("a\u{FFFD}b", StripMode::DefaultIgnorable, &[1]),
                "a\u{FFFD}b"
            );
            // Unmasked text keeps the literal scalar under every mode.
            assert!(matches!(
                strip_invisible_masked("plain", StripMode::Renderless, &[]),
                Cow::Borrowed(_)
            ));
        }

        #[test]
        fn the_table_fold_drops_masked_positions_and_keeps_source_indices() {
            let folded = fold_with_offsets_masked(
                "a\u{FFFD}\u{FFFD}b",
                Mode::Strip(StripMode::Renderless),
                false,
                None,
                true,
                &[1, 2],
            )
            .expect("uncapped fold");
            assert_eq!(folded.text, "ab");
            assert_eq!(folded.origins.expect("offsets requested"), vec![0, 3]);
            assert_eq!(folded.chars, 2);

            // ascii_printable reaches the same answer without the mask.
            let folded = fold_with_offsets_masked(
                "a\u{FFFD}b",
                Mode::AsciiPrintable,
                false,
                None,
                true,
                &[1],
            )
            .expect("uncapped fold");
            assert_eq!(folded.text, "ab");
            assert_eq!(folded.origins.expect("offsets requested"), vec![0, 2]);
        }

        #[cfg(feature = "fold")]
        #[test]
        fn the_nfkc_folds_consult_the_mask_only_where_printability_decides() {
            // nfkc_invisible and nfkc_default_ignorable drop only their
            // respective UCD sets: a masked position is neither minimal nor
            // default-ignorable, so the core folds the neutralized text to
            // itself. At this level the text *is* the input, so the identity
            // lane returns it borrowed with no map; the pyo3 layer, which
            // knows the original object still holds the surrogate, synthesizes
            // the 1:1 map its source-coordinate callers need.
            for mode in [Mode::NfkcInvisible, Mode::NfkcDefaultIgnorable] {
                let folded = fold_with_offsets_masked("a\u{FFFD}b", mode, false, None, true, &[1])
                    .expect("uncapped fold");
                assert_eq!(folded.text, "a\u{FFFD}b", "{mode:?}");
                assert!(matches!(folded.text, Cow::Borrowed(_)), "{mode:?}");
                assert_eq!(folded.origins, None, "{mode:?}");
                assert_eq!(folded.chars, 3, "{mode:?}");
            }

            // nfkc_renderless drops every renderless position: the mask makes
            // the replacement renderless, so it is dropped.
            let folded = fold_with_offsets_masked(
                "a\u{FFFD}b",
                Mode::NfkcRenderless,
                false,
                None,
                true,
                &[1],
            )
            .expect("uncapped fold");
            assert_eq!(folded.text, "ab");
            assert_eq!(folded.origins.expect("offsets requested"), vec![0, 2]);

            // Unmasked, `nfkc_renderless` still drops literal U+FFFD as an
            // evasion-fold character while preserving exact source offsets;
            // table-only `renderless` keeps literal U+FFFD printable.
            let folded = fold_with_offsets_masked(
                "a\u{FFFD}b",
                Mode::NfkcRenderless,
                false,
                None,
                true,
                &[],
            )
            .expect("uncapped fold");
            assert_eq!(folded.text, "ab");
            assert!(matches!(folded.text, Cow::Owned(_)));
            assert_eq!(folded.origins.expect("offsets requested"), vec![0, 2]);

            let table_literal = fold_with_offsets_masked(
                "a\u{FFFD}b",
                Mode::Strip(StripMode::Renderless),
                false,
                None,
                true,
                &[],
            )
            .expect("uncapped fold");
            assert_eq!(table_literal.text, "a\u{FFFD}b");
            assert!(matches!(table_literal.text, Cow::Borrowed(_)));
            assert_eq!(table_literal.origins, None);
        }
    }
}

#[cfg(test)]
mod option_tests {
    use super::*;

    fn fold_options(text: &str, mode: FoldMode, options: FoldOptions) -> FoldedWithEnds<'_> {
        fold_with_options(text, mode, &options).expect("an accepted option set")
    }

    fn folded_text(text: &str, mode: FoldMode, options: FoldOptions) -> String {
        fold_options(text, mode, options).text.into_owned()
    }

    #[test]
    fn base_modes_fold_exactly_as_the_legacy_entry_point() {
        // The option-carrying entry point is the legacy one plus optional
        // stages; with no stage selected it must agree bit for bit, including
        // the borrowed identity and both maps.
        let samples = [
            "plain ascii",
            "caf\u{e9}",
            "a\u{200B}b\u{3002}",
            "GET /a\n\u{FF46}\u{FF46}\tset-cookie",
            "\u{FDFA}\u{200B}a",
            "\u{FF21}\u{FF22}",
            "",
        ];
        for name in MODE_NAMES {
            let mode = Mode::from_name(name).expect("a published name parses");
            for text in samples {
                for fold_fullstop in [false, true] {
                    let legacy = fold_with_offsets(text, mode, fold_fullstop, None, true)
                        .map(|folded| (folded.text, folded.origins, folded.chars))
                        .map_err(FoldOptionsError::Legacy);
                    let options = FoldOptions::new().with_fold_fullstop(fold_fullstop);
                    let folded = fold_with_options(text, FoldMode::Base(mode), &options)
                        .map(|folded| (folded.text, folded.origins, folded.chars));
                    assert_eq!(folded, legacy, "{name} {text:?} {fold_fullstop}");
                }
                let folded = fold_options(text, FoldMode::Base(mode), FoldOptions::new());
                assert_eq!(folded.origin_ends, None, "{name} {text:?}");
            }
        }
    }

    #[test]
    fn compact_alnum_keeps_letters_and_decimal_digits_in_order() {
        // ASCII punctuation and space, a combining mark, the `Nl` Roman numeral
        // twelve, the `No` vulgar half, and an emoji all go; letters of any
        // script and decimal digits of any script stay, in input order.
        let text = " a-b_c.1\u{0301}\u{216B}\u{00BD}\u{1F600}9\u{0661}\u{0410}";
        assert_eq!(
            folded_text(text, FoldMode::CompactAlnum, FoldOptions::new()),
            "abc19\u{0661}\u{0410}"
        );
        let folded = fold_options(text, FoldMode::CompactAlnum, FoldOptions::new());
        assert_eq!(folded.chars, 7);
        assert_eq!(
            folded.origins.expect("offsets"),
            vec![1, 3, 5, 7, 12, 13, 14]
        );
    }

    #[test]
    fn compact_alnum_applies_casefold_before_filtering() {
        // `İ` full-folds to `i` plus a combining dot; the dot is not a letter
        // and must not leak into compacted text. Without the casefold stage the
        // letter itself survives untouched.
        assert_eq!(
            folded_text("adm\u{130}n", FoldMode::CompactAlnum, FoldOptions::new()),
            "adm\u{130}n"
        );
        assert_eq!(
            folded_text(
                "adm\u{130}n",
                FoldMode::CompactAlnum,
                FoldOptions::new().with_casefold(true),
            ),
            "admin"
        );
    }

    #[test]
    fn casefold_applies_unicode_default_full_case_folding() {
        let folded = |text: &str| {
            folded_text(
                text,
                FoldMode::Base(Mode::Strip(StripMode::Minimal)),
                FoldOptions::new().with_casefold(true),
            )
        };
        assert_eq!(folded("Stra\u{DF}e"), "strasse");
        assert_eq!(folded("\u{1E9E}"), "ss");
        assert_eq!(folded("\u{FB01}le"), "file");
        assert_eq!(folded("\u{130}"), "i\u{307}");
        // Default case folding has no CPython `re.IGNORECASE` Turkic tailoring:
        // the dotless `ı` folds to itself.
        assert_eq!(folded("\u{131}"), "\u{131}");
        assert_eq!(folded("ABC"), "abc");
        // Offsets map an expansion's every scalar back to its one source.
        let expanded = fold_options(
            "\u{DF}x",
            FoldMode::Base(Mode::Strip(StripMode::Minimal)),
            FoldOptions::new().with_casefold(true),
        );
        assert_eq!(expanded.text, "ssx");
        assert_eq!(expanded.origins.expect("offsets"), vec![0, 0, 1]);
    }

    #[test]
    fn casefold_is_idempotent_on_its_own_output() {
        let text = "Stra\u{DF}e \u{130}\u{FB01}\u{1E9E}\u{10400}";
        let once = folded_text(
            text,
            FoldMode::Base(Mode::Strip(StripMode::Minimal)),
            FoldOptions::new().with_casefold(true),
        );
        let twice = folded_text(
            &once,
            FoldMode::Base(Mode::Strip(StripMode::Minimal)),
            FoldOptions::new().with_casefold(true),
        );
        assert_eq!(twice, once);
    }

    #[test]
    fn fold_typographic_maps_exactly_the_unambiguous_scalars() {
        let folded = |text: &str| {
            folded_text(
                text,
                FoldMode::Base(Mode::Strip(StripMode::Minimal)),
                FoldOptions::new().with_fold_typographic(true),
            )
        };
        assert_eq!(
            folded("\u{2010}\u{2011}\u{2012}\u{2013}\u{2014}\u{2015}\u{2212}"),
            "-------"
        );
        assert_eq!(folded("\u{2018}\u{2019}\u{201A}\u{201B}"), "''''");
        assert_eq!(folded("\u{201C}\u{201D}\u{201E}\u{201F}"), "\"\"\"\"");
        // The primes carry measurement meaning and stay: NFKC already expands
        // `U+2033` to two primes, so folding them would lose that distinction.
        assert_eq!(folded("\u{2032}\u{2033}"), "\u{2032}\u{2033}");
        // Offsets stay 1:1.
        let mapped = fold_options(
            "a\u{2013}b",
            FoldMode::Base(Mode::Strip(StripMode::Minimal)),
            FoldOptions::new().with_fold_typographic(true),
        );
        assert_eq!(mapped.text, "a-b");
        assert_eq!(mapped.origins.expect("offsets"), vec![0, 1, 2]);
        // The stage runs after NFKC: the no-break hyphen normalizes to the
        // hyphen and the typographic stage then folds that to ASCII.
        #[cfg(feature = "fold")]
        assert_eq!(
            folded_text(
                "\u{2011}",
                FoldMode::Base(Mode::NfkcInvisible),
                FoldOptions::new().with_fold_typographic(true),
            ),
            "-"
        );
    }

    #[test]
    fn collapse_whitespace_collapses_runs_to_one_space_without_trimming() {
        let collapsed = |text: &str| {
            folded_text(
                text,
                FoldMode::Base(Mode::Strip(StripMode::Minimal)),
                FoldOptions::new().with_collapse_whitespace(true),
            )
        };
        assert_eq!(collapsed("  a\t\tb \u{3000}\u{00A0} c  "), " a b c ");
        assert_eq!(collapsed("\t"), " ");
        // Already-collapsed text is the identity, borrowed.
        let identity = fold_options(
            "a b",
            FoldMode::Base(Mode::Strip(StripMode::Minimal)),
            FoldOptions::new().with_collapse_whitespace(true),
        );
        assert!(matches!(identity.text, Cow::Borrowed(_)));
        assert_eq!(identity.origin_ends, None);
    }

    #[test]
    fn a_collapsed_run_records_its_source_end() {
        let folded = fold_options(
            "a  b",
            FoldMode::Base(Mode::Strip(StripMode::Minimal)),
            FoldOptions::new().with_collapse_whitespace(true),
        );
        assert_eq!(folded.text, "a b");
        assert_eq!(folded.chars, 3);
        assert_eq!(folded.origins.expect("offsets"), vec![0, 1, 3]);
        assert_eq!(folded.origin_ends.expect("a collapsed run"), vec![1, 3, 4]);
    }

    #[test]
    fn origin_ends_stays_absent_when_no_run_spans_several_scalars() {
        // Every whitespace run is one scalar, so `origins + 1` is exact.
        let folded = fold_options(
            "a b\tc",
            FoldMode::Base(Mode::Strip(StripMode::Minimal)),
            FoldOptions::new().with_collapse_whitespace(true),
        );
        assert_eq!(folded.text, "a b c");
        assert_eq!(folded.origin_ends, None);
    }

    #[test]
    #[cfg(feature = "fold")]
    fn origin_ends_is_never_redundant_for_nfkc_expansions() {
        for mode in [
            Mode::NfkcInvisible,
            Mode::NfkcDefaultIgnorable,
            Mode::NfkcRenderless,
        ] {
            for c in char::MIN..=char::MAX {
                let text = c.to_string();
                let folded = fold_options(
                    &text,
                    FoldMode::Base(mode),
                    FoldOptions::new().with_collapse_whitespace(true),
                );
                if let (Some(origins), Some(ends)) = (&folded.origins, &folded.origin_ends) {
                    assert!(
                        origins
                            .iter()
                            .zip(ends)
                            .any(|(&origin, &end)| end > origin + 1),
                        "{mode:?} {c:?} allocated an origin_ends map that adds no range information"
                    );
                }
            }
        }
    }

    #[test]
    fn origin_ends_is_omitted_without_offsets() {
        let folded = fold_options(
            "a  b",
            FoldMode::Base(Mode::Strip(StripMode::Minimal)),
            FoldOptions::new()
                .with_collapse_whitespace(true)
                .with_offsets(false),
        );
        assert_eq!(folded.text, "a b");
        assert_eq!(folded.origins, None);
        assert_eq!(folded.origin_ends, None);
    }

    #[test]
    fn a_dropped_scalar_between_spaces_still_collapses_the_run() {
        // The run is a run of the output: the dropped zero-width space never
        // appeared between the two spaces, so they collapse together and the
        // retained space covers the whole source span.
        let folded = fold_options(
            " \u{200B} ",
            FoldMode::Base(Mode::Strip(StripMode::Minimal)),
            FoldOptions::new().with_collapse_whitespace(true),
        );
        assert_eq!(folded.text, " ");
        assert_eq!(folded.origins.expect("offsets"), vec![0]);
        assert_eq!(folded.origin_ends.expect("a collapsed run"), vec![3]);
    }

    #[test]
    fn max_chars_bounds_the_final_output_not_an_intermediate() {
        let compact = FoldMode::CompactAlnum;
        assert_eq!(
            fold_options("a-b", compact, FoldOptions::new().with_max_chars(Some(2))).text,
            "ab"
        );
        assert_eq!(
            fold_with_options("a-b", compact, &FoldOptions::new().with_max_chars(Some(1)))
                .unwrap_err(),
            FoldOptionsError::Legacy(FoldError::MaxCharsExceeded { max: 1 })
        );
        // Casefold expands: `ß` is two output scalars for the cap's purposes.
        let expanding = FoldMode::Base(Mode::Strip(StripMode::Minimal));
        assert_eq!(
            fold_with_options(
                "\u{DF}",
                expanding,
                &FoldOptions::new()
                    .with_casefold(true)
                    .with_max_chars(Some(1)),
            )
            .unwrap_err(),
            FoldOptionsError::Legacy(FoldError::MaxCharsExceeded { max: 1 })
        );
        assert_eq!(
            fold_options(
                "\u{DF}",
                expanding,
                FoldOptions::new()
                    .with_casefold(true)
                    .with_max_chars(Some(2)),
            )
            .text,
            "ss"
        );
        // Collapsing several inputs to one space also counts the final output.
        let collapsing = FoldOptions::new().with_collapse_whitespace(true);
        assert_eq!(
            fold_options(
                " \t",
                FoldMode::Base(Mode::Strip(StripMode::Minimal)),
                collapsing.with_max_chars(Some(1)),
            )
            .text,
            " "
        );
        assert_eq!(
            fold_with_options(
                " \t",
                FoldMode::Base(Mode::Strip(StripMode::Minimal)),
                &collapsing.with_max_chars(Some(0)),
            )
            .unwrap_err(),
            FoldOptionsError::Legacy(FoldError::MaxCharsExceeded { max: 0 })
        );
    }

    #[test]
    fn an_incompatible_option_is_refused_before_any_text_is_folded() {
        let cases: [(FoldMode, FoldOptions, &str, &str); 4] = [
            (
                FoldMode::CompactAlnum,
                FoldOptions::new().with_fold_fullstop(true),
                "fold_fullstop",
                "compact_alnum",
            ),
            (
                FoldMode::CompactAlnum,
                FoldOptions::new().with_collapse_whitespace(true),
                "collapse_whitespace",
                "compact_alnum",
            ),
            (
                FoldMode::CompactAlnum,
                FoldOptions::new().with_fold_typographic(true),
                "fold_typographic",
                "compact_alnum",
            ),
            (
                FoldMode::Base(Mode::AsciiPrintable),
                FoldOptions::new().with_fold_typographic(true),
                "fold_typographic",
                "ascii_printable",
            ),
        ];
        for (mode, options, option, name) in cases {
            let error = fold_with_options("a", mode, &options).unwrap_err();
            assert_eq!(
                error,
                FoldOptionsError::IncompatibleOption { option, mode: name }
            );
            assert_eq!(
                error.to_string(),
                format!("{option}=true is not supported with mode={name:?}")
            );
        }
    }

    #[test]
    fn the_legacy_fullstop_rule_is_unchanged_for_base_modes() {
        for mode in [
            Mode::Strip(StripMode::Minimal),
            Mode::Strip(StripMode::DefaultIgnorable),
            Mode::Strip(StripMode::Renderless),
            Mode::AsciiPrintable,
        ] {
            assert_eq!(
                fold_with_options(
                    "a",
                    FoldMode::Base(mode),
                    &FoldOptions::new().with_fold_fullstop(true),
                )
                .unwrap_err(),
                FoldOptionsError::Legacy(FoldError::FullstopRequiresNfkc)
            );
        }
    }

    #[test]
    #[cfg(feature = "fold")]
    fn fold_fullstop_defaults_to_the_modes_own_choice() {
        // `Base(NfkcInvisible)` defaults to folding the full stop...
        assert_eq!(
            folded_text(
                "a\u{3002}",
                FoldMode::Base(Mode::NfkcInvisible),
                FoldOptions::new(),
            ),
            "a."
        );
        // ...and explicitly turning it off leaves it alone.
        assert_eq!(
            folded_text(
                "a\u{3002}",
                FoldMode::Base(Mode::NfkcInvisible),
                FoldOptions::new().with_fold_fullstop(false),
            ),
            "a\u{3002}"
        );
    }

    #[test]
    fn every_accepted_fold_mode_name_parses_and_unknowns_refuse() {
        assert_eq!(
            FOLD_MODE_NAMES.len(),
            if cfg!(feature = "fold") { 8 } else { 5 }
        );
        for name in FOLD_MODE_NAMES {
            assert!(
                FoldMode::from_name(name).is_some(),
                "a published name must parse: {name}"
            );
        }
        assert_eq!(
            FoldMode::from_name("compact_alnum"),
            Some(FoldMode::CompactAlnum)
        );
        assert_eq!(FoldMode::from_name("nfkc"), None);
        assert_eq!(FoldMode::from_name(""), None);
    }

    #[test]
    fn compact_alnum_never_emits_a_combining_mark() {
        // The pinned kept set excludes every mark category, including the
        // combining dot after a Turkish I and the `Mn` mark a decomposed
        // sequence carries.
        for text in ["e\u{0301}", "a\u{0345}", "\u{130}", "\u{05B0}"] {
            let folded = fold_options(
                text,
                FoldMode::CompactAlnum,
                FoldOptions::new().with_casefold(true),
            );
            for c in folded.text.chars() {
                assert!(is_alnum(c), "{text:?} emitted {c:?}");
            }
        }
    }

    #[test]
    fn the_alnum_table_is_sorted_disjoint_and_in_bounds() {
        for window in ALNUM_RANGES.windows(2) {
            assert!(
                window[0].1 < window[1].0,
                "unsorted or overlapping: {window:?}"
            );
        }
        let (_, last) = ALNUM_RANGES[ALNUM_RANGES.len() - 1];
        assert!(last <= char::MAX as u32);
    }
}
