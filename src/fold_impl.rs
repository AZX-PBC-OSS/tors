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
//! Seven modes, each a fixed table or transformation, no configuration:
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
//!
//! # Tables
//!
//! The printable-scalar table is generated (`src/fold_table.rs`,
//! `tools/gen_fold_table.py`) from Unicode 16.0.0 general categories;
//! `tests/test_fold.py` differentially pins it against CPython's
//! `str.isprintable()` across BMP and astral samples. The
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
//! the fold is the identity: the folded text is then the input by
//! construction, so folded indices *are* input indices and the O(n) index
//! vector would carry no information.
//!
//! # Expansion bombs
//!
//! NFKC is not length-preserving: `U+FDFA` (ARABIC LIGATURE SALLALLAHOU
//! ALAYHE WASALLAM) expands to 18 scalars, so a modest input of them would
//! expand 18x inside the fold. `max_chars` is the caller's bound on the
//! folded output's length. It is checked before the pure-ASCII fast path
//! returns and inside the per-scalar NFKC expansion loop before each output
//! character is appended, so a bomb aborts at the cap instead of allocating
//! past it. Exceeding the cap is a `FoldError::MaxCharsExceeded`, which the
//! pyo3 layer surfaces as `ValueError`.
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
//! The table-only modes ride on the `redaction` feature (this module's
//! owner): they are pure table lookups with no dependency of their own, which
//! is what lets a lean WASM-safe `redaction,utf16` build ship them without
//! pulling `unicode-normalization`. The NFKC modes need the UCD
//! normalization tables and are therefore behind `fold`, the feature that
//! carries that dependency.

use std::borrow::Cow;

#[cfg(feature = "fold")]
use unicode_normalization::UnicodeNormalization;

use crate::fold_table::PRINTABLE_RANGES;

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

/// The blank-width fillers that are *not* already Default_Ignorable. The
/// remaining four of the pinned filler set — `U+115F`, `U+1160`, `U+3164`,
/// `U+FFA0` (Hangul fillers) — sit inside
/// [`DEFAULT_IGNORABLE_RANGES`] and need no separate entry.
const NON_DI_BLANK_FILLERS: [u32; 4] = [0x2800, 0x16FE4, 0x13441, 0x13442];

/// The combining joiners UCD classifies as marks (printable), not Default
/// Ignorable, that still render nothing on their own.
const NON_DI_JOINERS: [u32; 7] = [0x2D7F, 0x1107F, 0x113D0, 0x11A47, 0x11A99, 0x11F42, 0x1BC9D];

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

/// Whether `c` is one of the eight `minimal`-mode codepoints.
fn is_minimal(c: char) -> bool {
    in_ranges(c as u32, &MINIMAL_RANGES)
}

/// Whether `c` is a Unicode 16.0.0 Default Ignorable Code Point.
fn is_default_ignorable(c: char) -> bool {
    in_ranges(c as u32, &DEFAULT_IGNORABLE_RANGES)
}

/// Whether `c` is a Unicode 16.0.0 printable scalar (the `str.isprintable()`
/// set: no Other or Separator category, ASCII space excepted).
///
/// Crate-visible as the crate's single printability oracle over
/// [`PRINTABLE_RANGES`]: a surface that needs the `str.isprintable()` set
/// shares this table instead of growing a second one.
pub(crate) fn is_printable(c: char) -> bool {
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
    let cp = c as u32;
    !is_printable_with(c, masked)
        || is_default_ignorable(c)
        || NON_DI_BLANK_FILLERS.contains(&cp)
        || NON_DI_JOINERS.contains(&cp)
}

/// Whether `c` is in the `ascii_printable` mode's kept set.
fn is_ascii_printable(c: char) -> bool {
    matches!(c, ' '..='~')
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
    match mode {
        Mode::Strip(strip) => fold_table(
            text,
            mask,
            |c, masked| strip.strips(c, masked),
            max_chars,
            with_offsets,
        ),
        Mode::AsciiPrintable => {
            // A neutralized surrogate is `U+FFFD`, which this mode drops as
            // any other non-ASCII scalar: the mask cannot change the answer.
            fold_table(
                text,
                &[],
                |c, _| !is_ascii_printable(c),
                max_chars,
                with_offsets,
            )
        }
        #[cfg(feature = "fold")]
        Mode::NfkcInvisible => fold_nfkc(
            text,
            NfkcRules::Invisible,
            fold_fullstop,
            max_chars,
            with_offsets,
            // `nfkc_invisible` never reasons from printability, so it never
            // consults the mask (a surrogate is not a minimal scalar).
            &[],
        ),
        #[cfg(feature = "fold")]
        Mode::NfkcDefaultIgnorable => fold_nfkc(
            text,
            NfkcRules::DefaultIgnorable,
            fold_fullstop,
            max_chars,
            with_offsets,
            // `nfkc_default_ignorable` never reasons from printability, so it
            // never consults the mask (a surrogate is not a Default_Ignorable_Code_Point).
            &[],
        ),
        #[cfg(feature = "fold")]
        Mode::NfkcRenderless => fold_nfkc(
            text,
            NfkcRules::Renderless,
            fold_fullstop,
            max_chars,
            with_offsets,
            mask,
        ),
    }
}

/// The table modes' fold: drop every scalar `drops` accepts, mapping each
/// kept output character back to its input index. `drops` takes the mask's
/// answer for the character's index so a [`PrintabilityMask`] can override
/// classification.
fn fold_table<'a>(
    text: &'a str,
    mask: PrintabilityMask<'_>,
    drops: impl Fn(char, bool) -> bool,
    max_chars: Option<usize>,
    with_offsets: bool,
) -> Result<Folded<'a>, FoldError> {
    // The pure-ASCII fast path: no table mode rewrites an ASCII scalar, so
    // pure-ASCII input that drops nothing folds to itself — the input is
    // returned borrowed with no allocation and no offset vector. The cap is
    // checked first, before this early return, per the expansion contract.
    // Its own cursor keeps the classification walk below starting from the
    // first character.
    if text.is_ascii() {
        let mut cursor = MaskCursor::new(mask);
        if !text
            .bytes()
            .enumerate()
            .any(|(index, b)| drops(char::from(b), cursor.masked(index)))
        {
            check_cap(text.len(), max_chars)?;
            return Ok(Folded {
                text: Cow::Borrowed(text),
                origins: None,
                chars: text.len(),
            });
        }
    }
    // Locating the first dropped scalar first keeps the identity case
    // allocation-free for non-ASCII input too: nothing dropped means the
    // fold is the identity, and only the cap has to be measured.
    let mut cursor = MaskCursor::new(mask);
    let Some((first_index, (first, _))) = text
        .char_indices()
        .enumerate()
        .find(|&(index, (_, c))| drops(c, cursor.masked(index)))
    else {
        let chars = text.chars().count();
        check_cap(chars, max_chars)?;
        return Ok(Folded {
            text: Cow::Borrowed(text),
            origins: None,
            chars,
        });
    };
    let prefix = &text[..first];
    let prefix_chars = first_index;
    check_cap(prefix_chars, max_chars)?;
    // Output-sensitive storage keeps a tiny max_chars cap ahead of allocation,
    // including when every input scalar is dropped.
    let mut out = String::new();
    out.push_str(prefix);
    let mut origins = with_offsets.then(|| (0..prefix_chars).collect::<Vec<_>>());
    let mut kept = prefix_chars;
    for (offset, c) in text[first..].chars().enumerate() {
        if drops(c, cursor.masked(prefix_chars + offset)) {
            continue;
        }
        check_cap(kept + 1, max_chars)?;
        out.push(c);
        if let Some(origins) = origins.as_mut() {
            origins.push(prefix_chars + offset);
        }
        kept += 1;
    }
    Ok(Folded {
        text: Cow::Owned(out),
        origins,
        chars: kept,
    })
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
    /// Whether `text` is a pure-ASCII input this rule set folds to itself.
    fn ascii_identity(self, text: &str) -> bool {
        match self {
            // No ASCII scalar is in the `minimal` or `Default_Ignorable_Code_Point`
            // sets, and NFKC is the identity on ASCII.
            NfkcRules::Invisible | NfkcRules::DefaultIgnorable => text.is_ascii(),
            // Every non-printable ASCII scalar is renderless, so only the
            // printable ASCII range folds to itself.
            NfkcRules::Renderless => text.bytes().all(|b| is_ascii_printable(char::from(b))),
        }
    }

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

/// The NFKC fold shared by `nfkc_invisible`, `nfkc_default_ignorable`, and
/// `nfkc_renderless`: drop the rule set's input scalars, normalize each
/// remaining scalar to NFKC, and optionally fold `U+3002` to `.` (plus, for
/// `nfkc_default_ignorable` and `nfkc_renderless`, drop matching expansion
/// products, and for `nfkc_renderless`, fold the Turkish dotted/dotless I to
/// `i`).
///
/// Per-**scalar** normalization is deliberate: it keeps the output character
/// count predictable from the input (no cross-scalar composition can merge
/// characters), which is what makes the offset map and the expansion cap
/// simple to reason about. The cost is that a decomposed sequence is not
/// recomposed across the boundary — these are evasion-resistant foldings, not
/// a Unicode normalization form, and `tors.nfkc` is the surface for the
/// latter.
#[cfg(feature = "fold")]
fn fold_nfkc<'a>(
    text: &'a str,
    rules: NfkcRules,
    fold_fullstop: bool,
    max_chars: Option<usize>,
    with_offsets: bool,
    mask: PrintabilityMask<'_>,
) -> Result<Folded<'a>, FoldError> {
    // Checked first, before the early return: the cap bounds the output even
    // when the fold is the identity.
    if rules.ascii_identity(text) {
        check_cap(text.len(), max_chars)?;
        return Ok(Folded {
            text: Cow::Borrowed(text),
            origins: None,
            chars: text.len(),
        });
    }
    // As in the table fold, reserve by actual output rather than input bytes:
    // an all-invisible input can otherwise retain a large empty map, and even
    // a zero cap would allocate before the first inner-loop check.
    let mut out = String::new();
    let mut origins = with_offsets.then(Vec::new);
    // One reused buffer holds each scalar's expansion (at most 18 scalars in
    // UCD 17.0.0, at `U+FDFA`): no per-character allocation in the loop.
    let mut expansion = String::new();
    let mut cursor = MaskCursor::new(mask);
    // One place enforces the cap and records the origin, so the ASCII fast
    // path and the expansion loop cannot drift apart.
    fn push_scalar(
        out: &mut String,
        origins: &mut Option<Vec<usize>>,
        folded: char,
        index: usize,
        chars: &mut usize,
        max_chars: Option<usize>,
    ) -> Result<(), FoldError> {
        // The cap is enforced before the output grows past it: an 18x NFKC
        // bomb aborts at `max_chars` instead of allocating its whole
        // expansion.
        check_cap(*chars + 1, max_chars)?;
        out.push(folded);
        if let Some(origins) = origins.as_mut() {
            origins.push(index);
        }
        *chars += 1;
        Ok(())
    }
    let mut chars = 0usize;
    for (index, c) in text.chars().enumerate() {
        let masked = cursor.masked(index);
        if rules.drops(c, masked) {
            continue;
        }
        if c.is_ascii() {
            // NFKC is the identity on every ASCII scalar, and a scalar that
            // survived `drops` cannot be dropped as its own expansion product
            // (`masked` only adds droppability), so the folded scalar is the
            // character itself. Skipping the normalization iterator keeps a
            // mostly-ASCII log cheap: one `\n` (or any non-ASCII scalar)
            // already defeats the whole-text fast path above, and a
            // per-character `nfkc()` would otherwise dominate the fold.
            push_scalar(&mut out, &mut origins, c, index, &mut chars, max_chars)?;
            continue;
        }
        expansion.clear();
        expansion.extend(std::iter::once(c).nfkc());
        for expanded in expansion.chars() {
            // NFKC may rewrite a scalar into a sequence: drop any expansion
            // product the rule set removes, so a blank cannot leak back in
            // after the input scalar was kept. An expansion product is never a
            // neutralized surrogate position, so it is unmasked.
            if rules.drops_expansion_products() && rules.drops(expanded, false) {
                continue;
            }
            let folded = if fold_fullstop && expanded == IDEOGRAPHIC_FULL_STOP {
                ASCII_FULL_STOP
            } else if rules.folds_turkish_i() && matches!(expanded, '\u{0130}' | '\u{0131}') {
                // CPython `re.IGNORECASE` case-folding outliers NFKC leaves
                // non-ASCII: both Turkish I spellings fold to the ASCII
                // letter, so `admİn` and `admın` both reach the `admin` a
                // detector scans for. Every other letter keeps its case
                // (this is a case-outlier fold, not `str.casefold`).
                'i'
            } else {
                expanded
            };
            push_scalar(&mut out, &mut origins, folded, index, &mut chars, max_chars)?;
        }
    }
    if out == text {
        // A true identity, not a rewrite that happens to compare equal: NFKC
        // expansions are never empty, `out` holds only scalars the rule set
        // keeps, and no expansion can reintroduce a dropped scalar (the
        // renderless and default-ignorable lanes filter expansion products;
        // the invisible lane's NFKC output is pinned to contain no minimal
        // scalar). The full stop and Turkish I rewrites change the text, so
        // equality means neither fired. Hand back the input rather than an
        // equal owned copy: folded indices are then source indices and the
        // offset vector would carry no information.
        return Ok(Folded {
            text: Cow::Borrowed(text),
            origins: None,
            chars,
        });
    }
    Ok(Folded {
        text: Cow::Owned(out),
        origins,
        chars,
    })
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
            // A single `\n` defeats the whole-text ASCII fast path, so this line
            // takes the per-character one: every surviving ASCII scalar must
            // still fold to itself, with exact origins, alongside the NFKC
            // expansion. A multiline log is the common case this path exists
            // for, and a regression here would silently rewrite its bytes.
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
            // `out == text` may discard the origin map only if no scalar
            // dropped before normalization can be reintroduced by another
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
            // Multiline ASCII with spaces, tabs, CR/LF, and C0 controls takes
            // the zero-allocation fast path.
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
            // An ASCII control is renderless, so the fast path is skipped and
            // the control is dropped with exact source offsets.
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
