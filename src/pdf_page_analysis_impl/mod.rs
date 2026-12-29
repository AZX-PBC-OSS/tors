//! Engine-decoupled per-page PDF analysis: word-shape text-quality evidence,
//! the short-text and invisible-text classification overlays, the structural
//! column layout, and the guarded visual reading order its plain text is
//! rendered in.
//!
//! [`crate::pdf_impl`] owns every `pdf_oxide` type; this module sees only plain
//! word strings, the raw ratios the engine's signal pass already computed, and
//! unrotated span geometry, so each rule is unit-testable without a PDF
//! document and stays reusable from any extraction engine. The public types
//! defined here are re-exported through [`crate::pdf_impl`], which is their one
//! public path.
//!
//! [`frames`] owns the one piece of geometry that is not a column rule: turning
//! the engine's raw run boxes into the displayed page and into the upright
//! frame each run reads in. Everything below measures columns in that frame,
//! which is why a page declared `/Rotate 90` and a page of sideways runs are
//! the same problem here.
//!
//! [`tables`] owns the one rule that is about a block rather than the whole
//! page: a page can stack prose and several tables whose column schemas have
//! nothing to do with each other, and a table cell can wrap onto several lines
//! while the values beside it stay on one. The column rules below read a block
//! exactly as they read a page, so a block of prose verifies the same way it
//! always did.

mod frames;
mod tables;

use std::collections::BTreeMap;

#[cfg(test)]
pub(crate) use frames::emitted_box;
pub(crate) use frames::rotate_box_forward;
use frames::{DisplayBox, DisplayFrame, SpanProjection, project_span};
use tables::{BandFlow, detect_band_flow};

use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

/// Word-level ratios the engine's signal pass already computed for the page.
///
/// Carried through untouched: the engine counts these over its own word
/// clustering, which is the same clustering [`TextQualityEvidence::analyze`]
/// reads, so re-deriving them here would only fork the definition.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct UpstreamWordSignals {
    /// Words of two scalars or fewer, over the page's word count.
    pub fragmented_word_ratio: f32,
    /// Adjacent equal word pairs, over the page's word count.
    pub consecutive_repeat_ratio: f32,
}

/// Word-shape evidence for one page: how broken the extracted words look.
///
/// Each ratio is `None` below its own evidence floor. The three word-shape
/// fields are also `None` for scripts whose word shape says nothing about
/// extraction quality (CJK Han/Kana/Hangul, Thai, Lao, Khmer, Myanmar, Tibetan,
/// and any script outside [`is_supported_script_alpha`]'s six); the repeated-word
/// ratio remains script-agnostic.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct TextQualityEvidence {
    /// The page's word count as the engine's own signal pass splits it
    /// (whitespace tokens over the extracted words), the count its
    /// fragmentation ratio is measured over. `None` exactly when the word pass
    /// failed, which also leaves every ratio absent. Distinct from
    /// [`Self::fragmented_word_ratio`], which is absent below the eight-word
    /// floor and therefore cannot stand in for the count.
    pub engine_word_count: Option<usize>,
    /// The engine's fragmented-word ratio, reported only for pages whose
    /// script has meaningful word boundaries.
    pub fragmented_word_ratio: Option<f32>,
    /// The engine's repeated-word ratio, reported for every script: repeated
    /// tokens are evidence of a scrambled reading order whatever the script.
    pub consecutive_repeat_ratio: Option<f32>,
    /// Mean alphabetic-scalar length of the page's eligible words.
    pub mean_word_length: Option<f32>,
    /// Character-weighted share of the page's eligible alphabetic scalars
    /// sitting in words of [`RUN_TOGETHER_MIN_ALPHA_CHARS`] scalars or more.
    pub run_together_ratio: Option<f32>,
}

impl TextQualityEvidence {
    /// Derive the evidence from one page's engine words.
    ///
    /// `word_texts` is the `text` of each word the engine clustered; a word
    /// can still carry whitespace of its own, so it is re-split exactly as the
    /// engine's own signal pass splits the page (join with one space, then
    /// split on whitespace).
    pub(crate) fn analyze(word_texts: &[&str], upstream: UpstreamWordSignals) -> Self {
        let (engine_words, alpha_total, supported_alpha) = count_engine_alpha(word_texts);
        let shape_applicable = alpha_total > 0
            && supported_alpha as f32 / alpha_total as f32 >= SUPPORTED_SCRIPT_MIN_SHARE;
        let enough_words = engine_words >= MIN_ENGINE_WORDS;
        let (mean_word_length, run_together_ratio) = if shape_applicable {
            eligible_word_shape(word_texts)
        } else {
            (None, None)
        };
        Self {
            engine_word_count: Some(engine_words),
            fragmented_word_ratio: (enough_words && shape_applicable)
                .then_some(upstream.fragmented_word_ratio),
            consecutive_repeat_ratio: enough_words.then_some(upstream.consecutive_repeat_ratio),
            mean_word_length,
            run_together_ratio,
        }
    }
}

/// How to treat an invisible (`3 Tr`) text layer painted over an image that
/// covers at least half the page.
///
/// Such a layer is an OCR sidecar: the page is a scan with a searchable text
/// painting on it, and the text is the *output* of an earlier OCR pass rather
/// than a native text layer. Which of the two an operator wants is a product
/// decision, so it is opt-in here and [`UseExisting`](Self::UseExisting) keeps
/// the engine's own verdict.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvisibleTextPolicy {
    /// Keep the engine's verdict unchanged; in particular, do not promote a
    /// `TextLayer` page solely because its text is invisible.
    UseExisting,
    /// Treat an upstream `TextLayer` page whose text is at least half invisible
    /// over an image covering at least half the page as the scan it is, so the
    /// caller re-OCRs it instead of trusting the existing sidecar. Decoded
    /// coverage is checked first, with the page's drawn image boxes as the
    /// fallback whenever that measurement falls short.
    Reocr,
}

/// Per-page classification options that do not change the SemVer-preserving
/// defaults of [`crate::pdf_impl::classify`].
///
/// `#[non_exhaustive]`: build it with [`ClassifyOptions::new`] so a later
/// additive option cannot break callers.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassifyOptions {
    /// How to treat invisible text layers painted over scan-sized images.
    pub invisible_text_policy: InvisibleTextPolicy,
}

impl ClassifyOptions {
    /// Options with the given invisible-text policy and every other option at
    /// its default.
    pub fn new(invisible_text_policy: InvisibleTextPolicy) -> Self {
        Self {
            invisible_text_policy,
        }
    }
}

/// Whether the opt-in re-OCR policy reclassifies this page as a scan: a
/// `TextLayer` page whose text is at least half invisible (`3 Tr`) beneath an
/// image covering at least half the page is an OCR sidecar over a scan, not a
/// native text layer.
pub(crate) fn invisible_text_masks_scanned_page(
    is_text_layer: bool,
    image_area_ratio: f32,
    invisible_text_ratio: f32,
) -> bool {
    is_text_layer
        && image_area_ratio >= MIN_SCAN_IMAGE_AREA_RATIO
        && has_invisible_text_sidecar_ratio(invisible_text_ratio)
}

/// Whether the page's text is hidden far enough to be an OCR sidecar: at least
/// [`INVISIBLE_TEXT_SIDECAR_RATIO`] of it invisible, so the visible text a
/// reader actually sees is not worth extracting on its own. A `NaN` ratio fails
/// the comparison and is never treated as a sidecar.
pub(crate) fn has_invisible_text_sidecar_ratio(invisible_text_ratio: f32) -> bool {
    invisible_text_ratio >= INVISIBLE_TEXT_SIDECAR_RATIO
}

/// Whether a page the engine read as `Empty` is really a scan: no glyphs at
/// all, yet a raster image covers at least
/// [`MIN_EMPTY_RECOVERY_IMAGE_AREA_RATIO`] of the MediaBox.
///
/// The engine's `page_is_empty` signal treats any decoded image coverage below
/// `0.01` as empty, and a codec it cannot decode contributes none at all, so a
/// scanned page whose only raster is JBIG2, JPEG 2000, or a corrupt payload
/// reaches this rule with `is_empty == true` and a drawn-bbox coverage that
/// says otherwise. Both guards below are independent: a page with any glyph is
/// not the silent OCR drop this rule repairs, and a draw too small to matter is
/// a logo or a sticker, not a scan. A `NaN` coverage fails the comparison and
/// never recovers a page.
pub(crate) fn drawn_raster_recovers_empty_page(
    is_empty: bool,
    text_char_count: usize,
    drawn_raster_area_ratio: f32,
) -> bool {
    is_empty
        && text_char_count == 0
        && drawn_raster_area_ratio >= MIN_EMPTY_RECOVERY_IMAGE_AREA_RATIO
}

/// Whether the engine's scan verdict is a false positive: a short page whose
/// only extraction failure is the fragmented-word ratio the engine measures
/// without a word floor.
///
/// The engine counts two-scalar words over the whole page and lets that ratio
/// drive its scan verdict even on a page with fewer words than the ratio needs
/// to mean anything, so one or two short words read as fully fragmented and
/// land in `Scanned` with `glyph_mapping_missing`. Its own quality gate applies
/// the same ratio only from [`MIN_ENGINE_WORDS`] up, so a clean short page
/// passes the gate the scan verdict never consults.
///
/// Each of the seven guards pins an independent reason the scan verdict can
/// still be right: the engine reported `Scanned`/`GlyphMappingMissing`, at
/// least one non-artifact glyph is present, garbled glyphs stay at or below the
/// 0.20 ceiling, no raster image is drawn on the page (`has_raster_image` is
/// false), the raw fragmented-word ratio actually crossed the 0.80 bar, the
/// engine word count sits in `1..MIN_ENGINE_WORDS`, and the engine's own
/// quality gate accepts the words. A `NaN` ratio fails every comparison, so no
/// such page is promoted.
pub(crate) fn ungated_fragmentation_falsely_scanned(
    is_scanned_glyph_mapping_missing: bool,
    text_char_count: usize,
    garbled_ratio: f32,
    has_raster_image: bool,
    raw_fragmented_word_ratio: f32,
    engine_word_count: Option<usize>,
    upstream_quality_gate_clean: bool,
) -> bool {
    is_scanned_glyph_mapping_missing
        && text_char_count > 0
        && garbled_ratio <= MAX_CLEAN_GARBLED_RATIO
        && !has_raster_image
        && raw_fragmented_word_ratio > MAX_CLEAN_FRAGMENTED_RATIO
        && matches!(engine_word_count, Some(1..MIN_ENGINE_WORDS))
        && upstream_quality_gate_clean
}

// --- column layout -------------------------------------------------------

/// One page's structural column evidence, in the page's declared render space:
/// how many text flows the page presents, and the geometry that says so.
///
/// `gutter` is always a render-space x-corridor, never an axis of some rotated
/// reading frame: text whose reading frame is a quarter turn (`90`/`270`) from
/// the display reads as one flow (`column_count == 1`, `gutter = None`), and
/// sideways two-column prose declines rather than publishing a corridor along
/// the wrong axis, while a `/Rotate 90|270` page whose content is turned to
/// match reads upright in display space and supports two columns with a
/// render-space x gutter.
///
/// `None` rather than a guessed `column_count == 1` whenever the page cannot be
/// reasoned about: a page rotation that is not a quarter turn, a non-furniture
/// run at a non-cardinal content angle, a mirrored or vertically written
/// non-furniture run, non-finite or degenerate geometry, a page below the
/// evidence floor, more than one substantial orientation frame, overlapping
/// orientation frames, a candidate gutter whose two-column evidence does not
/// hold and which is not a confirmed single-column rail or marker column, a
/// dense multi-column prose grid, a table wider than sixteen columns, an
/// ambiguous wrapped alignment, or a multi-column block that no table rule
/// verifies (see `analyze_page_spans`'s rule set).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ColumnLayout {
    /// The number of text flows: `1` or `2` in this version.
    pub column_count: usize,
    /// The gutter corridor `(x0, x1)` in render-space points: `Some` exactly
    /// when `column_count == 2`.
    pub gutter: Option<(f32, f32)>,
    /// The emitted visual lines of a single-column page (including any
    /// full-width heading or banner lines, rebuilt table record lines, and the
    /// lines of any minor orientation frame), or the render-left lines of a
    /// two-column page.
    pub left_line_count: usize,
    /// `0` on a single-column page, or the render-right rows of a two-column
    /// page. On a half-turned page the reading-left column is the render-right
    /// one, so the two counts are swapped while the reading order still emits
    /// the reading-left column first.
    pub right_line_count: usize,
    /// How far the two columns' vertical extents overlap, clamped to
    /// `[0.0, 1.0]`: `Some` exactly when `column_count == 2`.
    pub vertical_overlap_ratio: Option<f32>,
    /// The share of the page's alphabetic scalars outside the two body flows,
    /// including crossing rows, table bands, and minor orientation frames,
    /// `[0.0, 1.0]`: `Some` exactly when `column_count == 2`.
    pub crossing_ratio: Option<f32>,
}

/// One page's structural reading order: the column verdict together with the
/// permutation that renders the page's spans in it.
///
/// Built together so that "a layout without an order" cannot be represented.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PageAnalysis {
    /// The verified column layout.
    pub columns: ColumnLayout,
    /// A full permutation of `0..span_count` in visual reading order.
    pub visual_order: Vec<usize>,
}

/// One page's detection: the column verdict, and the visual lines its reading
/// order is made of.
///
/// The lines are the single source of truth for the order — [`PageAnalysis`]'s
/// permutation is their members flattened, and the visual text renderer joins
/// the same lines with the same separator rule — so the order a caller indexes
/// and the text a caller reads can never describe different pages.
struct PageDetection {
    /// The verified column layout.
    columns: ColumnLayout,
    /// The page's modal body font size, the reference every paragraph rule
    /// that speaks of a multiple of the body size is measured against.
    body_font_size: f32,
    /// The page's visual lines in emission order, with block boundaries marked;
    /// the spans no line carries tail them in engine order.
    lines: Vec<VisualLine>,
    /// Every span's box in its own upright reading frame, by original span
    /// index: the frame every renderer reads separators and extents in, which
    /// is the page's own render space only when the text there is upright.
    local_boxes: Vec<(f32, f32, f32, f32)>,
}

impl PageDetection {
    /// The page's spans in visual reading order.
    fn visual_order(&self) -> Vec<usize> {
        self.lines
            .iter()
            .flat_map(|line| line.members.iter().copied())
            .collect()
    }
}

/// The text flow one visual line belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LineFlow {
    /// A single-column body (`0`), or a two-column page's left (`1`) or right
    /// (`2`) body flow.
    Body(u8),
    /// A full-width band between body flows. The heading rule applies, but the
    /// line has no column margins, indents, or list rules of its own.
    Crossing,
    /// A line of a reconstructed table record: soft wraps inside the record,
    /// and no prose heading, margin, indent, or list rules at all.
    Table,
    /// Rows of a minor orientation frame: no paragraph rules apply.
    Minor,
    /// Page furniture, off-page ink, or an unattached separator after the
    /// reading order: no paragraph rules apply.
    Tail,
}

/// One line of a page's visual reading order: the spans a reader takes in as one
/// line, left to right.
struct VisualLine {
    /// Member span indices, X-ordered.
    members: Vec<usize>,
    /// Whether a block break (`\n\n`) precedes this line; the rest are soft
    /// wraps (`\n`) of the line above.
    opens_block: bool,
    /// The flow whose geometry and paragraph rules govern this line.
    flow: LineFlow,
    /// The line's inked extent in its own reading frame, clipped to that frame.
    /// `left > right` when the line carries no ink.
    left: f32,
    right: f32,
    /// The largest font size among the line's inked runs, `0.0` for no ink.
    font_size: f32,
    /// Whether every inked run on the line is bold.
    bold: bool,
    /// The widest gap between two adjacent inked runs on the line. A wide gap
    /// is a right-aligned rail beside the line's text, not part of it.
    rail_gap: f32,
}

impl VisualLine {
    /// One line before its geometry is measured from the placed spans.
    fn unmeasured(members: Vec<usize>, opens_block: bool, flow: LineFlow) -> Self {
        Self {
            members,
            opens_block,
            flow,
            left: f32::INFINITY,
            right: f32::NEG_INFINITY,
            font_size: 0.0,
            bold: false,
            rail_gap: 0.0,
        }
    }

    /// Whether the line carries any ink, so its extent and style are evidence.
    fn carries_ink(&self) -> bool {
        self.font_size > 0.0
    }

    /// The body column, or `None` for a line outside the body columns (a
    /// crossing band, a minor orientation frame) or trailing furniture.
    fn column(&self) -> Option<u8> {
        match self.flow {
            LineFlow::Body(column) => Some(column),
            LineFlow::Crossing | LineFlow::Table | LineFlow::Minor | LineFlow::Tail => None,
        }
    }
}

/// One text span as the engine's visible-box normalization hands it to the
/// column detector and the visual text renderer.
///
/// No engine type crosses this seam: the caller translates its spans into
/// visible-box space without rotating them, and the detector never learns which
/// extraction engine produced them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SpanInput<'a> {
    /// The run's text, verbatim.
    pub text: &'a str,
    /// The run's font name/family.
    pub font_name: &'a str,
    /// The run's box as the engine reports it, translated into visible-box
    /// space but **not** rotated: `(x, y, L, H)` y-up, `L` the advance along
    /// the run's writing axis, `H` the run's font size, and the box's bottom
    /// edge on the glyph baseline. Where the ink physically sits follows from
    /// this box and [`Self::rotation_degrees`]; the page's own rotation then
    /// says how it reads.
    pub bbox: (f32, f32, f32, f32),
    /// The run's font size in points.
    pub font_size: f32,
    /// Whether the run is set in a bold face.
    pub is_bold: bool,
    /// Whether the run is set in an italic face.
    pub is_italic: bool,
    /// The run's own content rotation in degrees (`0.0` for upright text).
    pub rotation_degrees: f32,
    /// Whether the run is mirrored: its glyph-up axis is the writing axis
    /// reflected rather than rotated, so it has no upright reading frame.
    pub is_mirrored: bool,
    /// Page furniture rather than body flow. The caller has already kept the
    /// engine's ambiguous pagination guesses in the body, so this normalized
    /// flag is not the engine's raw artifact stamp.
    pub is_furniture: bool,
    /// The run's writing mode: `1` is vertical writing (tategaki).
    pub wmode: u8,
}

/// The page frame the visible-relative, unrotated spans were normalized into.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PdfPageFrame {
    /// The page's unrotated visible extent `(width, height)` in points, with
    /// the visible origin already translated to `(0.0, 0.0)` on every span.
    pub visible: (f32, f32),
    /// The page's engine-normalized `/Rotate`, in degrees.
    pub rotation: i32,
}

/// Detect the page's column layout and visual reading order from its spans.
///
/// Deterministic and `O(S log S)` in the span count: the spans are projected
/// once, sorted once by baseline within each orientation frame, each row
/// left-to-right once, and the corridor sweep is one sort over the row
/// segments. Ties break on geometry and then on the spans' engine order, so
/// the answer is a pure function of the input.
///
/// The content area every threshold is measured against is the page's visible
/// box in the reading frame the text is drawn in: the page frame is the stable
/// source of truth for where a gutter can sit, where a banner is wide, and
/// where the evidence floor applies, and a quarter-turned page measures the
/// same box it would upright. The span extent only bounds the corridor search,
/// so an empty margin can never masquerade as a gutter.
///
/// Returns `None` — never a guessed single column — for a page the detector
/// cannot reason about: a page rotation that is not a quarter turn, a
/// non-furniture run at a non-cardinal content angle, a mirrored or vertically
/// written non-furniture run, non-finite or degenerate geometry, fewer than
/// [`MIN_ELIGIBLE_SPANS`] body spans, fewer than [`MIN_VISUAL_ROWS`] visual
/// rows, a page narrower than [`MIN_CONTENT_WIDTH_PT`], more than one
/// substantial orientation frame, orientation frames overlapping in both axes,
/// a sideways two-column flow, one corridor whose two-column evidence fails and
/// which is not a confirmed single-column rail or marker column, an ambiguous
/// wrapped table alignment, or a multi-column block that no table rule verifies.
///
/// A page that stacks several blocks of differing column schemas is read band by
/// band: each band is verified by these same rules, a table's wrapped cells are
/// rebuilt into whole records, and prose the band rules cannot judge is left to
/// the whole-page rules, which answer for it exactly as they did before bands
/// existed. A page carrying a table-shaped block that no rule verifies, or a
/// table beside text whose place among the bands is unknown, declines.
pub(crate) fn analyze_page_spans(
    frame: &PdfPageFrame,
    spans: &[SpanInput<'_>],
) -> Option<PageAnalysis> {
    let detection = detect_page(frame, spans)?;
    Some(PageAnalysis {
        columns: detection.columns,
        visual_order: detection.visual_order(),
    })
}

/// The column verdict alone, for callers that discard the reading order.
///
/// Runs the same detection as [`analyze_page_spans`], with the same `None`
/// cases, but does not flatten the visual lines into the `visual_order`
/// permutation the caller would immediately drop.
pub(crate) fn analyze_page_columns(
    frame: &PdfPageFrame,
    spans: &[SpanInput<'_>],
) -> Option<ColumnLayout> {
    detect_page(frame, spans).map(|detection| detection.columns)
}

/// Render the page's plain text in guarded visual reading order, or `None` when
/// the page has no layout the detector can reason about — the caller then falls
/// back to the engine's own text assembly, which is exactly `Raw` mode's answer.
///
/// The text follows the detection's lines: soft wraps are `\n`, block breaks
/// (column, table-record, and orientation-frame boundaries, and vertical gaps
/// wider than the column's own pitch) are `\n\n`, and there is no leading or
/// trailing blank line. Every span carrying word characters is emitted exactly
/// once, so a caller loses no word to the reordering. Classified artifacts and
/// wholly off-page ink keep the words they carry and read last, in engine order;
/// a whitespace-only run joins the line it sits on as the producer's separator,
/// and one that sits on no line tails the page the same way.
///
/// The separator between two runs on one line is the producer's own where it
/// placed whitespace or a word-sized gap, the geometric kern position inside a
/// word where the gap is tight, and a space where the geometry is ambiguous.
/// See [`join_line`] for the rule.
pub(crate) fn render_visual_page_text(
    frame: &PdfPageFrame,
    spans: &[SpanInput<'_>],
) -> Option<String> {
    let detection = detect_page(frame, spans)?;
    let texts = line_texts(&detection.lines, spans, &detection.local_boxes);
    Some(render_lines(&texts, |index| {
        detection.lines[index].opens_block
    }))
}

/// Render the page's plain text with canonical paragraph restoration, or `None`
/// when the page has no layout the detector can reason about (the caller then
/// falls back to [`render_visual_page_text`]'s own fallback, the engine's
/// assembly).
///
/// The text is the visual-mode rendering plus the paragraph breaks the page's
/// own line geometry supports: a heading block and a list item each open a
/// block, a line indented from the body margin opens a paragraph, a short line
/// that leaves room for the next line's first word ends one, and a dedent closes
/// a list. Every break is still a separation between two lines of the same
/// text: the spans are emitted once, in the same order, by the same join rule
/// as visual mode.
pub(crate) fn render_paragraph_page_text(
    frame: &PdfPageFrame,
    spans: &[SpanInput<'_>],
) -> Option<String> {
    let mut detection = detect_page(frame, spans)?;
    measure_lines(&mut detection.lines, spans, &detection.local_boxes);
    let texts = line_texts(&detection.lines, spans, &detection.local_boxes);
    let block_starts = paragraph_block_starts(&detection.lines, &texts, detection.body_font_size);
    Some(render_lines(&texts, |index| block_starts[index]))
}

/// The detection [`analyze_page_spans`] and every renderer share: one column
/// verdict and one set of visual lines, the same `None` cases as
/// [`analyze_page_spans`] documents.
fn detect_page(frame: &PdfPageFrame, spans: &[SpanInput<'_>]) -> Option<PageDetection> {
    let detection = detect_page_geometry(frame, spans)?;
    debug_assert_full_permutation(&detection.lines, spans.len());
    Some(detection)
}

/// The detection itself: project every span into its own upright reading frame,
/// read the page's columns in the frame that carries its text, and emit the
/// minor frames around it.
fn detect_page_geometry(frame: &PdfPageFrame, spans: &[SpanInput<'_>]) -> Option<PageDetection> {
    let display = DisplayFrame::new(frame.visible, frame.rotation)?;
    let mut projections = Vec::with_capacity(spans.len());
    for span in spans {
        projections.push(project_span(&display, span)?);
    }

    // Eligible runs grouped by the quarter turn that makes them read upright, in
    // engine order. A `BTreeMap` keeps the at-most-four frames in ascending
    // angle order, so every later decision is a pure function of the input.
    let mut members: BTreeMap<i32, Vec<usize>> = BTreeMap::new();
    for (index, span) in spans.iter().enumerate() {
        let projection = &projections[index];
        if span.text.is_empty() {
            continue;
        }
        // Ink wholly off the page says nothing about this page's columns.
        if !projection.is_on_page() {
            continue;
        }
        if !has_ink(span.text) {
            // A whitespace-only run is the separator the producer drew between
            // the words beside it: it carries no column evidence and forms no
            // row of its own, but it joins the row it sits on so visual order
            // keeps its space. Page furniture separates nothing.
            if span.is_furniture {
                continue;
            }
            members
                .entry(projection.display_rotation)
                .or_default()
                .push(index);
            continue;
        }
        // Classified artifacts are page furniture: they neither form body rows
        // nor widen the content, and they stay out of the permutation's head.
        if span.is_furniture {
            continue;
        }
        members
            .entry(projection.display_rotation)
            .or_default()
            .push(index);
    }

    // The spans a line carries: every inked body span, plus the separator runs
    // that found the row they belong to. A span no line carries tails the page.
    let mut in_a_line = vec![false; spans.len()];
    let mut orientation: Vec<OrientationFrame> = Vec::new();
    for (display_rotation, indices) in members {
        let Some(mut frame) =
            build_orientation_frame(display_rotation, &indices, &display, spans, &projections)
        else {
            // A frame holding no ink carries no reading order of its own: its
            // separator runs tail the page instead.
            continue;
        };
        for &index in &indices {
            if has_ink(spans[index].text) {
                in_a_line[index] = true;
            }
        }
        attach_separators(
            &mut frame.rows,
            &frame.placed,
            frame.row_tolerance,
            &mut in_a_line,
        );
        orientation.push(frame);
    }

    // Exactly one frame carries the page's text. Two substantial frames would
    // mean two pages' worth of body copy on one page, and no frame at all means
    // there is nothing to read a column verdict from.
    let substantial: Vec<usize> = orientation
        .iter()
        .enumerate()
        .filter(|(_, frame)| frame.is_substantial())
        .map(|(index, _)| index)
        .collect();
    let [primary] = substantial[..] else {
        return None;
    };
    let primary = orientation.remove(primary);

    // The page's body size is alphabetic evidence: a page of digits alone has
    // no body to speak of.
    let body_font_size = primary.modal_font_size?;
    if primary.local.0 < MIN_CONTENT_WIDTH_PT {
        return None;
    }

    let minor_alpha: usize = orientation
        .iter()
        .flat_map(|frame| frame.placed.iter())
        .map(|span| span.alpha_chars)
        .sum();
    let minor_rows: usize = orientation.iter().map(|frame| frame.rows.len()).sum();
    let flow = detect_primary_flow(&primary, spans, body_font_size, minor_alpha)?;
    let mut columns = render_space_columns(
        flow.columns,
        primary.display_rotation,
        display.display_extent().0,
    )?;

    // Every minor frame has to be clear of the primary and of every other minor
    // frame on at least one axis. A rotated table header or a chart label sits
    // inside the body's frame, so which of the two the page reads first would be
    // a guess the detector refuses to make.
    let frames: Vec<&OrientationFrame> = std::iter::once(&primary)
        .chain(orientation.iter())
        .collect();
    for (position, frame) in frames.iter().enumerate() {
        for other in &frames[position + 1..] {
            if !frame.display_extent.is_disjoint(other.display_extent) {
                return None;
            }
        }
    }

    // Deterministic emission: the frames strictly above the body read first,
    // then the body, then a sideways margin rail or a folio below it. Within a
    // group the topmost frame reads first, then the leftmost, then the smaller
    // angle, then the earliest span.
    let (mut above, mut rest): (Vec<&OrientationFrame>, Vec<&OrientationFrame>) = orientation
        .iter()
        .partition(|frame| frame.display_extent.is_above(primary.display_extent));
    above.sort_unstable_by(|a, b| emission_order(a, b));
    rest.sort_unstable_by(|a, b| emission_order(a, b));

    let mut lines = Vec::with_capacity(flow.lines.len() + minor_rows + spans.len());
    for frame in above {
        append_frame_flow(&mut lines, frame);
    }
    lines.extend(flow.lines);
    for frame in rest {
        append_frame_flow(&mut lines, frame);
    }
    if columns.column_count == 1 {
        columns.left_line_count = lines.len();
    }
    append_leftovers(&mut lines, leftover_indices(&in_a_line));

    Some(PageDetection {
        columns,
        body_font_size,
        lines,
        local_boxes: projections
            .iter()
            .map(|projection| projection.local)
            .collect(),
    })
}

/// One orientation frame's runs: every span whose content rotation resolves to
/// the same upright reading frame, with the visual rows they form there.
struct OrientationFrame {
    /// The quarter turn that took display space into this frame.
    display_rotation: i32,
    /// The frame's upright extent `(width, height)`: the content area its own
    /// thresholds are measured against.
    local: (f32, f32),
    /// Where the frame's ink physically sits on the displayed page.
    display_extent: DisplayBox,
    /// The frame's modal alphabetic font size, the size a column verdict is
    /// measured against. `None` for a frame of digits and punctuation alone.
    modal_font_size: Option<f32>,
    /// The size the frame's rows are grouped and spaced against: the modal size,
    /// or the median inked size when no run carries a letter (a page number, a
    /// Bates stamp).
    row_font_size: f32,
    /// The baseline tolerance a row spans.
    row_tolerance: f32,
    /// The frame's runs in engine order, as the detector sees them.
    placed: Vec<PlacedSpan>,
    /// The frame's visual rows, top to bottom.
    rows: Vec<Row>,
    /// The lowest span index the frame's ink occupies, the last tie-break in
    /// emission order.
    first_span: usize,
    /// How many inked runs the frame holds.
    ink_spans: usize,
}

impl OrientationFrame {
    /// Whether the frame clears the evidence floors that make a column verdict
    /// about this page rather than about its furniture.
    fn is_substantial(&self) -> bool {
        self.ink_spans >= MIN_ELIGIBLE_SPANS && self.rows.len() >= MIN_VISUAL_ROWS
    }
}

/// Measure one orientation frame's runs in its own upright frame, or `None`
/// when it holds no ink.
fn build_orientation_frame(
    display_rotation: i32,
    members: &[usize],
    display: &DisplayFrame,
    spans: &[SpanInput<'_>],
    projections: &[SpanProjection],
) -> Option<OrientationFrame> {
    let ink: Vec<usize> = members
        .iter()
        .copied()
        .filter(|&index| has_ink(spans[index].text))
        .collect();
    // The frame's runs are in engine order, so its first inked span is also its
    // lowest index: the last tie-break in emission order. A frame with no ink at
    // all carries no reading order of its own.
    let (&first_span, rest) = ink.split_first()?;
    let local = display.local_extent(display_rotation);
    let banner_width = BANNER_WIDTH_SHARE * local.0;
    let placed: Vec<PlacedSpan> = members
        .iter()
        .map(|&index| placed_span(index, &spans[index], &projections[index]))
        .collect();
    let modal_font_size = modal_font_size(&placed);
    let row_font_size = modal_font_size.unwrap_or_else(|| median_font_size(&placed));
    let row_tolerance =
        (ROW_TOLERANCE_FACTOR * row_font_size).clamp(ROW_TOLERANCE_MIN_PT, ROW_TOLERANCE_MAX_PT);
    let rows: Vec<Row> = visual_rows(&placed, row_tolerance)
        .into_iter()
        .map(|(anchor, group)| Row {
            baseline: anchor,
            segments: row_segments(&group, &placed, banner_width),
        })
        .collect();
    let display_extent = rest
        .iter()
        .fold(projections[first_span].display, |extent, &index| {
            extent.union(projections[index].display)
        });
    Some(OrientationFrame {
        display_rotation,
        local,
        display_extent,
        modal_font_size,
        row_font_size,
        row_tolerance,
        placed,
        rows,
        first_span,
        ink_spans: ink.len(),
    })
}

/// The order two disjoint frames read in: the topmost first, then the leftmost,
/// then the smaller quarter turn, then the earliest span.
fn emission_order(a: &OrientationFrame, b: &OrientationFrame) -> std::cmp::Ordering {
    b.display_extent
        .y1
        .total_cmp(&a.display_extent.y1)
        .then_with(|| a.display_extent.x0.total_cmp(&b.display_extent.x0))
        .then_with(|| a.display_rotation.cmp(&b.display_rotation))
        .then_with(|| a.first_span.cmp(&b.first_span))
}

/// Append one minor orientation frame's rows as its own single-column flow. Its
/// lines carry [`LineFlow::Minor`]: they widen no column and take no prose
/// heading, margin, indent, or list rules.
fn append_frame_flow(lines: &mut Vec<VisualLine>, frame: &OrientationFrame) {
    let flow: Vec<(f32, Vec<usize>)> = frame
        .rows
        .iter()
        .map(|row| (row.baseline, row_members(row, &frame.placed)))
        .collect();
    append_flow(lines, flow, frame.row_font_size, LineFlow::Minor);
}

/// The verdict and reading order of the page's primary orientation frame: the
/// one frame that carries the page's text, measured in its own upright frame.
struct PrimaryFlow {
    columns: ColumnLayout,
    lines: Vec<VisualLine>,
}

/// Run the column rules over the frame the page's text lives in.
///
/// The frame's rows are decomposed into vertical bands first, so a top
/// two-column block cannot swallow a table stacked below it. A page with no
/// table and no table-shaped block that failed to verify falls through to the
/// whole-page rules below, which then answer exactly as they did before band
/// decomposition existed.
fn detect_primary_flow(
    frame: &OrientationFrame,
    spans: &[SpanInput<'_>],
    body_font_size: f32,
    minor_alpha: usize,
) -> Option<PrimaryFlow> {
    match detect_band_flow(frame, spans, body_font_size, minor_alpha) {
        BandFlow::Bands(flow) => return Some(flow),
        BandFlow::Decline => return None,
        BandFlow::WholePage => {}
    }
    // The reading frame's own visible box: for upright text it is the page's
    // visible box verbatim, and for a turned frame it is that box seen through
    // the turn, which is what every threshold below is measured against.
    let visible = (0.0, 0.0, frame.local.0, frame.local.1);
    let content_width = frame.local.0;
    let banner_width = BANNER_WIDTH_SHARE * content_width;
    let rows = &frame.rows;
    let placed = &frame.placed;
    // Sweep merged narrow segments first; if none reveals a corridor, also
    // check unmerged raw spans so a two-column gutter below the intra-row merge
    // cap declines to raw instead of publishing a false single column.
    let scan = match narrow_extent(rows) {
        Some(sweep) => corridor_candidates(rows, sweep, visible, content_width),
        None => CorridorScan::None,
    };
    match scan {
        CorridorScan::None => {
            if has_fused_column_corridor(rows, placed, visible, content_width, banner_width) {
                return None;
            }
            Some(single_column(rows, placed, body_font_size))
        }
        CorridorScan::One(gutter) => candidate_analysis(
            rows,
            placed,
            gutter,
            frame.row_tolerance,
            body_font_size,
            minor_alpha,
        ),
        CorridorScan::NarrowOnly(gutter) => {
            narrow_gutter_analysis(rows, placed, gutter, frame.row_tolerance, body_font_size)
        }
        CorridorScan::Ambiguous => None,
    }
}

/// Map a frame's local column verdict onto the page's declared render space.
///
/// A half turn mirrors the gutter and swaps the render-left/render-right row
/// counts, because the reading-left column is the render-right one there; the
/// reading order still emits the reading-left column first. A quarter turn has
/// no render-X gutter to publish at all, so a sideways two-column flow declines
/// rather than reporting a corridor along the wrong axis.
fn render_space_columns(
    columns: ColumnLayout,
    display_rotation: i32,
    display_width: f32,
) -> Option<ColumnLayout> {
    match display_rotation {
        0 => Some(columns),
        180 if columns.column_count == 2 => Some(ColumnLayout {
            gutter: columns
                .gutter
                .map(|(x0, x1)| (display_width - x1, display_width - x0)),
            left_line_count: columns.right_line_count,
            right_line_count: columns.left_line_count,
            ..columns
        }),
        180 => Some(columns),
        _ => (columns.column_count == 1).then_some(columns),
    }
}

/// Assert the permutation every caller indexes by: `analyze_page_spans`
/// publishes it as `visual_order`, and the renderers walk it span by span.
fn debug_assert_full_permutation(lines: &[VisualLine], span_count: usize) {
    #[cfg(debug_assertions)]
    {
        let mut seen = vec![false; span_count];
        for &index in lines.iter().flat_map(|line| line.members.iter()) {
            debug_assert!(index < span_count, "span index {index} out of range");
            debug_assert!(!seen[index], "span index {index} appears twice");
            seen[index] = true;
        }
        debug_assert!(
            seen.iter().all(|&seen| seen),
            "the visual order must visit every span exactly once"
        );
    }
    #[cfg(not(debug_assertions))]
    let _ = (lines, span_count);
}

/// One span as the detector sees it: its x-interval in its own upright reading
/// frame, its vertical extent there, and the text counters the column rules
/// read.
#[derive(Clone, Copy, Debug)]
struct PlacedSpan {
    /// The span's index in the page's span list (its identity in the
    /// permutation).
    index: usize,
    /// The span's x-interval in its reading frame, clipped to that frame.
    x0: f32,
    x1: f32,
    /// The span's baseline and top edge in its reading frame, y-up.
    baseline: f32,
    top: f32,
    /// The span's font size in points.
    font_size: f32,
    /// Alphabetic scalars in the span's text.
    alpha_chars: usize,
    /// Non-whitespace scalars in the span's text.
    chars: usize,
    /// Whitespace-separated words in the span's text.
    words: usize,
    /// Whether the span's text is a standalone bullet or ordered-list marker.
    is_marker: bool,
}

impl PlacedSpan {
    /// Whether the run carries no ink at all: the producer's own whitespace,
    /// separator evidence for the words beside it and never body geometry.
    fn is_separator(&self) -> bool {
        self.chars == 0
    }
}

/// One visual row: spans whose baselines fall within the row tolerance of the
/// row's anchor, in reading order left to right.
struct Row {
    /// The row's anchor baseline: its topmost span's.
    baseline: f32,
    /// The row's merged segments, X-ordered.
    segments: Vec<Segment>,
}

impl Row {
    /// Whether the row carries a crossing (banner) segment: a band that runs
    /// across the gutter and is therefore emitted in place rather than folded
    /// into a column.
    fn is_crossing(&self) -> bool {
        self.segments.iter().any(|segment| segment.is_banner)
    }

    /// The row's alphabetic scalars.
    fn alpha_chars(&self) -> usize {
        self.segments
            .iter()
            .map(|segment| segment.alpha_chars)
            .sum()
    }
}

/// One intra-row segment: adjacent spans whose gap is under the merge limit, so
/// a single logical line the engine split into several runs reads as one.
struct Segment {
    /// Member positions in the page's placed-span list, X-ordered. A separator
    /// run's position may appear among them (see [`attach_separators`]); it
    /// never changes this segment's extent or its text counters.
    members: Vec<usize>,
    x0: f32,
    x1: f32,
    alpha_chars: usize,
    chars: usize,
    words: usize,
    /// Every member is a standalone bullet or ordered-list marker.
    marker_only: bool,
    /// Wider than [`BANNER_WIDTH_SHARE`] of the content area: a title or other
    /// crossing band, excluded from the corridor sweep.
    is_banner: bool,
}

/// One side of a candidate gutter: the rows that side owns and the summary the
/// two-column rules read from them.
///
/// The summary is computed once, when the side is built. Every rule reads
/// several of its fields, two of them medians, and several rules read the same
/// side, so deriving them lazily would sort the same rows again and again for
/// an answer that cannot change.
struct SideEvidence {
    rows: Vec<SideRow>,
    /// The side's alphabetic scalars.
    alpha_chars: usize,
    /// The lower median alphabetic scalars per row (`0` for an empty side).
    median_alpha: usize,
    /// The lower median row width (`0.0` for an empty side).
    median_width: f32,
    /// The side's vertical ink extent `(bottom, top)`; inverted when empty.
    vertical_extent: (f32, f32),
}

/// One row's statistics on one side of the gutter.
struct SideRow {
    baseline: f32,
    alpha_chars: usize,
    chars: usize,
    words: usize,
    width: f32,
    bottom: f32,
    top: f32,
    /// Every segment this row contributes to this side is a standalone marker.
    marker_only: bool,
}

impl SideEvidence {
    /// Summarize one side's rows.
    fn new(rows: Vec<SideRow>) -> Self {
        let alpha_chars = rows.iter().map(|row| row.alpha_chars).sum();
        let median_alpha = median_usize(rows.iter().map(|row| row.alpha_chars).collect());
        let median_width = median_f32(rows.iter().map(|row| row.width).collect());
        let vertical_extent = rows
            .iter()
            .fold((f32::INFINITY, f32::NEG_INFINITY), |(bottom, top), row| {
                (bottom.min(row.bottom), top.max(row.top))
            });
        Self {
            rows,
            alpha_chars,
            median_alpha,
            median_width,
            vertical_extent,
        }
    }

    /// The side's alphabetic scalars.
    fn alpha_chars(&self) -> usize {
        self.alpha_chars
    }

    /// The lower median row width (`0.0` for an empty side).
    fn median_width(&self) -> f32 {
        self.median_width
    }

    /// The side's vertical ink extent `(bottom, top)`; inverted when empty.
    fn vertical_extent(&self) -> (f32, f32) {
        self.vertical_extent
    }

    /// Whether the side alone clears the two-column evidence floor.
    fn clears_side_floor(&self) -> bool {
        self.rows.len() >= MIN_SIDE_ROWS
            && self.alpha_chars >= MIN_SIDE_ALPHA_CHARS
            && self.median_alpha >= MIN_SIDE_MEDIAN_ALPHA_CHARS
            && self.median_width >= MIN_SIDE_MEDIAN_WIDTH_PT
    }
}

/// Which side of the gutter a segment belongs to.
#[derive(Clone, Copy)]
enum Side {
    Left,
    Right,
}

impl Side {
    /// Whether `segment` sits wholly on this side of `centre`.
    fn owns(self, segment: &Segment, centre: f32) -> bool {
        match self {
            Side::Left => segment.x1 <= centre,
            Side::Right => segment.x0 >= centre,
        }
    }

    /// Whether a raw placed `span` sits wholly on this side of `centre`.
    fn owns_span(self, span: &PlacedSpan, centre: f32) -> bool {
        match self {
            Side::Left => span.x1 <= centre,
            Side::Right => span.x0 >= centre,
        }
    }
}

/// Whether a span's text carries any ink at all.
fn has_ink(text: &str) -> bool {
    text.chars().any(|ch| !ch.is_whitespace())
}

/// Place one span in the detector's terms, from the box its own upright reading
/// frame gives it.
fn placed_span(index: usize, span: &SpanInput<'_>, projection: &SpanProjection) -> PlacedSpan {
    let (x, y, width, height) = projection.local;
    PlacedSpan {
        index,
        x0: x,
        x1: x + width,
        baseline: y,
        top: y + height,
        font_size: span.font_size,
        alpha_chars: span.text.chars().filter(|ch| ch.is_alphabetic()).count(),
        chars: span.text.chars().filter(|ch| !ch.is_whitespace()).count(),
        words: span.text.split_whitespace().count(),
        is_marker: is_standalone_marker(span.text),
    }
}

/// The page's body font size: the `0.5 pt` bucket holding the most alphabetic
/// scalars, at the bucket's centre. The smallest bucket wins a tie, so a page
/// with two equally common sizes resolves downward deterministically.
fn modal_font_size(placed: &[PlacedSpan]) -> Option<f32> {
    let mut buckets: BTreeMap<i64, usize> = BTreeMap::new();
    for span in placed {
        if span.alpha_chars == 0 {
            continue;
        }
        let bucket = (span.font_size / FONT_BUCKET_PT).floor() as i64;
        *buckets.entry(bucket).or_default() += span.alpha_chars;
    }
    let mut best: Option<(usize, i64)> = None;
    for (bucket, alpha_chars) in buckets {
        if best.is_none_or(|(best_chars, _)| alpha_chars > best_chars) {
            best = Some((alpha_chars, bucket));
        }
    }
    best.map(|(_, bucket)| (bucket as f32 + 0.5) * FONT_BUCKET_PT)
}

/// The lower median inked font size (`0.0` when there is none), the size a frame
/// of digits alone is grouped and spaced at.
fn median_font_size(placed: &[PlacedSpan]) -> f32 {
    median_f32(
        placed
            .iter()
            .filter(|span| !span.is_separator())
            .map(|span| span.font_size)
            .collect(),
    )
}

/// Group the page's body spans into visual rows, top to bottom, each row
/// carrying its topmost anchor baseline and X-ordered member positions. A
/// separator run forms no row: it joins one later, in [`attach_separators`].
///
/// One baseline sort plus one X sort per row: `O(S log S)` total. A span joins
/// the current row while its baseline is within `tolerance` of the row's
/// anchor, so a chain of slightly drifting baselines cannot crawl a row across
/// the page.
fn visual_rows(placed: &[PlacedSpan], tolerance: f32) -> Vec<(f32, Vec<usize>)> {
    let mut order: Vec<usize> = (0..placed.len())
        .filter(|&position| !placed[position].is_separator())
        .collect();
    order.sort_unstable_by(|&a, &b| {
        let (a, b) = (&placed[a], &placed[b]);
        b.baseline
            .total_cmp(&a.baseline)
            .then_with(|| a.x0.total_cmp(&b.x0))
            .then_with(|| a.index.cmp(&b.index))
    });
    let mut rows: Vec<(f32, Vec<usize>)> = Vec::new();
    for position in order {
        let baseline = placed[position].baseline;
        if rows
            .last()
            .is_none_or(|&(anchor, _)| anchor - baseline > tolerance)
        {
            rows.push((baseline, Vec::new()));
        }
        rows.last_mut()
            .expect("the row was pushed just above")
            .1
            .push(position);
    }
    for (_, row) in &mut rows {
        row.sort_unstable_by(|&a, &b| {
            placed[a]
                .x0
                .total_cmp(&placed[b].x0)
                .then_with(|| placed[a].index.cmp(&placed[b].index))
        });
    }
    rows
}

/// Merge one X-ordered row's spans into segments: adjacent spans join when the
/// gap between them is under both [`MERGE_GAP_PT`] and their pair's
/// font-relative limit, so a title split across runs reads as one crossing band
/// without fusing a narrow two-column gutter.
fn row_segments(members: &[usize], placed: &[PlacedSpan], banner_width: f32) -> Vec<Segment> {
    let mut segments: Vec<Segment> = Vec::new();
    for &member in members {
        let span = &placed[member];
        let merging = segments.last_mut().filter(|segment| {
            let prev_fs = segment
                .members
                .last()
                .map_or(span.font_size, |&last| placed[last].font_size);
            let pair_fs = prev_fs.max(span.font_size);
            let merge_limit = (MERGE_GAP_FACTOR * pair_fs).max(MERGE_GAP_MIN_PT);
            let gap = span.x0 - segment.x1;
            gap < MERGE_GAP_PT && gap <= merge_limit
        });
        match merging {
            Some(segment) => {
                segment.members.push(member);
                segment.x1 = segment.x1.max(span.x1);
                segment.alpha_chars += span.alpha_chars;
                segment.chars += span.chars;
                segment.words += span.words;
                segment.marker_only &= span.is_marker;
            }
            None => segments.push(Segment {
                members: vec![member],
                x0: span.x0,
                x1: span.x1,
                alpha_chars: span.alpha_chars,
                chars: span.chars,
                words: span.words,
                marker_only: span.is_marker,
                is_banner: false,
            }),
        }
    }
    for segment in &mut segments {
        segment.is_banner = segment.x1 - segment.x0 > banner_width;
    }
    segments
}

/// Attach each separator run to the visual row that shares its baseline, in X
/// order among that row's segments, so the renderer sees the producer's space
/// between the words it separates. A run that shares no row's baseline (page
/// furniture, ink outside the text block) joins no line and tails the page in
/// engine order.
///
/// One binary row lookup per run, one sort of each row's separators, then a
/// linear merge through its segments: `O(W log W + S)` overall. A run never
/// touches a segment's extent or counters, so the column rules read exactly the
/// ink they read without it.
fn attach_separators(
    rows: &mut [Row],
    placed: &[PlacedSpan],
    row_tolerance: f32,
    in_a_line: &mut [bool],
) {
    let mut by_row: Vec<Vec<usize>> = (0..rows.len()).map(|_| Vec::new()).collect();
    for (position, span) in placed.iter().enumerate() {
        if !span.is_separator() {
            continue;
        }
        // A row owns the baselines in its own band, `anchor - tolerance` to
        // `anchor`, and consecutive anchors are further apart than the
        // tolerance, so at most one row can own this baseline.
        let Some(index) = rows
            .partition_point(|row| row.baseline >= span.baseline)
            .checked_sub(1)
        else {
            continue;
        };
        if rows[index].baseline - span.baseline > row_tolerance {
            continue;
        }
        by_row[index].push(position);
        in_a_line[span.index] = true;
    }

    for (row, mut separators) in rows.iter_mut().zip(by_row) {
        if separators.is_empty() {
            continue;
        }
        separators.sort_unstable_by(|&a, &b| {
            placed[a]
                .x0
                .total_cmp(&placed[b].x0)
                .then_with(|| placed[a].index.cmp(&placed[b].index))
        });
        let mut separators = separators.into_iter().peekable();
        for index in 0..row.segments.len() {
            // A separator belongs to the last segment starting left of it, or
            // to the first when none does. Equal X keeps body members first,
            // then separators in engine order, matching one-by-one insertion.
            let next_x = row
                .segments
                .get(index + 1)
                .map_or(f32::INFINITY, |segment| segment.x0);
            let segment = &mut row.segments[index];
            let mut members = Vec::with_capacity(segment.members.len());
            for &member in &segment.members {
                while let Some(&position) = separators.peek() {
                    if placed[position].x0 >= placed[member].x0 {
                        break;
                    }
                    members.push(position);
                    separators.next();
                }
                members.push(member);
            }
            while let Some(&position) = separators.peek() {
                if placed[position].x0 >= next_x {
                    break;
                }
                members.push(position);
                separators.next();
            }
            segment.members = members;
        }
    }
}

/// The extent of the page's narrow (non-crossing) segments: the corridor sweep
/// searches only where column runs actually live, so a margin can never read as
/// a gutter. `None` when every segment is a crossing band — a single text flow.
fn narrow_extent(rows: &[Row]) -> Option<(f32, f32)> {
    rows.iter()
        .flat_map(|row| row.segments.iter())
        .filter(|segment| !segment.is_banner)
        .fold(None, |extent: Option<(f32, f32)>, segment| {
            Some(match extent {
                Some((x0, x1)) => (x0.min(segment.x0), x1.max(segment.x1)),
                None => (segment.x0, segment.x1),
            })
        })
}

/// Outcome of sweeping narrow segments for central-band vertical corridors.
enum CorridorScan {
    /// No uncovered gap lies inside the central band: genuine single flow.
    None,
    /// Exactly one central-band corridor, at least [`MIN_CORRIDOR_WIDTH_PT`]
    /// wide: evaluate two-column evidence and fall back to the rail/marker
    /// single-column guard.
    One((f32, f32)),
    /// Exactly one central-band corridor, narrower than
    /// [`MIN_CORRIDOR_WIDTH_PT`]: run only the rail/marker single-column guard
    /// and otherwise decline rather than publishing a false single column.
    NarrowOnly((f32, f32)),
    /// More than one central-band corridor (wide or narrow): ambiguous layout
    /// (grid or 3+ columns), fail closed.
    Ambiguous,
}

/// Uncovered x-gaps across `covered` intervals inside `[sweep.0, sweep.1]`
/// whose centres lie in the central corridor band.
///
/// One sort plus one linear sweep: `O(S log S)`. The sort breaks ties on the
/// right edge too, so the interval order and therefore the gap list is the same
/// on every run of the same input.
fn central_band_corridors(
    mut covered: Vec<(f32, f32)>,
    sweep: (f32, f32),
    visible: (f32, f32, f32, f32),
    content_width: f32,
) -> Vec<(f32, f32)> {
    covered.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));

    let mut corridors = Vec::new();
    let mut cursor = sweep.0;
    for (x0, x1) in covered {
        if x0 > cursor {
            corridors.push((cursor, x0));
        }
        if x1 > cursor {
            cursor = x1;
        }
        if cursor >= sweep.1 {
            break;
        }
    }
    if cursor < sweep.1 {
        corridors.push((cursor, sweep.1));
    }

    let band_lo = visible.0 + CORRIDOR_BAND_LO * content_width;
    let band_hi = visible.0 + CORRIDOR_BAND_HI * content_width;
    corridors.retain(|&(x0, x1)| {
        let centre = (x0 + x1) * 0.5;
        x1 > x0 && centre >= band_lo && centre <= band_hi
    });
    corridors
}

/// The maximal uncovered x-gaps across the page's narrow segments inside the
/// central corridor band.
///
/// One sort of the segment intervals plus one linear merge: `O(S log S)`.
/// Distinguishes genuine zero-corridor pages from sub-floor narrow corridors
/// and multi-corridor grids so a narrow two-column gutter never masquerades as
/// a verified single column.
fn corridor_candidates(
    rows: &[Row],
    sweep: (f32, f32),
    visible: (f32, f32, f32, f32),
    content_width: f32,
) -> CorridorScan {
    let covered: Vec<(f32, f32)> = rows
        .iter()
        .flat_map(|row| row.segments.iter())
        .filter(|segment| !segment.is_banner)
        .map(|segment| (segment.x0.max(sweep.0), segment.x1.min(sweep.1)))
        .filter(|(x0, x1)| x1 > x0)
        .collect();
    let corridors = central_band_corridors(covered, sweep, visible, content_width);
    match corridors.as_slice() {
        [] => CorridorScan::None,
        &[gap] => {
            if gap.1 - gap.0 >= MIN_CORRIDOR_WIDTH_PT {
                CorridorScan::One(gap)
            } else {
                CorridorScan::NarrowOnly(gap)
            }
        }
        _ => CorridorScan::Ambiguous,
    }
}

/// Whether raw unmerged body spans expose a central-band vertical corridor
/// separating two column-sized text bodies that intra-row merging bridged.
///
/// When non-crossing rows exist, crossing (banner) rows are skipped just as in
/// [`corridor_candidates`]. When every merged segment exceeded `banner_width`
/// (for example, two wide columns fused across a sub-merge-cap gutter), raw
/// spans narrower than `banner_width` are swept directly. Requiring both sides
/// to clear [`SideEvidence::clears_side_floor`] preserves single-column pages
/// with aligned short split words, kerned runs, or narrow rails.
fn has_fused_column_corridor(
    rows: &[Row],
    placed: &[PlacedSpan],
    visible: (f32, f32, f32, f32),
    content_width: f32,
    banner_width: f32,
) -> bool {
    let skip_crossing = rows.iter().any(|row| !row.is_crossing());
    let mut extent: Option<(f32, f32)> = None;
    let mut covered: Vec<(f32, f32)> = Vec::new();
    let mut alpha_by_x: Vec<(f32, usize)> = Vec::new();
    let mut total_alpha = 0usize;

    for row in rows {
        if skip_crossing && row.is_crossing() {
            continue;
        }
        for segment in &row.segments {
            for &member in &segment.members {
                let span = &placed[member];
                if span.is_separator() {
                    continue;
                }
                if !skip_crossing && span.x1 - span.x0 > banner_width {
                    continue;
                }
                if span.x1 <= span.x0 {
                    continue;
                }
                extent = Some(match extent {
                    Some((x0, x1)) => (x0.min(span.x0), x1.max(span.x1)),
                    None => (span.x0, span.x1),
                });
                covered.push((span.x0, span.x1));
                if span.alpha_chars > 0 {
                    alpha_by_x.push(((span.x0 + span.x1) * 0.5, span.alpha_chars));
                    total_alpha += span.alpha_chars;
                }
            }
        }
    }

    let Some(sweep) = extent else {
        return false;
    };
    let corridors = central_band_corridors(covered, sweep, visible, content_width);
    let Some(widest) = corridors
        .iter()
        .copied()
        .max_by(|a, b| (a.1 - a.0).total_cmp(&(b.1 - b.0)))
    else {
        return false;
    };

    // Evaluate at most two corridors (widest and alpha-midpoint) so even a
    // multi-corridor grid stays O(S log S).
    let balanced = if corridors.len() > 1 && total_alpha > 0 {
        alpha_by_x.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let half = total_alpha / 2;
        let mut seen = 0usize;
        let mut midpoint_x = (sweep.0 + sweep.1) * 0.5;
        for (x, alpha) in alpha_by_x {
            seen += alpha;
            if seen >= half {
                midpoint_x = x;
                break;
            }
        }
        corridors
            .iter()
            .copied()
            .min_by(|a, b| {
                let da = ((a.0 + a.1) * 0.5 - midpoint_x).abs();
                let db = ((b.0 + b.1) * 0.5 - midpoint_x).abs();
                da.total_cmp(&db)
            })
            .filter(|&gap| gap != widest)
    } else {
        None
    };

    for gap in [Some(widest), balanced].into_iter().flatten() {
        let centre = (gap.0 + gap.1) * 0.5;
        let left = raw_side_evidence(
            rows,
            placed,
            skip_crossing,
            banner_width,
            centre,
            Side::Left,
        );
        let right = raw_side_evidence(
            rows,
            placed,
            skip_crossing,
            banner_width,
            centre,
            Side::Right,
        );
        if left.clears_side_floor() && right.clears_side_floor() {
            return true;
        }
    }
    false
}

/// Collect one side's row statistics over raw unmerged spans on the same rows
/// swept by [`has_fused_column_corridor`].
fn raw_side_evidence(
    rows: &[Row],
    placed: &[PlacedSpan],
    skip_crossing: bool,
    banner_width: f32,
    centre: f32,
    side: Side,
) -> SideEvidence {
    let mut evidence: Vec<SideRow> = Vec::new();
    for row in rows {
        if skip_crossing && row.is_crossing() {
            continue;
        }
        let mut alpha_chars = 0;
        let mut chars = 0;
        let mut words = 0;
        let mut x0 = f32::INFINITY;
        let mut x1 = f32::NEG_INFINITY;
        let mut bottom = f32::INFINITY;
        let mut top = f32::NEG_INFINITY;
        let mut marker_only = true;
        let mut any = false;
        for segment in &row.segments {
            for &member in &segment.members {
                let span = &placed[member];
                if span.is_separator() {
                    continue;
                }
                if !skip_crossing && span.x1 - span.x0 > banner_width {
                    continue;
                }
                if !side.owns_span(span, centre) {
                    continue;
                }
                any = true;
                alpha_chars += span.alpha_chars;
                chars += span.chars;
                words += span.words;
                x0 = x0.min(span.x0);
                x1 = x1.max(span.x1);
                bottom = bottom.min(span.baseline);
                top = top.max(span.top);
                marker_only &= span.is_marker;
            }
        }
        if !any {
            continue;
        }
        evidence.push(SideRow {
            baseline: row.baseline,
            alpha_chars,
            chars,
            words,
            width: x1 - x0,
            bottom,
            top,
            marker_only,
        });
    }
    SideEvidence::new(evidence)
}

/// The column verdict for a single central-band candidate corridor, without
/// materializing visual lines.
enum CandidateVerdict {
    /// Two balanced body flows across `gutter`.
    TwoColumn {
        gutter: (f32, f32),
        left_line_count: usize,
        right_line_count: usize,
        vertical_overlap_ratio: f32,
        crossing_ratio: f32,
    },
    /// A confirmed single-column rail or marker column beside prose.
    SingleColumn,
}

/// Evaluate a single central-band candidate corridor without allocating visual
/// lines, so band verification can defer line construction until the page
/// commits to banded emission.
///
/// `total_alpha` is summed over `rows` (never all of `placed`) plus
/// `minor_alpha`, so whole-page calls sum the whole frame and band calls sum
/// only that band in `O(band_rows)` time.
fn candidate_verdict(
    rows: &[Row],
    placed: &[PlacedSpan],
    gutter: (f32, f32),
    row_tolerance: f32,
    minor_alpha: usize,
) -> Option<CandidateVerdict> {
    let centre = (gutter.0 + gutter.1) * 0.5;
    let left = side_evidence(rows, placed, centre, Side::Left, true);
    let right = side_evidence(rows, placed, centre, Side::Right, true);
    let total_alpha: usize = rows.iter().map(Row::alpha_chars).sum::<usize>() + minor_alpha;
    let crossing_alpha: usize = rows
        .iter()
        .filter(|row| row.is_crossing())
        .map(Row::alpha_chars)
        .sum::<usize>()
        + minor_alpha;
    let crossing_ratio = share(crossing_alpha, total_alpha);

    let two_column = two_column_holds(&left, &right)
        && crossing_ratio <= MAX_CROSSING_RATIO
        && !crossing_rows_mix_body(rows, centre);
    if two_column {
        return Some(CandidateVerdict::TwoColumn {
            gutter,
            left_line_count: left.rows.len(),
            right_line_count: right.rows.len(),
            vertical_overlap_ratio: vertical_overlap(&left, &right),
            crossing_ratio,
        });
    }
    single_column_guard(&left, &right, row_tolerance).then_some(CandidateVerdict::SingleColumn)
}

/// The one-candidate case: accept the two-column verdict when its evidence
/// holds, and otherwise accept only a confirmed single-column rail or marker
/// column beside the prose. Every other shape is `None`, never a blind single
/// column.
///
/// `minor_alpha` is the alphabetic text in the page's other orientation frames.
/// It counts towards the page's crossing share on both sides of the ratio: those
/// frames sit outside the columns, so a page whose body is mostly a sideways
/// stamp is not a two-column page.
fn candidate_analysis(
    rows: &[Row],
    placed: &[PlacedSpan],
    gutter: (f32, f32),
    row_tolerance: f32,
    body_font_size: f32,
    minor_alpha: usize,
) -> Option<PrimaryFlow> {
    match candidate_verdict(rows, placed, gutter, row_tolerance, minor_alpha)? {
        CandidateVerdict::TwoColumn {
            gutter,
            left_line_count,
            right_line_count,
            vertical_overlap_ratio,
            crossing_ratio,
        } => Some(PrimaryFlow {
            columns: ColumnLayout {
                column_count: 2,
                gutter: Some(gutter),
                left_line_count,
                right_line_count,
                vertical_overlap_ratio: Some(vertical_overlap_ratio),
                crossing_ratio: Some(crossing_ratio),
            },
            lines: two_column_lines(rows, placed, gutter, body_font_size),
        }),
        CandidateVerdict::SingleColumn => Some(single_column(rows, placed, body_font_size)),
    }
}

/// Evaluate a sub-floor central-band corridor without allocating visual lines:
/// confirm only a rail or marker column.
fn narrow_gutter_verdict(
    rows: &[Row],
    placed: &[PlacedSpan],
    gutter: (f32, f32),
    row_tolerance: f32,
) -> bool {
    let centre = (gutter.0 + gutter.1) * 0.5;
    let left = side_evidence(rows, placed, centre, Side::Left, true);
    let right = side_evidence(rows, placed, centre, Side::Right, true);
    single_column_guard(&left, &right, row_tolerance)
}

/// Evaluate a two-column band's own corridor without skipping wide prose rows:
/// every segment in the band lies wholly on one side of `gutter`, so a
/// full-measure prose line wider than [`BANNER_WIDTH_SHARE`] is the prose side
/// beside a margin rail rather than a banner crossing the corridor.
fn band_rail_verdict(
    rows: &[Row],
    placed: &[PlacedSpan],
    gutter: (f32, f32),
    row_tolerance: f32,
) -> bool {
    let centre = (gutter.0 + gutter.1) * 0.5;
    let left = side_evidence(rows, placed, centre, Side::Left, false);
    let right = side_evidence(rows, placed, centre, Side::Right, false);
    single_column_guard(&left, &right, row_tolerance)
}

/// A sub-floor central-band corridor: never promote to two columns and never
/// assume a single column; confirm only a rail or marker column, and decline
/// everything else to raw reading order.
fn narrow_gutter_analysis(
    rows: &[Row],
    placed: &[PlacedSpan],
    gutter: (f32, f32),
    row_tolerance: f32,
    body_font_size: f32,
) -> Option<PrimaryFlow> {
    narrow_gutter_verdict(rows, placed, gutter, row_tolerance)
        .then(|| single_column(rows, placed, body_font_size))
}

/// Whether the two sides carry the evidence a two-column page presents: enough
/// rows and text on each side, comparable line/character/width counts, and a
/// vertical overlap that only side-by-side flows produce.
fn two_column_holds(left: &SideEvidence, right: &SideEvidence) -> bool {
    left.clears_side_floor()
        && right.clears_side_floor()
        && balance_usize(left.rows.len(), right.rows.len()) >= MIN_LINE_BALANCE
        && balance_usize(left.alpha_chars(), right.alpha_chars()) >= MIN_CHAR_BALANCE
        && balance_f32(left.median_width(), right.median_width()) >= MIN_WIDTH_BALANCE
        && vertical_overlap(left, right) > MIN_VERTICAL_OVERLAP
}

/// Collect one side's rows and their statistics. When `skip_crossing` is true,
/// crossing rows are skipped because a banner belongs to no column in a
/// central-band two-column sweep.
fn side_evidence(
    rows: &[Row],
    placed: &[PlacedSpan],
    centre: f32,
    side: Side,
    skip_crossing: bool,
) -> SideEvidence {
    let mut evidence: Vec<SideRow> = Vec::new();
    for row in rows {
        if skip_crossing && row.is_crossing() {
            continue;
        }
        let mut alpha_chars = 0;
        let mut chars = 0;
        let mut words = 0;
        let mut x0 = f32::INFINITY;
        let mut x1 = f32::NEG_INFINITY;
        let mut bottom = f32::INFINITY;
        let mut top = f32::NEG_INFINITY;
        let mut marker_only = true;
        let mut any = false;
        for segment in &row.segments {
            if !side.owns(segment, centre) {
                continue;
            }
            any = true;
            alpha_chars += segment.alpha_chars;
            chars += segment.chars;
            words += segment.words;
            x0 = x0.min(segment.x0);
            x1 = x1.max(segment.x1);
            marker_only &= segment.marker_only;
            for &member in &segment.members {
                if placed[member].is_separator() {
                    continue;
                }
                bottom = bottom.min(placed[member].baseline);
                top = top.max(placed[member].top);
            }
        }
        if !any {
            continue;
        }
        evidence.push(SideRow {
            baseline: row.baseline,
            alpha_chars,
            chars,
            words,
            width: x1 - x0,
            bottom,
            top,
            marker_only,
        });
    }
    SideEvidence::new(evidence)
}

/// How far the two sides overlap vertically, as a share of the shorter side's
/// extent, clamped to `[0.0, 1.0]`.
fn vertical_overlap(left: &SideEvidence, right: &SideEvidence) -> f32 {
    let (left_bottom, left_top) = left.vertical_extent();
    let (right_bottom, right_top) = right.vertical_extent();
    let shorter = (left_top - left_bottom).min(right_top - right_bottom);
    if !shorter.is_finite() || shorter <= 0.0 {
        return 0.0;
    }
    ((left_top.min(right_top) - left_bottom.max(right_bottom)) / shorter).clamp(0.0, 1.0)
}

/// The gutter centres at which a crossing row also carries independently
/// body-sized narrow runs on both sides. Such a row mixes a band with column
/// body, so a gutter it crosses cannot be trusted.
///
/// The starts and furthest ends form an interval-stabbing index. Building it
/// once lets stacked bands each test their own gutter without rescanning every
/// row per band.
struct CrossingBodyIndex {
    starts: Vec<f32>,
    furthest_ends: Vec<f32>,
}

impl CrossingBodyIndex {
    fn new(rows: &[Row]) -> Self {
        let mut intervals: Vec<(f32, f32)> = Vec::new();
        for row in rows.iter().filter(|row| row.is_crossing()) {
            let mut segments: Vec<(f32, usize)> = row
                .segments
                .iter()
                .filter(|segment| !segment.is_banner)
                .map(|segment| (segment.x1, segment.alpha_chars))
                .collect();
            segments.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));

            let mut left = 0usize;
            let start = segments.iter().find_map(|&(end, alpha)| {
                left += alpha;
                (left >= MIN_SIDE_MEDIAN_ALPHA_CHARS).then_some(end)
            });
            let mut right = 0usize;
            let end = segments.iter().rev().find_map(|&(end, alpha)| {
                right += alpha;
                (right >= MIN_SIDE_MEDIAN_ALPHA_CHARS).then_some(end)
            });
            if let (Some(start), Some(end)) = (start, end)
                && start < end
            {
                // At `start` the left side reaches the floor; before `end`
                // the right side still reaches it. Between them both hold.
                intervals.push((start, end));
            }
        }
        intervals.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
        let mut starts = Vec::with_capacity(intervals.len());
        let mut furthest_ends = Vec::with_capacity(intervals.len());
        let mut furthest = f32::NEG_INFINITY;
        for (start, end) in intervals {
            starts.push(start);
            furthest = furthest.max(end);
            furthest_ends.push(furthest);
        }
        Self {
            starts,
            furthest_ends,
        }
    }

    /// Whether any crossing row mixes body on both sides of `centre`.
    fn mixes(&self, centre: f32) -> bool {
        let candidates = self.starts.partition_point(|&start| start <= centre);
        candidates > 0 && self.furthest_ends[candidates - 1] > centre
    }
}

/// Whether a crossing row also carries independently body-sized narrow runs on
/// both sides of the gutter centre.
fn crossing_rows_mix_body(rows: &[Row], centre: f32) -> bool {
    CrossingBodyIndex::new(rows).mixes(centre)
}

/// Accept a failed candidate gutter as a single-column page only when the
/// sparse side is a confirmed rail or marker column beside dominating prose.
fn single_column_guard(left: &SideEvidence, right: &SideEvidence, row_tolerance: f32) -> bool {
    let (left_alpha, right_alpha) = (left.alpha_chars(), right.alpha_chars());
    let (prose, prose_alpha, sparse) = if left_alpha >= right_alpha {
        (left, left_alpha, right)
    } else {
        (right, right_alpha, left)
    };
    if prose.rows.len() < MIN_PROSE_ROWS || sparse.rows.is_empty() {
        return false;
    }
    if share(prose_alpha, left_alpha + right_alpha) < MIN_PROSE_ALPHA_SHARE {
        return false;
    }
    sparse_rail_on_prose_baselines(sparse, prose, row_tolerance) || standalone_marker_column(sparse)
}

/// A right-aligned rail: the sparse side's rows are short, few-worded, and
/// share the prose's baselines, so they are dates, page numbers, or values
/// beside their entries rather than a second column of prose.
fn sparse_rail_on_prose_baselines(
    sparse: &SideEvidence,
    prose: &SideEvidence,
    row_tolerance: f32,
) -> bool {
    if median_usize(sparse.rows.iter().map(|row| row.chars).collect()) >= MAX_RAIL_CHARS_PER_ROW {
        return false;
    }
    if sparse
        .rows
        .iter()
        .any(|row| row.words > MAX_RAIL_WORDS_PER_ROW)
    {
        return false;
    }
    // One sort of the prose baselines plus a binary search per sparse row: the
    // alignment check stays `O(rows log rows)` instead of pairing every sparse
    // row with every prose row.
    let mut prose_baselines: Vec<f32> = prose.rows.iter().map(|row| row.baseline).collect();
    prose_baselines.sort_unstable_by(f32::total_cmp);
    let aligned = sparse
        .rows
        .iter()
        .filter(|row| nearest_within(&prose_baselines, row.baseline, row_tolerance))
        .count();
    share(aligned, sparse.rows.len()) >= MIN_RAIL_BASELINE_SHARE
}

/// Whether a sorted baseline list holds a value within `tolerance` of
/// `baseline`.
fn nearest_within(sorted: &[f32], baseline: f32, tolerance: f32) -> bool {
    let above = sorted.partition_point(|&candidate| candidate < baseline);
    [
        above.checked_sub(1).map(|index| sorted[index] - baseline),
        sorted.get(above).map(|&candidate| candidate - baseline),
    ]
    .into_iter()
    .flatten()
    .any(|distance| distance.abs() <= tolerance)
}

/// An indented bullet or number column: the sparse side's rows are standalone
/// markers, whatever their baseline alignment.
fn standalone_marker_column(sparse: &SideEvidence) -> bool {
    let markers = sparse.rows.iter().filter(|row| row.marker_only).count();
    share(markers, sparse.rows.len()) >= MIN_MARKER_ROW_SHARE
}

/// Whether `text` is a standalone bullet or ordered-list marker, with no words
/// of its own.
fn is_standalone_marker(text: &str) -> bool {
    let token = text.trim();
    is_bullet_glyph(token) || is_ordered_marker(token)
}

/// A single bullet glyph: the typographic bullets a PDF draws as text, the
/// Symbol-font private-use bullet, and the ASCII/typographic dashes that stand
/// in for one.
fn is_bullet_glyph(token: &str) -> bool {
    matches!(
        token,
        "•" | "◦" | "▪" | "▫" | "‣" | "⁃" | "\u{F0B7}" | "-" | "*" | "+" | "–" | "—"
    )
}

/// An ordered-list marker: `1.`, `1)`, `(1)`, `a)`, or `(a)`.
fn is_ordered_marker(token: &str) -> bool {
    let core = if let Some(core) = token.strip_prefix('(') {
        let Some(core) = core.strip_suffix(')') else {
            return false;
        };
        core
    } else {
        let Some(core) = token.strip_suffix(')').or_else(|| token.strip_suffix('.')) else {
            return false;
        };
        core
    };
    if core.is_empty() || core.len() > MAX_ORDERED_MARKER_LEN {
        return false;
    }
    core.chars().all(|ch| ch.is_ascii_digit())
        || (core.len() == 1 && core.chars().all(|ch| ch.is_ascii_lowercase()))
}

/// Build visual lines for a single-column flow: rows top to bottom, spans left
/// to right within each row, so a right-aligned date keeps its place beside its
/// entry.
fn single_column_lines(
    rows: &[Row],
    placed: &[PlacedSpan],
    body_font_size: f32,
) -> Vec<VisualLine> {
    let flow: Vec<(f32, Vec<usize>)> = rows
        .iter()
        .map(|row| (row.baseline, row_members(row, placed)))
        .collect();
    let mut lines = Vec::with_capacity(flow.len());
    append_flow(&mut lines, flow, body_font_size, LineFlow::Body(0));
    lines
}

/// The verified single-column analysis: rows top to bottom, spans left to
/// right within each row, so a right-aligned date keeps its place beside its
/// entry.
fn single_column(rows: &[Row], placed: &[PlacedSpan], body_font_size: f32) -> PrimaryFlow {
    let lines = single_column_lines(rows, placed, body_font_size);
    PrimaryFlow {
        columns: ColumnLayout {
            column_count: 1,
            gutter: None,
            left_line_count: lines.len(),
            right_line_count: 0,
            vertical_overlap_ratio: None,
            crossing_ratio: None,
        },
        lines,
    }
}

/// Build visual lines for a two-column flow: each column is read top to bottom,
/// and a crossing band flushes both columns before it appears in place.
fn two_column_lines(
    rows: &[Row],
    placed: &[PlacedSpan],
    gutter: (f32, f32),
    body_font_size: f32,
) -> Vec<VisualLine> {
    let centre = (gutter.0 + gutter.1) * 0.5;
    let mut lines = Vec::with_capacity(rows.len());
    let mut left_flow: Vec<(f32, Vec<usize>)> = Vec::new();
    let mut right_flow: Vec<(f32, Vec<usize>)> = Vec::new();
    let mut crossing_flow: Vec<(f32, Vec<usize>)> = Vec::new();
    for row in rows {
        if row.is_crossing() {
            append_flow(
                &mut lines,
                std::mem::take(&mut left_flow),
                body_font_size,
                LineFlow::Body(1),
            );
            append_flow(
                &mut lines,
                std::mem::take(&mut right_flow),
                body_font_size,
                LineFlow::Body(2),
            );
            crossing_flow.push((row.baseline, row_members(row, placed)));
            continue;
        }
        // Body resumes: a band that wrapped onto several rows reads as one
        // block in place, its rows soft-wrapped rather than split apart.
        append_flow(
            &mut lines,
            std::mem::take(&mut crossing_flow),
            body_font_size,
            LineFlow::Crossing,
        );
        let mut left_members = Vec::new();
        let mut right_members = Vec::new();
        for segment in &row.segments {
            let members = if segment.x1 <= centre {
                &mut left_members
            } else {
                &mut right_members
            };
            members.extend(segment.members.iter().map(|&member| placed[member].index));
        }
        if !left_members.is_empty() {
            left_flow.push((row.baseline, left_members));
        }
        if !right_members.is_empty() {
            right_flow.push((row.baseline, right_members));
        }
    }
    append_flow(
        &mut lines,
        crossing_flow,
        body_font_size,
        LineFlow::Crossing,
    );
    append_flow(&mut lines, left_flow, body_font_size, LineFlow::Body(1));
    append_flow(&mut lines, right_flow, body_font_size, LineFlow::Body(2));
    lines
}

/// One row's span indices in X order.
fn row_members(row: &Row, placed: &[PlacedSpan]) -> Vec<usize> {
    row.segments
        .iter()
        .flat_map(|segment| segment.members.iter())
        .map(|&member| placed[member].index)
        .collect()
}

/// Append one text flow's rows as visual lines: a new flow always opens a block
/// (it follows the page start, a column switch, or a crossing band), and within
/// the flow a gap wider than the column's own pitch opens one.
fn append_flow(
    lines: &mut Vec<VisualLine>,
    flow: Vec<(f32, Vec<usize>)>,
    body_font_size: f32,
    line_flow: LineFlow,
) {
    let column_pitch = median_pitch(&flow, body_font_size);
    let mut previous: Option<f32> = None;
    for (baseline, members) in flow {
        let opens_block = previous.is_none_or(|previous| {
            vertical_gap_breaks(previous, baseline, body_font_size, column_pitch)
        });
        lines.push(VisualLine::unmeasured(members, opens_block, line_flow));
        previous = Some(baseline);
    }
}

/// Append the spans no row carries as their own lines: page furniture, ink
/// outside the page, and a separator run on no row read last, separated from
/// the body and carrying no reading-order claim of their own.
fn append_leftovers(lines: &mut Vec<VisualLine>, leftovers: Vec<usize>) {
    for (position, index) in leftovers.into_iter().enumerate() {
        lines.push(VisualLine::unmeasured(
            vec![index],
            position == 0,
            LineFlow::Tail,
        ));
    }
}

/// The column's own line pitch: the median of its positive adjacent baseline
/// pitches no longer than [`MAX_SOFT_PITCH_FACTOR`] body heights. `None` below
/// [`MIN_PITCH_SAMPLES`] pitches, where one gap cannot tell a median from a
/// block break.
fn median_pitch(flow: &[(f32, Vec<usize>)], body_font_size: f32) -> Option<f32> {
    let max_pitch = MAX_SOFT_PITCH_FACTOR * body_font_size;
    let pitches: Vec<f32> = flow
        .windows(2)
        .map(|pair| pair[0].0 - pair[1].0)
        .filter(|&pitch| pitch > 0.0 && pitch <= max_pitch)
        .collect();
    if pitches.len() < MIN_PITCH_SAMPLES {
        return None;
    }
    Some(median_f32(pitches))
}

/// Whether the gap between two consecutive baselines is a block break rather
/// than a soft wrap: wider than both a comfortable multiple of the column's own
/// pitch and a comfortable multiple of the body height, so a paragraph gap
/// separates blocks while ordinary leading never does.
fn vertical_gap_breaks(
    previous_baseline: f32,
    baseline: f32,
    body_font_size: f32,
    column_pitch: Option<f32>,
) -> bool {
    let Some(column_pitch) = column_pitch else {
        return false;
    };
    let gap = previous_baseline - baseline;
    gap > (BLOCK_GAP_PITCH_FACTOR * column_pitch).max(BLOCK_GAP_BODY_FACTOR * body_font_size)
}

/// Render the detection's lines as plain text: one line per visual line, soft
/// wraps `\n`, block breaks `\n\n`. A whitespace-only line leaves no line at
/// all, and no separator is written before the first rendered line, so the text
/// never starts or ends with a blank line.
fn render_lines(texts: &[String], block_start: impl Fn(usize) -> bool) -> String {
    let mut text = String::new();
    for (index, rendered) in texts.iter().enumerate() {
        if rendered.is_empty() {
            continue;
        }
        if !text.is_empty() {
            text.push_str(if block_start(index) { "\n\n" } else { "\n" });
        }
        text.push_str(rendered);
    }
    text
}

/// Every line's text, joined once: the visual renderer writes them, and the
/// paragraph renderer both measures them and writes them.
fn line_texts(
    lines: &[VisualLine],
    spans: &[SpanInput<'_>],
    boxes: &[(f32, f32, f32, f32)],
) -> Vec<String> {
    lines
        .iter()
        .map(|line| join_line(&line.members, spans, boxes))
        .collect()
}

/// One line's text: its spans joined left to right with the canonical separator
/// rule.
///
/// Within a span, every internal whitespace run becomes one ASCII space and the
/// span's own edge whitespace becomes the separator, so a producer's run of
/// spaces cannot reach the text and a line never opens or closes with one.
///
/// A whitespace-only run is the separator the producer drew between the words
/// beside it: it sets the space the next run needs whatever the geometry says,
/// so a producer that emitted a space of its own can never have its two words
/// fused by a tight kern.
///
/// The geometry every member is read in is its own upright reading frame, so a
/// sideways run kerns against the run beside it in the same frame, and a run
/// from another frame is never on the same line to begin with.
fn join_line(members: &[usize], spans: &[SpanInput<'_>], boxes: &[(f32, f32, f32, f32)]) -> String {
    let mut text = String::new();
    let mut previous: Option<SpanEdge> = None;
    let mut pending_separator = false;
    for &member in members {
        let span = &spans[member];
        if !has_ink(span.text) {
            pending_separator = true;
            continue;
        }
        let local = boxes[member];
        let leading_whitespace = span.text.starts_with(char::is_whitespace);
        let separator = previous.is_some_and(|previous| {
            pending_separator
                || previous.trailing_whitespace
                || leading_whitespace
                || !kerned_together(&previous, span, local.0)
        });
        pending_separator = false;
        if separator {
            text.push(' ');
        }
        push_canonical_text(&mut text, span.text);
        previous = Some(SpanEdge {
            right: local.0 + local.2,
            font_name: span.font_name,
            font_size: span.font_size,
            is_bold: span.is_bold,
            is_italic: span.is_italic,
            trailing_whitespace: span.text.ends_with(char::is_whitespace),
        });
    }
    text
}

/// The trailing facts about a span that decide the next span's separator.
#[derive(Clone, Copy)]
struct SpanEdge<'a> {
    /// The span's right edge in its reading frame.
    right: f32,
    font_name: &'a str,
    font_size: f32,
    is_bold: bool,
    is_italic: bool,
    /// Whether the span's text ended in whitespace: the separator that follows
    /// is already the producer's.
    trailing_whitespace: bool,
}

/// Whether two runs are close enough to read as one word, so that no separating
/// space is written: the run starts no further than [`KERN_UPPER_FACTOR`] of the
/// font size after the previous run's right edge, and no further back than
/// [`KERN_OVERLAP_FACTOR`] of it.
///
/// The lower bound is the one that matters for reading: a run starting well
/// behind the previous run's right edge is overlapping ink (a superscript, a
/// backstepped span, a producer's centring quirk), and omitting the space there
/// would fuse two words into one. Across a style change the upper bound drops to
/// [`STYLE_CHANGE_MAX_GAP_PT`]: style boundaries are exactly where producers
/// split one word into several runs, so only near-touching ink is trusted.
fn kerned_together(previous: &SpanEdge<'_>, span: &SpanInput<'_>, left: f32) -> bool {
    let gap = left - previous.right;
    let font_size = previous.font_size.max(span.font_size);
    let style_changed = previous.font_name != span.font_name
        || previous.is_bold != span.is_bold
        || previous.is_italic != span.is_italic
        || (previous.font_size - span.font_size).abs() > STYLE_FONT_SIZE_TOLERANCE_PT;
    let upper = if style_changed {
        STYLE_CHANGE_MAX_GAP_PT
    } else {
        KERN_UPPER_FACTOR * font_size
    };
    gap >= -KERN_OVERLAP_FACTOR * font_size && gap <= upper
}

/// Append one span's text with every internal whitespace run collapsed to a
/// single ASCII space and its edge whitespace dropped (the separator carries
/// it).
fn push_canonical_text(text: &mut String, span_text: &str) {
    let mut pending_space = false;
    let mut started = false;
    for ch in span_text.chars() {
        if ch.is_whitespace() {
            pending_space |= started;
            continue;
        }
        if pending_space {
            text.push(' ');
            pending_space = false;
        }
        text.push(ch);
        started = true;
    }
}

// --- paragraph restoration ----------------------------------------------

/// Measure each line's inked extent, style facts, and widest interior gap for
/// the opt-in paragraph renderer. Visual rendering and layout analysis do
/// not pay for facts they never read.
///
/// One pass per line: the members are X-ordered, so the extent is a fold and
/// the widest gap is one comparison per adjacent pair. The extents are the same
/// clipped reading-frame boxes the detector placed its spans in.
fn measure_lines(
    lines: &mut [VisualLine],
    spans: &[SpanInput<'_>],
    boxes: &[(f32, f32, f32, f32)],
) {
    for line in lines {
        let mut left = f32::INFINITY;
        let mut right = f32::NEG_INFINITY;
        let mut font_size = 0.0f32;
        let mut bold = true;
        let mut inked = 0usize;
        let mut previous_right: Option<f32> = None;
        let mut rail_gap = 0.0f32;
        for &member in &line.members {
            let span = &spans[member];
            if !has_ink(span.text) {
                continue;
            }
            let (run_left, _, run_width, _) = boxes[member];
            let run_right = run_left + run_width;
            if let Some(previous_right) = previous_right {
                rail_gap = rail_gap.max(run_left - previous_right);
            }
            previous_right = Some(run_right);
            left = left.min(run_left);
            right = right.max(run_right);
            font_size = font_size.max(span.font_size);
            bold &= span.is_bold;
            inked += 1;
        }
        line.left = left;
        line.right = right;
        line.font_size = font_size;
        line.bold = inked > 0 && bold;
        line.rail_gap = rail_gap;
    }
}

/// One body flow's own margins, measured from the lines that belong to it.
#[derive(Clone, Copy, Default)]
struct ColumnBody {
    /// The flow's modal left edge: its body margin (first-line indents and
    /// list continuations sit to the right of it).
    left: f32,
    /// The flow's right margin: the [`BODY_RIGHT_PERCENTILE`] right edge of its
    /// non-rail lines, so one outlier cannot widen it.
    right: f32,
    /// Whether most of the flow is set in a bold face, so a short line whose
    /// weight differs from the body marks a heading transition.
    bold: bool,
}

impl ColumnBody {
    fn width(&self) -> f32 {
        self.right - self.left
    }

    /// Whether the short-line fit test has a margin wide enough to read.
    fn is_measurable(&self) -> bool {
        self.width() >= MIN_BODY_WIDTH_PT
    }
}

/// The reading-frame facts one line contributes to the paragraph rules.
#[derive(Clone)]
struct LineFacts {
    column: u8,
    left: f32,
    right: f32,
    rail_gap: f32,
    heading: bool,
    /// The heading's own style, so a wrapped heading's rows stay joined while
    /// two headings of different styles open separate blocks.
    heading_style: Option<HeadingStyle>,
    marker: bool,
    /// Whether the line's whole text is a marker, with no words after it: a
    /// standalone marker row rather than an inline list item.
    marker_only: bool,
    indented: bool,
    at_margin: bool,
    terminal_punctuation: bool,
    hyphen_wrap: bool,
    first_word_chars: usize,
    fill: f32,
}

/// What makes a short line a heading: its weight, whether it is all capitals,
/// and its font-size bucket (coarse enough that a producer wobble cannot split
/// one wrapped heading, fine enough to tell two heading sizes apart).
#[derive(Clone, Copy, PartialEq, Eq)]
struct HeadingStyle {
    bold: bool,
    all_caps: bool,
    font_bucket: i64,
}

/// The paragraph block starts for the detection's lines: visual mode's own
/// block starts plus the paragraph breaks the page geometry supports.
///
/// `body_font_size` is the page's modal body size. Crossing bands take the
/// heading rule but no column-margin rules; minor frames and trailing page
/// furniture keep their visual block starts and take no paragraph rule. `texts`
/// holds each line's joined text, the same strings the caller writes, so a
/// line's words are assembled once per render.
fn paragraph_block_starts(
    lines: &[VisualLine],
    texts: &[String],
    body_font_size: f32,
) -> Vec<bool> {
    let bodies: Vec<ColumnBody> = (0..BODY_COLUMN_COUNT)
        .map(|column| column_body(lines, column as u8, body_font_size))
        .collect();
    let page_body_bold = bold_majority(lines.iter().filter(|line| line.column().is_some()));
    let mut block_starts: Vec<bool> = lines.iter().map(|line| line.opens_block).collect();
    let mut previous: Option<LineFacts> = None;
    let mut previous_crossing: Option<Option<HeadingStyle>> = None;
    let mut in_list: Option<ListKind> = None;
    for (index, line) in lines.iter().enumerate() {
        let LineFlow::Body(column) = line.flow else {
            if line.flow == LineFlow::Crossing {
                // A crossing band has no column margins, but its rows still
                // have heading styles. Keep one wrapped heading together and
                // separate it from a following row of another style.
                let heading =
                    line_heading_style(&texts[index], line, page_body_bold, body_font_size);
                if !block_starts[index]
                    && let Some(previous) = previous_crossing
                {
                    block_starts[index] = heading != previous;
                }
                previous_crossing = Some(heading);
            } else {
                previous_crossing = None;
            }
            previous = None;
            in_list = None;
            continue;
        };
        previous_crossing = None;
        let body = &bodies[column as usize];
        let facts = line_facts(line, &texts[index], body, body_font_size);
        // A standalone marker drawn in its own column to the left of the body
        // is page geometry, not an inline list item, so it opens no list. An
        // inline marker whose text hangs into the column still is one.
        let list_kind = (facts.marker && !is_marker_column(&facts, body)).then_some(
            if facts.left < body.left - BODY_MARGIN_TOLERANCE_PT {
                ListKind::Hanging
            } else {
                ListKind::Indented
            },
        );
        if !block_starts[index]
            && let Some(previous) = previous
                .as_ref()
                .filter(|previous| previous.column == column)
        {
            block_starts[index] = paragraph_break(previous, &facts, body, body_font_size, in_list);
        }
        if block_starts[index] && list_kind.is_none() {
            in_list = None;
        }
        if list_kind.is_some() {
            in_list = list_kind;
        }
        previous = Some(facts);
    }
    block_starts
}

/// How a list's item text is laid out against the body margin.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ListKind {
    /// The marker sits at the body margin and the item text is indented past
    /// it, so a wrapped line stays indented and a line back at the margin
    /// leaves the list.
    Indented,
    /// The marker hangs to the left of the body margin and the item text sits
    /// at it, so a wrapped line sits at the same margin as the item text.
    Hanging,
}

/// Whether most inked lines in one body flow are bold.
fn bold_majority<'a>(lines: impl Iterator<Item = &'a VisualLine>) -> bool {
    let mut bold = 0usize;
    let mut plain = 0usize;
    for line in lines.filter(|line| line.carries_ink()) {
        if line.bold {
            bold += 1;
        } else {
            plain += 1;
        }
    }
    bold > plain
}

/// One column's margins: the modal left edge of its lines and the
/// [`BODY_RIGHT_PERCENTILE`] right edge of those that are not rail rows.
fn column_body(lines: &[VisualLine], column: u8, body_font_size: f32) -> ColumnBody {
    let rail_limit = right_rail_limit(body_font_size);
    let mut left_buckets: BTreeMap<i64, usize> = BTreeMap::new();
    let mut rights: Vec<f32> = Vec::new();
    for line in lines
        .iter()
        .filter(|line| line.column() == Some(column) && line.carries_ink())
    {
        let bucket = (line.left / FONT_BUCKET_PT).floor() as i64;
        *left_buckets.entry(bucket).or_default() += 1;
        if line.rail_gap <= rail_limit {
            rights.push(line.right);
        }
    }
    let mut best: Option<(usize, i64)> = None;
    for (bucket, line_count) in left_buckets {
        if best.is_none_or(|(best_count, _)| line_count > best_count) {
            best = Some((line_count, bucket));
        }
    }
    let left = best.map_or(0.0, |(_, bucket)| (bucket as f32 + 0.5) * FONT_BUCKET_PT);
    rights.sort_unstable_by(f32::total_cmp);
    let right = rights
        .get((rights.len().saturating_sub(1)) * BODY_RIGHT_PERCENTILE / 100)
        .copied()
        .unwrap_or(left);
    ColumnBody {
        left,
        right,
        bold: bold_majority(lines.iter().filter(|line| line.column() == Some(column))),
    }
}

/// One line's heading style, measured against its flow's dominant weight.
fn line_heading_style(
    text: &str,
    line: &VisualLine,
    body_bold: bool,
    body_font_size: f32,
) -> Option<HeadingStyle> {
    let chars = text.chars().count();
    if (1..=HEADING_MAX_CHARS).contains(&chars) {
        classify_heading(text, line.font_size, line.bold, body_bold, body_font_size)
    } else {
        None
    }
}

/// One line's paragraph facts, measured against its column's margins.
fn line_facts(line: &VisualLine, text: &str, body: &ColumnBody, body_font_size: f32) -> LineFacts {
    let heading_style = line_heading_style(text, line, body.bold, body_font_size);
    let indent = paragraph_indent(body_font_size);
    LineFacts {
        column: line.column().unwrap_or_default(),
        left: line.left,
        right: line.right,
        rail_gap: line.rail_gap,
        heading: heading_style.is_some(),
        heading_style,
        marker: line_starts_marker(text),
        marker_only: is_standalone_marker(text),
        indented: line.left - body.left >= indent,
        at_margin: (line.left - body.left).abs() <= BODY_MARGIN_TOLERANCE_PT,
        terminal_punctuation: text.chars().last().is_some_and(is_terminal_punctuation),
        hyphen_wrap: matches!(
            text.chars().last(),
            Some('-' | '\u{00AD}' | '\u{2010}' | '\u{2011}')
        ),
        first_word_chars: text
            .split_whitespace()
            .next()
            .map_or(0, |word| word.chars().count()),
        fill: if body.is_measurable() {
            (line.right - body.left) / body.width()
        } else {
            1.0
        },
    }
}

/// Whether a block break separates `curr` from `prev`, applying the paragraph
/// rules in the order that keeps the stronger, structural rule in charge:
///
/// 1. Every list item opens a block, and its continuation stays a soft wrap
///    even when another heuristic would split it.
/// 2. A heading block is broken before its first line and after its last;
///    consecutive heading lines of one style stay soft wraps.
/// 3. A line at the body margin closes the list it was indented in.
/// 4. An indented first line opens a paragraph after a full-measure line.
/// 5. A line that wrapped early although the next line's first word would have
///    fit ended its paragraph when it also ends a sentence, is short, or is
///    followed by a heading, list item, or indent.
fn paragraph_break(
    prev: &LineFacts,
    curr: &LineFacts,
    body: &ColumnBody,
    body_font_size: f32,
    in_list: Option<ListKind>,
) -> bool {
    if curr.marker && !is_marker_column(curr, body) {
        return true;
    }
    let list_continuation = match in_list {
        Some(ListKind::Indented) => !curr.at_margin,
        Some(ListKind::Hanging) => curr.at_margin,
        None => false,
    };
    if list_continuation {
        return false;
    }
    if curr.heading && prev.heading {
        return curr.heading_style != prev.heading_style;
    }
    if curr.heading != prev.heading {
        return true;
    }
    // Only an indented list is left by returning to the body margin: a hanging
    // list's own text already sits there, so its wrapped lines stay in the item.
    if in_list == Some(ListKind::Indented) && curr.at_margin {
        return true;
    }
    if curr.indented && prev.at_margin && in_list.is_none() {
        return true;
    }
    short_line_breaks_paragraph(prev, curr, body, body_font_size)
}

/// Rule 4: whether a short line that leaves room for the next line's first word
/// nonetheless wrapped early, which only a paragraph end explains.
fn short_line_breaks_paragraph(
    prev: &LineFacts,
    curr: &LineFacts,
    body: &ColumnBody,
    body_font_size: f32,
) -> bool {
    if !body.is_measurable()
        || is_marker_column(prev, body)
        || prev.rail_gap > right_rail_limit(body_font_size)
        || prev.hyphen_wrap
        || prev.fill >= SHORT_LINE_FILL
    {
        return false;
    }
    let needed = prev.right
        + FIRST_WORD_GAP_FACTOR * body_font_size
        + curr.first_word_chars as f32 * FIRST_WORD_ADVANCE_FACTOR * body_font_size;
    if needed >= body.right - body_font_size {
        return false;
    }
    // Current-line heading, list, and indent starts are structural breaks the
    // caller has already decided. This rule adds only the previous line's own
    // sentence or fill evidence; an arbitrary indented continuation is not a
    // new first-line indent.
    prev.terminal_punctuation || prev.fill < SHORT_LINE_FILL_BREAK
}

/// Whether a line is a standalone marker drawn in its own column to the left of
/// the body margin (a bullet or number set beside the prose) rather than an
/// inline list item. Such a line carries no body measure, so it opens no list
/// and ends no paragraph.
fn is_marker_column(line: &LineFacts, body: &ColumnBody) -> bool {
    line.marker && line.marker_only && line.left < body.left - BODY_MARGIN_TOLERANCE_PT
}

/// The heading style of a short line, or `None` when the line is body text:
/// larger than the body, in a bold/non-bold transition, or all capitals.
fn classify_heading(
    text: &str,
    font_size: f32,
    bold: bool,
    body_bold: bool,
    body_font_size: f32,
) -> Option<HeadingStyle> {
    let larger = font_size >= HEADING_FONT_FACTOR * body_font_size
        && (font_size - body_font_size).abs() >= HEADING_FONT_DELTA_PT;
    let all_caps = all_caps(text);
    let bold_transition = bold != body_bold;
    (larger || bold_transition || all_caps).then_some(HeadingStyle {
        bold,
        all_caps,
        font_bucket: (font_size / FONT_BUCKET_PT).floor() as i64,
    })
}

/// Whether a line is all capitals: at least two cased letters, no lowercase
/// one, and no closing sentence punctuation (which marks running text).
fn all_caps(text: &str) -> bool {
    let mut cased = 0usize;
    for ch in text.chars() {
        if ch.is_uppercase() {
            cased += 1;
        } else if ch.is_lowercase() {
            return false;
        }
    }
    cased >= 2 && !matches!(text.trim_end().chars().last(), Some('.' | '!' | '?'))
}

/// Whether a line opens with a bullet or ordered-list marker.
fn line_starts_marker(text: &str) -> bool {
    let Some(token) = text.split_whitespace().next() else {
        return false;
    };
    is_bullet_glyph(token) || is_ordered_marker(token)
}

/// The indent that starts a paragraph or continues a list item.
fn paragraph_indent(body_font_size: f32) -> f32 {
    (PARAGRAPH_INDENT_FACTOR * body_font_size).max(PARAGRAPH_INDENT_MIN_PT)
}

/// The interior gap above which a line carries a right-aligned rail rather than
/// one continuous run of text.
fn right_rail_limit(body_font_size: f32) -> f32 {
    (RAIL_GAP_BODY_FACTOR * body_font_size).max(RAIL_GAP_MIN_PT)
}

/// Whether a line's last character is the punctuation that ends a sentence or
/// closes a quoted or parenthesised one.
fn is_terminal_punctuation(ch: char) -> bool {
    matches!(
        ch,
        '.' | '!'
            | '?'
            | ':'
            | ';'
            | ')'
            | ']'
            | '}'
            | '"'
            | '\''
            | '\u{201D}'
            | '\u{2019}'
            | '\u{00BB}'
            | '\u{203A}'
    )
}

/// The spans no line carries, in engine order: classified artifacts, ink outside
/// the page, and a separator run that sits on no row. They carry no body flow,
/// so they tail the permutation deterministically.
fn leftover_indices(in_a_line: &[bool]) -> Vec<usize> {
    (0..in_a_line.len())
        .filter(|&index| !in_a_line[index])
        .collect()
}

/// A share of `part` in `total`, `0.0` for an empty whole.
fn share(part: usize, total: usize) -> f32 {
    if total == 0 {
        0.0
    } else {
        part as f32 / total as f32
    }
}

/// `min / max` over two counts, `0.0` when either side is empty.
fn balance_usize(left: usize, right: usize) -> f32 {
    let (low, high) = if left <= right {
        (left, right)
    } else {
        (right, left)
    };
    if high == 0 {
        0.0
    } else {
        low as f32 / high as f32
    }
}

/// `min / max` over two widths, `0.0` when either side is empty.
fn balance_f32(left: f32, right: f32) -> f32 {
    let (low, high) = if left <= right {
        (left, right)
    } else {
        (right, left)
    };
    if high <= 0.0 { 0.0 } else { low / high }
}

/// The lower median of a set of counts (`0` when empty).
fn median_usize(mut values: Vec<usize>) -> usize {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    values[(values.len() - 1) / 2]
}

/// The lower median of a set of widths (`0.0` when empty).
fn median_f32(mut values: Vec<f32>) -> f32 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_unstable_by(f32::total_cmp);
    values[(values.len() - 1) / 2]
}

/// The font-size bucket width: fine enough to separate real body sizes, coarse
/// enough that a `0.1 pt` producer wobble cannot split one body size in two.
const FONT_BUCKET_PT: f32 = 0.5;

/// The engine's vertical-writing mode value (tategaki).
const VERTICAL_WMODE: u8 = 1;

/// Body spans a page needs before its column structure is evidence rather than
/// noise.
const MIN_ELIGIBLE_SPANS: usize = 8;

/// Visual rows a page needs before its column structure is evidence.
const MIN_VISUAL_ROWS: usize = 6;

/// Content area width below which no multi-column structure can be told apart.
const MIN_CONTENT_WIDTH_PT: f32 = 100.0;

/// Row tolerance as a share of the body font size, clamped so tiny and huge
/// type both behave.
const ROW_TOLERANCE_FACTOR: f32 = 0.30;
const ROW_TOLERANCE_MIN_PT: f32 = 0.75;
const ROW_TOLERANCE_MAX_PT: f32 = 3.0;

/// The absolute gap below which two same-row runs are one segment, and the
/// per-pair font-relative cap applied beside it.
const MERGE_GAP_PT: f32 = 8.0;
const MERGE_GAP_FACTOR: f32 = 0.65;
const MERGE_GAP_MIN_PT: f32 = 4.5;

/// A segment wider than this share of the content area is a crossing band.
const BANNER_WIDTH_SHARE: f32 = 0.60;

/// The narrowest gutter worth calling a column separator (covering standard
/// 10 pt LaTeX and 12 pt InDesign gutters), and the central band of the
/// content area its centre must fall in.
const MIN_CORRIDOR_WIDTH_PT: f32 = 9.0;
const CORRIDOR_BAND_LO: f32 = 0.20;
const CORRIDOR_BAND_HI: f32 = 0.80;

/// One column's evidence floor: rows, alphabetic scalars, median row text, and
/// median row width.
const MIN_SIDE_ROWS: usize = 3;
const MIN_SIDE_ALPHA_CHARS: usize = 80;
const MIN_SIDE_MEDIAN_ALPHA_CHARS: usize = 20;
const MIN_SIDE_MEDIAN_WIDTH_PT: f32 = 60.0;

/// How closely two verified columns must match, and how far they must overlap
/// vertically.
const MIN_LINE_BALANCE: f32 = 0.25;
const MIN_CHAR_BALANCE: f32 = 0.20;
const MIN_WIDTH_BALANCE: f32 = 0.25;
const MIN_VERTICAL_OVERLAP: f32 = 0.50;

/// The most of a page's text a crossing band may carry on a two-column page.
const MAX_CROSSING_RATIO: f32 = 0.25;

/// The single-column guards: dominating prose beside a sparse side that is
/// either a baseline-aligned rail or a marker column.
const MIN_PROSE_ROWS: usize = 3;
const MIN_PROSE_ALPHA_SHARE: f32 = 0.80;
const MAX_RAIL_CHARS_PER_ROW: usize = 20;
const MAX_RAIL_WORDS_PER_ROW: usize = 3;
const MIN_RAIL_BASELINE_SHARE: f32 = 0.80;
const MIN_MARKER_ROW_SHARE: f32 = 0.60;

/// The longest ordered-list marker token (`100.`, `(12)`, `a)`).
const MAX_ORDERED_MARKER_LEN: usize = 5;

// --- visual text joining ------------------------------------------------

/// A run starting further back than this share of the font size behind the
/// previous run's right edge is overlapping ink, not a kern: the separating
/// space stays.
const KERN_OVERLAP_FACTOR: f32 = 0.5;

/// A same-style run starting within this share of the font size after the
/// previous run's right edge is the next word's own kern: no space is added.
const KERN_UPPER_FACTOR: f32 = 0.15;

/// Across a style change only near-touching ink is trusted without a space,
/// because style boundaries are where producers split one word into runs.
const STYLE_CHANGE_MAX_GAP_PT: f32 = 0.5;

/// A font-size difference under this is one style, not a transition.
const STYLE_FONT_SIZE_TOLERANCE_PT: f32 = 0.5;

/// A baseline gap wider than both this multiple of the column's median pitch
/// and [`BLOCK_GAP_BODY_FACTOR`] body heights is a block break, not a soft wrap.
const BLOCK_GAP_PITCH_FACTOR: f32 = 1.45;
const BLOCK_GAP_BODY_FACTOR: f32 = 1.55;

/// Pitches longer than this many body heights are gaps between blocks, not line
/// pitch, and never vote in the median.
const MAX_SOFT_PITCH_FACTOR: f32 = 3.5;

/// The pitches a column needs before their median describes its line pitch.
const MIN_PITCH_SAMPLES: usize = 2;

// --- paragraph restoration ----------------------------------------------

/// The body flows a page can have: one single-column flow, or a two-column
/// page's left and right flows.
const BODY_COLUMN_COUNT: usize = 3;

/// The longest a line can be and still read as a heading: past this it is
/// running text whatever its style.
const HEADING_MAX_CHARS: usize = 80;

/// A heading's font size as a share of the body size, with the absolute point
/// difference it must also clear so a tiny body size cannot make a one-point
/// wobble a heading.
const HEADING_FONT_FACTOR: f32 = 1.15;
const HEADING_FONT_DELTA_PT: f32 = 0.8;

/// An indent of this share of the body size (with this absolute floor) starts a
/// paragraph or continues a list item.
const PARAGRAPH_INDENT_FACTOR: f32 = 1.2;
const PARAGRAPH_INDENT_MIN_PT: f32 = 10.0;

/// How close a line must sit to its column's modal left edge to be at the body
/// margin rather than indented from it.
const BODY_MARGIN_TOLERANCE_PT: f32 = 1.0;

/// The shortest right edge, as a share of the column width, that still includes
/// the column's right margin rather than one occasional outlier line.
const BODY_RIGHT_PERCENTILE: usize = 90;

/// The narrowest column whose short-line fit test is evidence.
const MIN_BODY_WIDTH_PT: f32 = 150.0;

/// A line shorter than this share of its column may have wrapped early for a
/// reason other than the margin; below [`SHORT_LINE_FILL_BREAK`] the short line
/// alone is enough evidence of a paragraph end.
const SHORT_LINE_FILL: f32 = 0.75;
const SHORT_LINE_FILL_BREAK: f32 = 0.58;

/// The room the next line's first word needs on the previous line, as shares of
/// the body size: the separating space plus a character advance.
const FIRST_WORD_GAP_FACTOR: f32 = 0.60;
const FIRST_WORD_ADVANCE_FACTOR: f32 = 0.55;

/// An interior gap wider than this share of the body size (with this absolute
/// floor) is a right-aligned rail beside the line, not part of its text.
const RAIL_GAP_BODY_FACTOR: f32 = 4.0;
const RAIL_GAP_MIN_PT: f32 = 36.0;

/// Words a page needs before the engine's per-word ratios describe it.
const MIN_ENGINE_WORDS: usize = 8;

/// Supported-script alphabetic scalars a page needs before its word lengths
/// are reported: below this the mean is noise, not a measurement.
const MIN_ELIGIBLE_ALPHA_CHARS: usize = 24;

/// Share of a page's alphabetic scalars that must belong to a supported script
/// before its word shape is judged at all.
const SUPPORTED_SCRIPT_MIN_SHARE: f32 = 0.90;

/// Alphabetic-scalar length heuristic for flagging likely run-together
/// (missing-word-space) tokens. Valid long compound words in compounding
/// languages (such as German, Dutch, or Finnish) can also cross this threshold.
const RUN_TOGETHER_MIN_ALPHA_CHARS: usize = 20;

/// Garbled-glyph share a short page may carry and still be clean native text:
/// the engine's own ceiling in both its quality gate and its scan cascade.
const MAX_CLEAN_GARBLED_RATIO: f32 = 0.20;

/// Fragmented-word share above which the engine's scan cascade gives up on
/// the text layer: the ratio a short page crosses on one or two short words.
const MAX_CLEAN_FRAGMENTED_RATIO: f32 = 0.80;

/// Minimum image coverage for the Reocr sidecar policy.
const MIN_SCAN_IMAGE_AREA_RATIO: f32 = 0.50;

/// An OCR sidecar's text is at least this far invisible: below it the page
/// still has a real, visible text layer worth extracting.
const INVISIBLE_TEXT_SIDECAR_RATIO: f32 = 0.50;

/// Drawn-raster coverage that turns an engine `Empty` page into a scan: the
/// same one-percent image floor the engine's `page_is_empty` signal applies, so
/// the recovery takes over exactly where the measurement stops counting.
const MIN_EMPTY_RECOVERY_IMAGE_AREA_RATIO: f32 = 0.01;

/// All-ASCII-hex words at least this long are digests and identifiers, not
/// vocabulary.
const HEX_CORE_MIN_LEN: usize = 8;

/// The page's words, re-split exactly as the engine's signal pass sees them,
/// without materializing the joined page string.
fn engine_tokens<'a>(word_texts: &'a [&'a str]) -> impl Iterator<Item = &'a str> + 'a {
    word_texts.iter().flat_map(|text| text.split_whitespace())
}

/// Count the page's words and their alphabetic scalars, split by whether the
/// scalar belongs to a supported script.
fn count_engine_alpha(word_texts: &[&str]) -> (usize, usize, usize) {
    let mut words = 0usize;
    let mut alpha_total = 0usize;
    let mut supported_alpha = 0usize;
    for token in engine_tokens(word_texts) {
        words += 1;
        for ch in token.chars().filter(|ch| ch.is_alphabetic()) {
            alpha_total += 1;
            if is_supported_script_alpha(ch) {
                supported_alpha += 1;
            }
        }
    }
    (words, alpha_total, supported_alpha)
}

/// Mean alphabetic length and character-weighted run-together share over the
/// page's eligible words, or `(None, None)` below the page floor.
fn eligible_word_shape(word_texts: &[&str]) -> (Option<f32>, Option<f32>) {
    let mut tokens = 0usize;
    let mut alpha_chars = 0usize;
    let mut run_together_chars = 0usize;
    for token in engine_tokens(word_texts) {
        let Some(alpha_len) = eligible_token_alpha_len(token) else {
            continue;
        };
        tokens += 1;
        alpha_chars += alpha_len;
        if alpha_len >= RUN_TOGETHER_MIN_ALPHA_CHARS {
            run_together_chars += alpha_len;
        }
    }
    if alpha_chars < MIN_ELIGIBLE_ALPHA_CHARS {
        return (None, None);
    }
    // The floor guarantees at least one eligible token and one alphabetic
    // scalar, so neither division can be by zero.
    (
        Some(alpha_chars as f32 / tokens as f32),
        Some(run_together_chars as f32 / alpha_chars as f32),
    )
}

/// The alphabetic length of a token that is a plain word, or `None` when it is
/// not one: anything carrying digits, or identifier, path, URL, email, or
/// digest punctuation, measures extraction noise rather than vocabulary.
///
/// Edge punctuation and quotes are trimmed first, because a sentence-final
/// period or line-wrap hyphen says nothing about the word. Non-alphabetic
/// combining marks (`Mn`/`Mc`) and orthographic joiners (`U+200C`/`U+200D`) are
/// allowed inside the core without adding to its alphabetic length, so NFC
/// `café` and NFD `cafe\u{301}` measure the same and conjunct-bearing
/// Devanagari or Persian ZWNJ words stay eligible.
fn eligible_token_alpha_len(token: &str) -> Option<usize> {
    let core = token.trim_matches(is_edge_punctuation);
    if core.is_empty() {
        return None;
    }
    let mut alpha_len = 0usize;
    for ch in core.chars() {
        if is_supported_script_alpha(ch) {
            alpha_len += 1;
        } else if !is_in_word_mark_or_joiner(ch) {
            return None;
        }
    }
    if alpha_len == 0 || is_ascii_hex_core(core) {
        return None;
    }
    Some(alpha_len)
}

/// Whether a token is an all-ASCII-hex digest or identifier rather than a
/// word. Pure-letter hex (`deadbeef`) survives the alphabetic filter, so it
/// needs its own rule.
fn is_ascii_hex_core(core: &str) -> bool {
    core.len() >= HEX_CORE_MIN_LEN && core.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Whether `ch` is an alphabetic scalar of one of the six scripts whose word
/// shape carries extraction-quality signal: Latin, Cyrillic, Greek, Arabic,
/// Hebrew, and Devanagari.
///
/// A zero-dependency range union rather than a Unicode script table: these are
/// the blocks real born-digital documents in those scripts use, and every
/// scalar outside them (CJK, Thai, Lao, Khmer, Myanmar, Tibetan, unknown)
/// counts against the page's supported share, which is what makes the
/// evidence `None` there.
fn is_supported_script_alpha(ch: char) -> bool {
    if !ch.is_alphabetic() {
        return false;
    }
    matches!(
        u32::from(ch),
        // Latin, including IPA/phonetic letters, ligatures, and fullwidth forms.
        0x0041..=0x005A
            | 0x0061..=0x007A
            | 0x00C0..=0x00D6
            | 0x00D8..=0x00F6
            | 0x00F8..=0x00FF
            | 0x0100..=0x017F
            | 0x0180..=0x024F
            | 0x0250..=0x02AF
            | 0x02B0..=0x02FF
            | 0x1D00..=0x1DBF
            | 0x1DF00..=0x1DFFF
            | 0x1E00..=0x1EFF
            | 0x2C60..=0x2C7F
            | 0xA720..=0xA7FF
            | 0xAB30..=0xAB6F
            | 0xFB00..=0xFB06
            | 0x10780..=0x107BF
            // Mathematical styled Latin and Greek letters (the block also
            // contains digits and operators, excluded by `is_alphabetic`).
            | 0x1D400..=0x1D7FF
            | 0xFF21..=0xFF3A
            | 0xFF41..=0xFF5A
            // Greek and Greek Extended.
            | 0x0370..=0x03FF
            | 0x1F00..=0x1FFF
            // Cyrillic, its supplements, and its extended blocks.
            | 0x0400..=0x04FF
            | 0x0500..=0x052F
            | 0x1C80..=0x1C8F
            | 0x1E030..=0x1E08F
            | 0x2DE0..=0x2DFF
            | 0xA640..=0xA69F
            // Hebrew, including presentation forms.
            | 0x0590..=0x05FF
            | 0xFB1D..=0xFB4F
            // Arabic, its supplements, extended blocks, and presentation forms.
            | 0x0600..=0x06FF
            | 0x0750..=0x077F
            | 0x0870..=0x08FF
            | 0x10EC0..=0x10EFF
            // Arabic Mathematical Alphabetic Symbols.
            | 0x1EE00..=0x1EEFF
            | 0xFB50..=0xFDFF
            | 0xFE70..=0xFEFF
            // Devanagari and its extended blocks.
            | 0x0900..=0x097F
            | 0xA8E0..=0xA8FF
            | 0x11B00..=0x11B5F
    )
}

/// Whether `ch` is a non-alphabetic combining mark (`Mn`/`Mc`) or orthographic
/// joiner (`U+200C` ZWNJ / `U+200D` ZWJ) that joins adjacent letters without
/// adding alphabetic length.
///
/// Alphabetic spacing marks (such as Devanagari vowel matras) are matched by
/// [`is_supported_script_alpha`] first and counted in `alpha_len`. This admits
/// the remaining combining marks — Latin diacritics, Devanagari virāma
/// (`U+094D`) and nukta (`U+093C`), Arabic harakat, Hebrew niqqud — plus
/// ZWNJ/ZWJ, without admitting arbitrary `Format` (`Cf`) scalars.
fn is_in_word_mark_or_joiner(ch: char) -> bool {
    matches!(
        ch.general_category(),
        GeneralCategory::NonspacingMark | GeneralCategory::SpacingMark
    ) || matches!(ch, '\u{200C}' | '\u{200D}')
}

/// Whether `ch` is punctuation that can sit at a word's edge without changing
/// the word: sentence punctuation across the supported scripts, quotes (ASCII,
/// curly, and guillemets), brackets, ellipsis, and edge hyphens/dashes.
///
/// Interior hyphens (such as `kebab-case-identifier`) stay rejected because
/// `trim_matches` strips only leading and trailing characters, and path/URI/
/// email punctuation (`/`, `@`, `#`, `%`, `*`) is deliberately omitted.
fn is_edge_punctuation(ch: char) -> bool {
    matches!(
        ch,
        '.' | ','
            | ';'
            | ':'
            | '!'
            | '?'
            | '"'
            | '\''
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | '<'
            | '>'
            | '-'
            | '\u{00A1}' // ¡
            | '\u{00BF}' // ¿
            | '\u{0387}' // · (Greek ano teleia)
            | '\u{060C}' // ، (Arabic comma)
            | '\u{061B}' // ؛ (Arabic semicolon)
            | '\u{061F}' // ؟ (Arabic question mark)
            | '\u{0964}' // । (Devanagari danda)
            | '\u{0965}' // ॥ (Devanagari double danda)
            | '\u{2010}'
            ..='\u{2015}' // ‐ ‑ ‒ – — ― (hyphens & dashes)
            | '\u{2018}' // ‘
            | '\u{2019}' // ’
            | '\u{201A}' // ‚
            | '\u{201B}' // ‛
            | '\u{201C}' // “
            | '\u{201D}' // ”
            | '\u{201E}' // „
            | '\u{201F}' // ‟
            | '\u{2026}' // … (horizontal ellipsis)
            | '\u{00AB}' // «
            | '\u{00BB}' // »
            | '\u{2039}' // ‹
            | '\u{203A}' // ›
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ratios a caller would carry in from the engine's signal pass.
    const UPSTREAM: UpstreamWordSignals = UpstreamWordSignals {
        fragmented_word_ratio: 0.25,
        consecutive_repeat_ratio: 0.125,
    };

    fn analyze_page(word_texts: &[&str]) -> TextQualityEvidence {
        TextQualityEvidence::analyze(word_texts, UPSTREAM)
    }

    /// Eight plain Latin words: the page shape every floor below is measured
    /// against.
    const PLAIN_WORDS: [&str; 8] = [
        "quarterly",
        "engineering",
        "report",
        "classification",
        "documentation",
        "review",
        "analysis",
        "summary",
    ];

    #[test]
    fn a_plain_born_digital_page_reports_every_evidence_field() {
        let evidence = analyze_page(&PLAIN_WORDS);
        assert_eq!(evidence.fragmented_word_ratio, Some(0.25));
        assert_eq!(evidence.consecutive_repeat_ratio, Some(0.125));
        // 9 + 11 + 6 + 14 + 13 + 6 + 8 + 7 = 74 alphabetic scalars over 8 words.
        assert_eq!(evidence.mean_word_length, Some(74.0 / 8.0));
        // No word reaches the run-together length.
        assert_eq!(evidence.run_together_ratio, Some(0.0));
    }

    #[test]
    fn engine_word_strings_are_resplit_on_embedded_whitespace() {
        let joined = [
            "quarterly engineering",
            "report classification",
            "documentation review",
            "analysis summary",
        ];
        assert_eq!(analyze_page(&joined), analyze_page(&PLAIN_WORDS));
    }

    #[test]
    fn the_evidence_reports_the_engine_word_count_its_floors_use() {
        assert_eq!(analyze_page(&PLAIN_WORDS).engine_word_count, Some(8));
        assert_eq!(analyze_page(&PLAIN_WORDS[..7]).engine_word_count, Some(7));
        // The count is the engine's own token split, so a word carrying
        // embedded whitespace contributes each of its tokens.
        assert_eq!(
            analyze_page(&["quarterly engineering", "report"]).engine_word_count,
            Some(3)
        );
    }

    #[test]
    fn the_engine_word_floor_gates_only_the_passed_through_ratios() {
        let seven_words = &PLAIN_WORDS[..7];
        let evidence = analyze_page(seven_words);
        assert_eq!(evidence.fragmented_word_ratio, None);
        assert_eq!(evidence.consecutive_repeat_ratio, None);
        // Word-shape evidence has its own floor and is unaffected.
        assert!(evidence.mean_word_length.is_some());
        assert!(evidence.run_together_ratio.is_some());
    }

    #[test]
    fn every_supported_script_reports_word_shape_evidence() {
        // The same eight-word page in each of the six scripts whose word shape
        // carries signal.
        let pages: [(&str, &str); 6] = [
            ("latin", "documentation"),
            ("cyrillic", "документация"),
            ("greek", "τεκμηρίωση"),
            ("arabic", "التوثيق"),
            ("hebrew", "תיעוד"),
            ("devanagari", "अभिलेखागार"),
        ];
        for (script, word) in pages {
            let page = [word; 8];
            let evidence = analyze_page(&page);
            assert!(
                evidence.mean_word_length.is_some(),
                "{script}: mean word length must be reported"
            );
            assert!(
                evidence.run_together_ratio.is_some(),
                "{script}: run-together ratio must be reported"
            );
            assert!(
                evidence.fragmented_word_ratio.is_some(),
                "{script}: fragmented-word ratio must be reported"
            );
        }
    }

    #[test]
    fn supported_scripts_include_extended_and_presentation_form_alphabets() {
        // Real documents do not confine these scripts to their base Unicode
        // blocks: dictionaries use IPA, PDF Arabic is often extracted in
        // presentation forms, and fullwidth Latin occurs in CJK documents.
        let pages: [(&str, &str); 6] = [
            ("latin ipa", "ɐɐɐɐ"),
            ("cyrillic extended-b", "ꙀꙀꙀꙀ"),
            (
                "arabic presentation forms-a",
                "\u{FE8E}\u{FEB3}\u{FE98}\u{FEDF}",
            ),
            (
                "arabic presentation forms-b",
                "\u{FE8D}\u{FE91}\u{FE97}\u{FE9F}",
            ),
            (
                "hebrew presentation forms",
                "\u{FB1D}\u{FB1F}\u{FB2A}\u{FB2B}",
            ),
            ("fullwidth latin", "ＡＢＣＤ"),
        ];
        for (script, word) in pages {
            let page = [word; 8];
            let evidence = analyze_page(&page);
            assert!(
                evidence.mean_word_length.is_some(),
                "{script}: supported-script word shape must be reported"
            );
            assert!(
                evidence.fragmented_word_ratio.is_some(),
                "{script}: supported-script fragmentation must be reported"
            );
        }
    }

    #[test]
    fn mathematical_alphanumeric_symbols_keep_their_supported_scripts() {
        // STEM PDFs commonly extract mathematical styled letters from this
        // block. Styling does not change their Latin, Greek, or Arabic script.
        let pages: [(&str, &str); 3] = [
            ("mathematical latin", "\u{1D400}\u{1D401}\u{1D402}\u{1D403}"),
            ("mathematical greek", "\u{1D6A8}\u{1D6A9}\u{1D6AA}\u{1D6AB}"),
            (
                "mathematical arabic",
                "\u{1EE00}\u{1EE01}\u{1EE02}\u{1EE03}",
            ),
        ];
        for (script, word) in pages {
            let page = [word; 8];
            let evidence = analyze_page(&page);
            assert!(
                evidence.mean_word_length.is_some(),
                "{script}: supported-script word shape must be reported"
            );
            assert!(
                evidence.fragmented_word_ratio.is_some(),
                "{script}: supported-script fragmentation must be reported"
            );
            assert!(
                evidence.run_together_ratio.is_some(),
                "{script}: supported-script run-together evidence must be reported"
            );
        }
    }

    #[test]
    fn non_word_script_pages_report_only_the_script_agnostic_ratio() {
        // CJK, Thai, Lao, Khmer, Myanmar, and Tibetan have no space-delimited
        // words, so word shape says nothing about their extraction quality;
        // repeated tokens still do.
        let pages: [(&str, &str); 8] = [
            ("han", "文档分析"),
            ("hiragana", "ぶんしょ"),
            ("hangul", "문서분석"),
            ("thai", "เอกสาร"),
            ("lao", "ເອກະສານ"),
            ("khmer", "ឯកសារ"),
            ("myanmar", "စာရွက်"),
            ("tibetan", "ཡིག་ཆ"),
        ];
        for (script, word) in pages {
            let page = [word; 8];
            let evidence = analyze_page(&page);
            assert_eq!(
                evidence.mean_word_length, None,
                "{script}: word shape is not measured"
            );
            assert_eq!(
                evidence.run_together_ratio, None,
                "{script}: run-together is not measured"
            );
            assert_eq!(
                evidence.fragmented_word_ratio, None,
                "{script}: fragmentation is not measured"
            );
            assert_eq!(
                evidence.consecutive_repeat_ratio,
                Some(0.125),
                "{script}: repeated tokens stay script-agnostic evidence"
            );
        }
    }

    #[test]
    fn the_supported_script_share_boundary_is_ninety_percent() {
        // Nine 9-scalar Latin words (81 supported scalars) against nine or ten
        // single Han words: 81/90 == 0.90 is the floor, 81/91 is below it.
        let mut at_floor: Vec<&str> = vec!["quarterly"; 9];
        at_floor.extend(["文"; 9]);
        let evidence = analyze_page(&at_floor);
        assert_eq!(
            evidence.mean_word_length,
            Some(81.0 / 9.0),
            "81/90 is exactly the 90% floor"
        );

        let mut below_floor: Vec<&str> = vec!["quarterly"; 9];
        below_floor.extend(["文"; 10]);
        let evidence = analyze_page(&below_floor);
        assert_eq!(evidence.mean_word_length, None);
        assert_eq!(evidence.run_together_ratio, None);
        assert_eq!(evidence.fragmented_word_ratio, None);
        assert_eq!(evidence.consecutive_repeat_ratio, Some(0.125));
    }

    #[test]
    fn nfd_and_nfc_diacritics_measure_the_same_word_length() {
        // The same four-scalar word in both normal forms: the combining acute
        // accent joins the `e` and carries no length of its own.
        let nfc = ["café", "documentation", "engineering", "classification"];
        let nfd = [
            "cafe\u{301}",
            "documentation",
            "engineering",
            "classification",
        ];
        let nfc_evidence = analyze_page(&nfc);
        let nfd_evidence = analyze_page(&nfd);
        assert_eq!(nfc_evidence.mean_word_length, nfd_evidence.mean_word_length);
        assert_eq!(
            nfc_evidence.run_together_ratio,
            nfd_evidence.run_together_ratio
        );
        assert!(nfc_evidence.mean_word_length.is_some());
    }

    #[test]
    fn conjunct_bearing_devanagari_and_persian_zwnj_words_remain_eligible() {
        // Devanagari conjuncts carry virama (U+094D, Mn) and nukta (U+093C, Mn),
        // and Persian prose uses ZWNJ (U+200C): all remain length-free inside
        // eligible words while fused conjunct words surface run-together ratio.
        let hindi = [
            "शिक्षा",
            "कक्षा",
            "प्रशिक्षण",
            "कार्यक्रम",
            "प्रशासन",
            "संस्थान",
            "अध्ययन",
            "परीक्षण",
        ];
        let hindi_evidence = analyze_page(&hindi);
        assert!(hindi_evidence.mean_word_length.is_some());
        assert_eq!(hindi_evidence.run_together_ratio, Some(0.0));

        let mut fused_hindi = hindi.to_vec();
        fused_hindi.push("शिक्षणप्रशिक्षणकार्यक्रमप्रशिक्षण");
        let fused_evidence = analyze_page(&fused_hindi);
        assert!(fused_evidence.mean_word_length.is_some());
        assert!(
            fused_evidence
                .run_together_ratio
                .is_some_and(|ratio| ratio > 0.0),
            "a fused conjunct-bearing word must contribute run-together evidence: {fused_evidence:?}"
        );

        // Nukta (U+093C) stays length-free, matching the unmarked base word.
        let nukta_plain = ["फसल", "शिक्षा", "प्रशिक्षण", "कार्यक्रम", "प्रशासन", "संस्थान"];
        let nukta_marked = ["फ़सल", "शिक्षा", "प्रशिक्षण", "कार्यक्रम", "प्रशासन", "संस्थान"];
        assert_eq!(
            analyze_page(&nukta_marked).mean_word_length,
            analyze_page(&nukta_plain).mean_word_length,
        );

        // Persian ZWNJ (U+200C) and ZWJ (U+200D) stay eligible and length-free.
        let persian_plain = [
            "میخواهم",
            "میروم",
            "میگوید",
            "کتابها",
            "دانشگاه",
            "برنامه",
            "گزارش",
            "تحلیل",
        ];
        let persian_zwnj = [
            "می\u{200C}خواهم",
            "می\u{200C}روم",
            "می\u{200C}گوید",
            "کتاب\u{200C}ها",
            "دانشگاه",
            "برنامه",
            "گزارش",
            "تحلیل",
        ];
        let zwnj_evidence = analyze_page(&persian_zwnj);
        assert_eq!(
            zwnj_evidence.mean_word_length,
            analyze_page(&persian_plain).mean_word_length
        );
        assert_eq!(zwnj_evidence.run_together_ratio, Some(0.0));

        // Arbitrary Cf format scalars (such as ZWSP U+200B or RLO U+202E) are
        // still rejected rather than treated as orthographic joiners.
        const BASE: &str = "internationalization"; // 20 scalars
        for (label, token) in [
            ("zero-width space", "docu\u{200B}mentation"),
            ("rtl override", "docu\u{202E}mentation"),
        ] {
            let evidence = analyze_page(&[BASE, token]);
            assert_eq!(
                evidence.mean_word_length, None,
                "{label}: arbitrary format scalar must stay rejected"
            );
        }
    }

    #[test]
    fn script_and_line_wrap_edge_punctuation_do_not_change_the_measurement() {
        // Devanagari danda / double-danda.
        let hindi_plain =
            analyze_page(&["शिक्षा", "प्रशिक्षण", "कार्यक्रम", "प्रशासन", "संस्थान", "अध्ययन"]);
        let hindi_punct = analyze_page(&[
            "शिक्षा।",
            "प्रशिक्षण॥",
            "कार्यक्रम",
            "प्रशासन।",
            "संस्थान",
            "अध्ययन॥",
        ]);
        assert_eq!(hindi_punct.mean_word_length, hindi_plain.mean_word_length);
        assert!(hindi_plain.mean_word_length.is_some());

        // Arabic comma, semicolon, and question mark.
        let arabic_plain = analyze_page(&[
            "التوثيق",
            "التحليل",
            "البرنامج",
            "التقرير",
            "المشروع",
            "النظام",
        ]);
        let arabic_punct = analyze_page(&[
            "التوثيق،",
            "التحليل؛",
            "البرنامج؟",
            "التقرير،",
            "المشروع؛",
            "النظام؟",
        ]);
        assert_eq!(arabic_punct.mean_word_length, arabic_plain.mean_word_length);
        assert!(arabic_plain.mean_word_length.is_some());

        // Greek ano teleia, inverted Spanish punctuation, ellipsis, and edge
        // hyphens/dashes (line-wrap hyphens trim at edges, while interior
        // hyphens stay rejected).
        let latin_plain = analyze_page(&[
            "engineer",
            "ing",
            "quarterly",
            "report",
            "analysis",
            "summary",
        ]);
        let latin_punct = analyze_page(&[
            "engineer-",
            "ing…",
            "¡quarterly!",
            "¿report?",
            "—analysis—",
            "summary\u{0387}",
        ]);
        assert_eq!(latin_punct.mean_word_length, latin_plain.mean_word_length);

        // Interior-hyphen negative control: kebab-case identifiers stay excluded.
        let with_kebab = analyze_page(&["internationalization", "kebab-case-identifier"]);
        assert_eq!(with_kebab.mean_word_length, None);
    }

    #[test]
    fn edge_punctuation_and_quotes_do_not_change_the_measurement() {
        let plain = analyze_page(&[
            "documentation",
            "quarterly",
            "engineering",
            "report",
            "classification",
            "internationally",
        ]);
        let punctuated = analyze_page(&[
            "(documentation)",
            "\"quarterly\"",
            "«engineering»,",
            "report.",
            "classification;",
            "\u{2018}internationally\u{2019}!",
        ]);
        assert_eq!(punctuated.mean_word_length, plain.mean_word_length);
        assert_eq!(punctuated.run_together_ratio, plain.run_together_ratio);
        assert_eq!(
            plain.mean_word_length,
            Some(68.0 / 6.0),
            "punctuation carries no length"
        );
    }

    #[test]
    fn identifiers_digits_and_hex_digests_are_not_eligible_words() {
        // Every rejected token would carry the page from 20 to at least 24
        // alphabetic scalars if it were counted, so `None` proves the token is
        // excluded rather than merely too short.
        const BASE: &str = "internationalization"; // 20 scalars
        let rejected = [
            ("digits inside", "abcdefghij1234567890"),
            ("snake identifier", "user_identifier_name"),
            ("path", "https://example.com/documentation"),
            ("email", "someone@example.com"),
            ("kebab identifier", "kebab-case-identifier"),
            ("apostrophe", "don't"),
            ("ascii hex digest", "deadbeefcafe"),
        ];
        for (label, token) in rejected {
            let evidence = analyze_page(&[BASE, token]);
            assert_eq!(
                evidence.mean_word_length, None,
                "{label}: {token} must not count as a word"
            );
            assert_eq!(
                evidence.run_together_ratio, None,
                "{label}: {token} must not count toward run-together length"
            );
        }

        // The hex cutoff is inclusive: seven letters are vocabulary-shaped,
        // eight are the digest/identifier shape the rule excludes.
        let at_hex_floor = analyze_page(&[BASE, "deadbeef"]);
        assert_eq!(at_hex_floor.mean_word_length, None);
        let below_hex_floor = analyze_page(&[BASE, "deadbee"]);
        assert_eq!(below_hex_floor.mean_word_length, Some(27.0 / 2.0));

        // The same base plus a plain word clears the floor.
        let control = analyze_page(&[BASE, "documentation"]);
        assert_eq!(control.mean_word_length, Some(33.0 / 2.0));
    }

    #[test]
    fn the_eligible_alpha_floor_gates_the_length_metrics() {
        // 13 + 9 + 1 = 23 alphabetic scalars: immediately below the floor.
        let short_page = analyze_page(&["documentation", "quarterly", "a"]);
        assert_eq!(short_page.mean_word_length, None);
        assert_eq!(short_page.run_together_ratio, None);

        // Replacing the one-scalar word with two scalars reaches exactly 24.
        let at_floor = analyze_page(&["documentation", "quarterly", "ab"]);
        assert_eq!(at_floor.mean_word_length, Some(24.0 / 3.0));
        assert_eq!(at_floor.run_together_ratio, Some(0.0));
    }

    #[test]
    fn run_together_ratio_is_character_weighted_not_token_weighted() {
        // Two 20-plus-scalar compounds among six short words: a token-weighted
        // ratio would read 2/8, the character-weighted one 73/94.
        let page = [
            "Rechtsschutzversicherungsgesellschaften", // 39
            "Donaudampfschifffahrtsgesellschaft",      // 34
            "the",
            "and",
            "for",
            "with",
            "from",
            "this",
        ];
        let evidence = analyze_page(&page);
        assert_eq!(evidence.mean_word_length, Some(94.0 / 8.0));
        let ratio = evidence.run_together_ratio.expect("page clears the floor");
        assert!(
            (ratio - 73.0 / 94.0).abs() < 1e-6,
            "expected 73/94 character-weighted, got {ratio}"
        );
        assert!(
            (ratio - 2.0 / 8.0).abs() > 0.4,
            "a token-weighted ratio must not satisfy the character-weighted one"
        );
    }

    #[test]
    fn run_together_threshold_is_twenty_alphabetic_scalars() {
        let evidence = analyze_page(&["uuuuuuuuuuuuuuuuuuu", "zzzzzzzzzzzzzzzzzzzz"]);
        assert_eq!(evidence.mean_word_length, Some(39.0 / 2.0));
        assert_eq!(evidence.run_together_ratio, Some(20.0 / 39.0));
    }

    #[test]
    fn reocr_needs_sufficient_image_coverage_beneath_an_invisible_text_layer() {
        assert!(invisible_text_masks_scanned_page(true, 0.50, 0.50));
        assert!(invisible_text_masks_scanned_page(true, 0.72, 1.0));
        // Below either threshold the page is a real text layer over an image.
        assert!(!invisible_text_masks_scanned_page(true, 0.49, 0.99));
        assert!(!invisible_text_masks_scanned_page(true, 0.99, 0.49));
        // A page the engine already reads as a scan needs no promotion.
        assert!(!invisible_text_masks_scanned_page(false, 0.99, 1.0));
        // An unmeasurable ratio is never read as a sidecar.
        assert!(!invisible_text_masks_scanned_page(true, 0.99, f32::NAN));
    }

    #[test]
    fn the_sidecar_threshold_is_half_the_pages_text() {
        assert!(has_invisible_text_sidecar_ratio(0.50));
        assert!(has_invisible_text_sidecar_ratio(1.0));
        assert!(!has_invisible_text_sidecar_ratio(0.4999));
        assert!(!has_invisible_text_sidecar_ratio(0.0));
        assert!(!has_invisible_text_sidecar_ratio(f32::NAN));
    }

    #[test]
    fn a_textless_page_with_drawn_raster_coverage_is_recovered_as_a_scan() {
        assert!(drawn_raster_recovers_empty_page(true, 0, 0.01));
        assert!(drawn_raster_recovers_empty_page(true, 0, 0.5));
        assert!(drawn_raster_recovers_empty_page(true, 0, 1.0));
        // Anything the engine could not call empty is not this repair's page.
        assert!(!drawn_raster_recovers_empty_page(false, 0, 1.0));
        // Glyphs mean the page is not the silent OCR drop the rule repairs.
        assert!(!drawn_raster_recovers_empty_page(true, 1, 1.0));
        // Below the engine's own image floor, and unmeasurable coverage, keep
        // the page empty.
        assert!(!drawn_raster_recovers_empty_page(true, 0, 0.0099));
        assert!(!drawn_raster_recovers_empty_page(true, 0, 0.0));
        assert!(!drawn_raster_recovers_empty_page(true, 0, f32::NAN));
    }

    /// The repair's positive baseline: a two-glyph, one-word page the engine
    /// called a scan whose words its own quality gate calls clean.
    fn short_clean_false_scan() -> bool {
        ungated_fragmentation_falsely_scanned(true, 2, 0.0, false, 1.0, Some(1), true)
    }

    #[test]
    fn short_clean_pages_the_engine_called_scans_are_false_scans() {
        assert!(short_clean_false_scan());
        // "A" and "1": one glyph, one word. "a b c": five glyphs, three words.
        assert!(ungated_fragmentation_falsely_scanned(
            true,
            1,
            0.0,
            false,
            1.0,
            Some(1),
            true
        ));
        assert!(ungated_fragmentation_falsely_scanned(
            true,
            5,
            0.0,
            false,
            1.0,
            Some(3),
            true
        ));
        // Six one-scalar words over 29 glyphs: the engine's ratio is 5/6.
        assert!(ungated_fragmentation_falsely_scanned(
            true,
            29,
            0.0,
            false,
            5.0 / 6.0,
            Some(6),
            true
        ));
        // The inclusive garbled boundary and values just inside the strict boundaries.
        assert!(ungated_fragmentation_falsely_scanned(
            true,
            1,
            MAX_CLEAN_GARBLED_RATIO,
            false,
            MAX_CLEAN_FRAGMENTED_RATIO + 0.01,
            Some(MIN_ENGINE_WORDS - 1),
            true
        ));
    }

    #[test]
    fn every_measured_reason_to_scan_blocks_the_repair() {
        // Not the engine's glyph-mapping verdict: a blank, outlined-text, or
        // gate-failed page keeps its own reason.
        assert!(!ungated_fragmentation_falsely_scanned(
            false,
            2,
            0.0,
            false,
            1.0,
            Some(1),
            true
        ));
        // No non-artifact glyph on the page: a lone page number in the chrome
        // band reads as empty rather than as a one-glyph text page.
        assert!(!ungated_fragmentation_falsely_scanned(
            true,
            0,
            0.0,
            false,
            1.0,
            Some(1),
            true
        ));
        // Garbled glyphs above the engine's own 0.20 ceiling.
        assert!(!ungated_fragmentation_falsely_scanned(
            true,
            2,
            MAX_CLEAN_GARBLED_RATIO + 0.01,
            false,
            1.0,
            Some(1),
            true
        ));
        // Any raster image on the page blocks the repair.
        assert!(!ungated_fragmentation_falsely_scanned(
            true,
            2,
            0.0,
            true,
            1.0,
            Some(1),
            true
        ));
        // Fragmentation at the engine's ceiling is not the unfenced case.
        assert!(!ungated_fragmentation_falsely_scanned(
            true,
            2,
            0.0,
            false,
            MAX_CLEAN_FRAGMENTED_RATIO,
            Some(1),
            true
        ));
        // The engine's own gate rejected the words.
        assert!(!ungated_fragmentation_falsely_scanned(
            true,
            2,
            0.0,
            false,
            1.0,
            Some(1),
            false
        ));
    }

    #[test]
    fn the_repair_requires_an_engine_word_count_below_the_floor() {
        for count in [None, Some(0), Some(MIN_ENGINE_WORDS), Some(24)] {
            assert!(
                !ungated_fragmentation_falsely_scanned(true, 2, 0.0, false, 1.0, count, true),
                "word count {count:?} must not be repaired"
            );
        }
        for count in 1..MIN_ENGINE_WORDS {
            assert!(
                ungated_fragmentation_falsely_scanned(true, 2, 0.0, false, 1.0, Some(count), true),
                "word count {count} is below the engine floor"
            );
        }
    }

    #[test]
    fn a_nan_measurement_never_promotes_a_page() {
        for (garbled, fragmented) in [(f32::NAN, 1.0), (0.0, f32::NAN)] {
            assert!(!ungated_fragmentation_falsely_scanned(
                true,
                2,
                garbled,
                false,
                fragmented,
                Some(1),
                true
            ));
        }
    }

    // --- column layout ---------------------------------------------------

    /// The body font size every layout fixture is set in.
    const BODY_FONT_PT: f32 = 10.0;

    /// The body line every column fixture is built from: 26 alphabetic scalars
    /// across three words, past every per-row floor.
    const BODY_LINE: &str = "quarterly engineering report";

    /// A Letter page frame: 612 × 792 pt, upright.
    const LETTER: PdfPageFrame = PdfPageFrame {
        visible: (612.0, 792.0),
        rotation: 0,
    };

    /// One upright body run at `x`, baseline `y`, `width` wide.
    fn run(text: &'static str, x: f32, y: f32, width: f32) -> SpanInput<'static> {
        SpanInput {
            text,
            font_name: "Helvetica",
            bbox: (x, y, width, BODY_FONT_PT),
            font_size: BODY_FONT_PT,
            is_bold: false,
            is_italic: false,
            rotation_degrees: 0.0,
            is_mirrored: false,
            is_furniture: false,
            wmode: 0,
        }
    }

    /// One line's text on an upright page: these fixtures are upright and every
    /// run is drawn upright, so each run's reading frame is the page's own
    /// render space and its local box is the box it was built with. Shadows
    /// [`super::join_line`], whose third argument is that frame.
    fn join_line(members: &[usize], spans: &[SpanInput<'_>]) -> String {
        let boxes: Vec<(f32, f32, f32, f32)> = spans.iter().map(|span| span.bbox).collect();
        super::join_line(members, spans, &boxes)
    }

    /// A run at `x`, baseline `y`, `width` wide, set at `font_size` points.
    fn sized_run(
        text: &'static str,
        x: f32,
        y: f32,
        width: f32,
        font_size: f32,
    ) -> SpanInput<'static> {
        SpanInput {
            font_size,
            ..run(text, x, y, width)
        }
    }

    /// `rows` baselines of 12 pt pitch, one left and one right run each.
    fn two_column_body(rows: usize) -> Vec<SpanInput<'static>> {
        let mut spans = Vec::new();
        for row in 0..rows {
            let y = 700.0 - 12.0 * row as f32;
            spans.push(run(BODY_LINE, 50.0, y, 200.0));
            spans.push(run(BODY_LINE, 320.0, y, 200.0));
        }
        spans
    }

    /// `rows` baselines of uniform 12 pt pitch at the left margin: a verified
    /// single column.
    fn single_column_body(rows: usize) -> Vec<SpanInput<'static>> {
        (0..rows)
            .map(|row| run(BODY_LINE, 72.0, 700.0 - 12.0 * row as f32, 468.0))
            .collect()
    }

    /// Assert `order` visits every span index exactly once.
    fn assert_full_permutation(order: &[usize], span_count: usize) {
        assert_eq!(order.len(), span_count, "every span appears exactly once");
        let mut seen = vec![false; span_count];
        for &index in order {
            assert!(index < span_count, "index {index} out of range");
            assert!(!seen[index], "index {index} appears twice");
            seen[index] = true;
        }
    }

    #[test]
    fn column_layout_shape_is_the_published_six_fields() {
        fn assert_copy<T: Copy>() {}
        assert_copy::<ColumnLayout>();

        let layout = ColumnLayout {
            column_count: 2,
            gutter: Some((250.0, 320.0)),
            left_line_count: 6,
            right_line_count: 5,
            vertical_overlap_ratio: Some(0.75),
            crossing_ratio: Some(0.125),
        };
        let ColumnLayout {
            column_count,
            gutter,
            left_line_count,
            right_line_count,
            vertical_overlap_ratio,
            crossing_ratio,
        } = layout;
        assert_eq!(column_count, 2);
        assert_eq!(gutter, Some((250.0, 320.0)));
        assert_eq!(left_line_count, 6);
        assert_eq!(right_line_count, 5);
        assert_eq!(vertical_overlap_ratio, Some(0.75));
        assert_eq!(crossing_ratio, Some(0.125));
    }

    #[test]
    fn columns_only_analysis_matches_full_analysis_on_every_page_shape() {
        let sideways = PdfPageFrame {
            visible: LETTER.visible,
            rotation: 90,
        };
        let half_turned = PdfPageFrame {
            visible: LETTER.visible,
            rotation: 180,
        };
        let mut banded_table = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            banded_table.push(run("Item", 50.0, y, 120.0));
            banded_table.push(run("12", 340.0, y, 45.0));
            banded_table.push(run("$450,000", 420.0, y, 70.0));
        }
        let mut dense_grid = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            for x in [50.0f32, 230.0, 410.0] {
                dense_grid.push(run(BODY_LINE, x, y, 150.0));
            }
        }

        let cases: [(&str, PdfPageFrame, Vec<SpanInput<'static>>, Option<usize>); 7] = [
            ("single column", LETTER, single_column_body(8), Some(1)),
            ("two column", LETTER, two_column_body(6), Some(2)),
            (
                "quarter-turn rotated",
                sideways,
                single_column_body(8),
                Some(1),
            ),
            (
                "half-turned two column",
                half_turned,
                two_column_body(6),
                Some(2),
            ),
            ("banded table", LETTER, banded_table, Some(1)),
            (
                "sideways two-column decline",
                sideways,
                two_column_body(6),
                None,
            ),
            ("dense grid decline", LETTER, dense_grid, None),
        ];
        for (label, frame, spans, expected_columns) in cases {
            let full = analyze_page_spans(&frame, &spans).map(|analysis| analysis.columns);
            let columns_only = analyze_page_columns(&frame, &spans);
            assert_eq!(columns_only, full, "{label}");
            assert_eq!(
                columns_only.map(|columns| columns.column_count),
                expected_columns,
                "{label}: the fixture exercises the intended verdict"
            );
        }
    }

    #[test]
    fn a_verified_two_column_page_reports_the_gutter_and_reads_column_by_column() {
        let mut spans = two_column_body(6);
        // Spans are placed below the banner; the banner leads the permutation.
        spans.insert(
            0,
            run(
                "page heading across the whole text block",
                50.0,
                720.0,
                400.0,
            ),
        );

        let analysis = analyze_page_spans(&LETTER, &spans).expect("a two-column page");
        assert_eq!(analysis.columns.column_count, 2);
        assert_eq!(analysis.columns.gutter, Some((250.0, 320.0)));
        assert_eq!(analysis.columns.left_line_count, 6);
        assert_eq!(analysis.columns.right_line_count, 6);
        assert_eq!(
            analysis.columns.vertical_overlap_ratio,
            Some(1.0),
            "both columns run the same height"
        );
        assert!(
            analysis
                .columns
                .crossing_ratio
                .is_some_and(|ratio| ratio > 0.0)
        );
        assert_full_permutation(&analysis.visual_order, spans.len());
        assert_eq!(
            analysis.visual_order,
            vec![0, 1, 3, 5, 7, 9, 11, 2, 4, 6, 8, 10, 12],
            "banner, then column one top to bottom, then column two"
        );
    }

    #[test]
    fn a_tight_gutter_still_reads_as_two_columns() {
        // 18 pt, 13.6 pt (InDesign/sub-14 pt), and 10 pt (LaTeX default)
        // gutters all clear the 9 pt corridor floor without being fused by
        // intra-row merging.
        for gutter_width in [18.0f32, 13.6, 10.0] {
            let mut spans = Vec::new();
            for row in 0..6 {
                let y = 700.0 - 12.0 * row as f32;
                spans.push(run(BODY_LINE, 50.0, y, 200.0));
                spans.push(run(BODY_LINE, 250.0 + gutter_width, y, 200.0));
            }
            let analysis = analyze_page_spans(&LETTER, &spans)
                .unwrap_or_else(|| panic!("expected two columns at {gutter_width} pt gutter"));
            assert_eq!(analysis.columns.column_count, 2, "gutter {gutter_width} pt");
            assert_eq!(
                analysis.columns.gutter,
                Some((250.0, 250.0 + gutter_width)),
                "gutter {gutter_width} pt"
            );
        }
    }

    #[test]
    fn a_sub_floor_gutter_declines_instead_of_claiming_one_column() {
        // A 7.5 pt gutter between two full body columns is narrower than the
        // 9 pt corridor floor and wider than the 6.5 pt intra-row merge cap at
        // 10 pt font size: it must decline (`None`) so callers fall back to raw
        // rather than interleaving two columns as a verified single column.
        let mut spans = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            spans.push(run(BODY_LINE, 50.0, y, 200.0));
            spans.push(run(BODY_LINE, 257.5, y, 200.0));
        }
        assert_eq!(analyze_page_spans(&LETTER, &spans), None);
        assert_eq!(render_visual_page_text(&LETTER, &spans), None);

        // A sub-floor central gap beside a confirmed right-aligned rail is
        // still rescued as a single column by `single_column_guard`.
        let mut rail_spans = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            rail_spans.push(run(BODY_LINE, 50.0, y, 200.0));
            rail_spans.push(run("12", 257.5, y, 25.0));
        }
        let rail = analyze_page_spans(&LETTER, &rail_spans).expect("narrow rail still rescues");
        assert_eq!(rail.columns.column_count, 1);
        assert_eq!(rail.columns.left_line_count, 6);

        // One wide corridor plus one narrow central-band corridor is ambiguous
        // and declines fail-closed.
        let mut mixed_corridors = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            mixed_corridors.push(run(BODY_LINE, 50.0, y, 150.0));
            mixed_corridors.push(run(BODY_LINE, 207.5, y, 150.0));
            mixed_corridors.push(run(BODY_LINE, 380.0, y, 150.0));
        }
        assert_eq!(analyze_page_spans(&LETTER, &mixed_corridors), None);

        // An off-band gap (left hanging-indent margin below 20% of content
        // width, centre = 58 < 122.4) is ignored and stays a single column.
        let mut hanging = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            hanging.push(run("•", 50.0, y, 5.0));
            hanging.push(run(BODY_LINE, 63.0, y, 200.0));
        }
        let hanging_analysis =
            analyze_page_spans(&LETTER, &hanging).expect("off-band hanging indent is one column");
        assert_eq!(hanging_analysis.columns.column_count, 1);
        assert_eq!(hanging_analysis.columns.left_line_count, 6);
    }

    #[test]
    fn a_sub_merge_cap_gutter_declines_without_false_single_column_declines() {
        // Two 150 pt columns separated by 5.6 pt (below the 6.5 pt merge cap at
        // 10 pt type) under a crossing banner: intra-row merging bridges the
        // gutter, and the unmerged raw-span check must decline rather than
        // publishing a false single-column verdict.
        let mut fused_with_banner = vec![
            run("annual review of the quarterly", 50.0, 720.0, 131.0),
            run(
                "engineering program across both columns and the appendix",
                187.0,
                720.0,
                266.0,
            ),
        ];
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            fused_with_banner.push(run(BODY_LINE, 50.0, y, 153.4));
            fused_with_banner.push(run(BODY_LINE, 209.0, y, 153.4));
        }
        assert_eq!(analyze_page_spans(&LETTER, &fused_with_banner), None);
        assert_eq!(render_visual_page_text(&LETTER, &fused_with_banner), None);

        // Two 200 pt columns separated by 5.0 pt: the fused row is 405 pt wide
        // (above the 367.2 pt banner threshold), so every merged segment is
        // flagged as a banner; the raw-span fallback still catches the corridor.
        let mut wide_fused = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            wide_fused.push(run(BODY_LINE, 50.0, y, 200.0));
            wide_fused.push(run(BODY_LINE, 255.0, y, 200.0));
        }
        assert_eq!(analyze_page_spans(&LETTER, &wide_fused), None);

        // A genuine single-column page with an aligned word-space gap between
        // short runs (neither side clears the column body floor) stays one column.
        let mut short_split = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            short_split.push(sized_run("engineering", 72.0, y, 64.7, 12.0));
            short_split.push(sized_run("super word", 141.0, y, 43.7, 12.0));
        }
        let split_analysis =
            analyze_page_spans(&LETTER, &short_split).expect("short split words stay one column");
        assert_eq!(split_analysis.columns.column_count, 1);
        assert_eq!(split_analysis.columns.left_line_count, 6);

        // A narrow rail fused 5.0 pt beside prose stays a single column.
        let mut fused_rail = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            fused_rail.push(run(BODY_LINE, 50.0, y, 200.0));
            fused_rail.push(run("12", 255.0, y, 25.0));
        }
        let rail_analysis =
            analyze_page_spans(&LETTER, &fused_rail).expect("narrow fused rail stays one column");
        assert_eq!(rail_analysis.columns.column_count, 1);
        assert_eq!(rail_analysis.columns.left_line_count, 6);
    }

    #[test]
    fn banner_bearing_single_column_reports_identical_line_count_on_empty_and_guard_paths() {
        // Multi-span banner (2 runs 5 pt apart -> 1 crossing row) + 6 body rows
        // clears the 8-span floor on both paths and reports 7 rows on both.
        let mut no_corridor = vec![
            run("page heading across the", 50.0, 720.0, 220.0),
            run("whole text block", 275.0, 720.0, 175.0),
        ];
        for row in 0..6 {
            no_corridor.push(run(BODY_LINE, 50.0, 700.0 - 12.0 * row as f32, 300.0));
        }
        let empty_path =
            analyze_page_spans(&LETTER, &no_corridor).expect("banner + body is one column");
        assert_eq!(empty_path.columns.column_count, 1);
        assert_eq!(empty_path.columns.left_line_count, 7);

        // Same banner + 6 body rows with a right-aligned rail (guard path) -> 7 body rows.
        let mut with_rail = no_corridor;
        for row in 0..6 {
            with_rail.push(run("12", 560.0, 700.0 - 12.0 * row as f32, 25.0));
        }
        let guard_path =
            analyze_page_spans(&LETTER, &with_rail).expect("banner + rail is one column");
        assert_eq!(guard_path.columns.column_count, 1);
        assert_eq!(
            guard_path.columns.left_line_count, empty_path.columns.left_line_count,
            "banner-bearing single-column pages must report the same left_line_count on both paths"
        );
    }

    #[test]
    fn every_two_column_validation_gate_rejects_a_targeted_fixture() {
        // Control: symmetric 6-row two-column page passes all gates.
        let control = analyze_page_spans(&LETTER, &two_column_body(6))
            .expect("baseline two-column page must accept");
        assert_eq!(control.columns.column_count, 2);

        // 1. MIN_SIDE_ROWS (< 3 rows on one side; right is body-sized so rail guard declines).
        let mut few_rows = Vec::new();
        for row in 0..6 {
            few_rows.push(run(BODY_LINE, 50.0, 700.0 - 12.0 * row as f32, 200.0));
        }
        for row in 0..2 {
            few_rows.push(run(BODY_LINE, 320.0, 700.0 - 12.0 * row as f32, 200.0));
        }

        // 2. MIN_SIDE_ALPHA_CHARS (left has 6 rows = 156 alpha, right has 3 rows of 26 = 78 < 80,
        //    aligned at top/mid/bottom so overlap = 1.0, line balance = 0.50 >= 0.25, median = 26 >= 20,
        //    width = 200 >= 60, and right alpha share = 78/234 = 0.33 so rail guard declines).
        let mut low_side_alpha = Vec::new();
        for row in 0..6 {
            low_side_alpha.push(run(BODY_LINE, 50.0, 700.0 - 12.0 * row as f32, 200.0));
        }
        for row in [0usize, 2, 5] {
            low_side_alpha.push(run(BODY_LINE, 320.0, 700.0 - 12.0 * row as f32, 200.0));
        }

        // 3. MIN_SIDE_MEDIAN_ALPHA_CHARS (6 rows of 18 alpha chars = 108 >= 80, width 200 >= 60,
        //    symmetric so all balances = 1.0 and rail guard declines, only median 18 < 20 fails).
        let short_line = "quarterly engineer"; // 17 alpha chars, 17 < 20, 6 * 17 = 102 >= 80
        let mut low_median_alpha = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            low_median_alpha.push(run(short_line, 50.0, y, 200.0));
            low_median_alpha.push(run(short_line, 320.0, y, 200.0));
        }

        // 4. MIN_SIDE_MEDIAN_WIDTH_PT (6 rows of BODY_LINE at 55 pt width < 60 pt on both sides;
        //    all counts/balances/overlap clear, only median width fails).
        let mut narrow_width = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            narrow_width.push(run(BODY_LINE, 50.0, y, 55.0));
            narrow_width.push(run(BODY_LINE, 320.0, y, 55.0));
        }

        // 5. MIN_LINE_BALANCE (13 left rows vs 3 right rows -> 3/13 = 0.231 < 0.25;
        //    right rows carry 30 alpha chars each = 90 >= 80, overlap = 1.0, char balance = 90/338 = 0.266 >= 0.20,
        //    width balance = 1.0, prose share = 338/428 = 0.79 < 0.80 so rail guard declines).
        let mut line_imbalance = Vec::new();
        for row in 0..13 {
            line_imbalance.push(run(BODY_LINE, 50.0, 700.0 - 12.0 * row as f32, 200.0));
        }
        let dense_line = "quarterly engineering report data"; // 30 alpha chars
        for row in [0usize, 6, 12] {
            line_imbalance.push(run(dense_line, 320.0, 700.0 - 12.0 * row as f32, 200.0));
        }

        // 6. MIN_CHAR_BALANCE (left 6 rows * 110 alpha = 660, right 6 rows * 20 alpha = 120;
        //    120/660 = 0.182 < 0.20; all other floors pass; right has 20 chars >= MAX_RAIL_CHARS_PER_ROW
        //    so rail guard declines).
        let long_left = "quarterly engineering report covering architecture documentation analysis verification benchmarks summary reviews"; // 104 alpha
        let min_right = "engineeringanalysisx"; // 20 alpha, 20 chars
        let mut char_imbalance = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            char_imbalance.push(run(long_left, 50.0, y, 200.0));
            char_imbalance.push(run(min_right, 320.0, y, 200.0));
        }

        // 7. MIN_WIDTH_BALANCE (left width 250 pt vs right width 60 pt -> 60/250 = 0.24 < 0.25;
        //    both sides clear 60 pt floor and carry BODY_LINE so alpha/line/overlap are 1.0).
        let mut width_imbalance = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            width_imbalance.push(run(BODY_LINE, 50.0, y, 250.0));
            width_imbalance.push(run(BODY_LINE, 360.0, y, 60.0));
        }

        // 8. MIN_VERTICAL_OVERLAP (left at y=700..640, right at y=630..570 -> overlap = 0.0 <= 0.50).
        let mut low_overlap = Vec::new();
        for row in 0..6 {
            low_overlap.push(run(BODY_LINE, 50.0, 700.0 - 12.0 * row as f32, 200.0));
            low_overlap.push(run(BODY_LINE, 320.0, 620.0 - 12.0 * row as f32, 200.0));
        }

        // 9. MAX_CROSSING_RATIO (6 two-column rows = 312 alpha + 4 banner rows * 32 alpha = 128 alpha;
        //    crossing_ratio = 128/440 = 0.291 > 0.25).
        let mut heavy_crossing = two_column_body(6);
        for banner in 0..4 {
            heavy_crossing.push(run(
                "annual quarterly engineering program review",
                50.0,
                760.0 - 12.0 * banner as f32,
                400.0,
            ));
        }

        // 10. crossing_rows_mix_body (crossing row carrying >= 20 alpha narrow segments on BOTH
        //     sides of the gutter centre = 285.0, while crossing_ratio = 78/390 = 0.20 <= 0.25).
        let mut mixed_crossing = two_column_body(6);
        mixed_crossing.push(run(BODY_LINE, 10.0, 720.0, 100.0));
        mixed_crossing.push(run(BODY_LINE, 120.0, 720.0, 370.0));
        // Control: with only one side's narrow run beside the banner, the page accepts.
        assert_eq!(
            analyze_page_spans(&LETTER, &mixed_crossing)
                .expect("one-sided narrow run beside a banner does not mix both body sides")
                .columns
                .column_count,
            2
        );
        mixed_crossing.push(run(BODY_LINE, 500.0, 720.0, 100.0));

        let cases: [(&str, Vec<SpanInput<'static>>); 10] = [
            ("MIN_SIDE_ROWS", few_rows),
            ("MIN_SIDE_ALPHA_CHARS", low_side_alpha),
            ("MIN_SIDE_MEDIAN_ALPHA_CHARS", low_median_alpha),
            ("MIN_SIDE_MEDIAN_WIDTH_PT", narrow_width),
            ("MIN_LINE_BALANCE", line_imbalance),
            ("MIN_CHAR_BALANCE", char_imbalance),
            ("MIN_WIDTH_BALANCE", width_imbalance),
            ("MIN_VERTICAL_OVERLAP", low_overlap),
            ("MAX_CROSSING_RATIO", heavy_crossing),
            ("crossing_rows_mix_body", mixed_crossing),
        ];
        for (gate, spans) in cases {
            assert_eq!(
                analyze_page_spans(&LETTER, &spans),
                None,
                "gate {gate} must reject its targeted fixture"
            );
        }
    }

    #[test]
    fn a_multi_span_banner_flushes_both_columns_before_it_appears() {
        // One logical title split into two runs 5 pt apart: the row merge
        // fuses them into a single crossing band.
        let mut spans = two_column_body(6);
        spans.insert(0, run("page heading across the", 50.0, 720.0, 220.0));
        spans.insert(1, run("whole text block", 275.0, 720.0, 175.0));

        let analysis = analyze_page_spans(&LETTER, &spans).expect("a two-column page");
        assert_eq!(analysis.columns.column_count, 2);
        assert_full_permutation(&analysis.visual_order, spans.len());
        assert_eq!(
            analysis.visual_order,
            vec![0, 1, 2, 4, 6, 8, 10, 12, 3, 5, 7, 9, 11, 13],
            "both banner runs first, then column one, then column two"
        );
    }

    #[test]
    fn a_mid_page_banner_flushes_the_preceding_columns_before_it_appears() {
        let mut spans = two_column_body(6);
        spans.push(run("page heading across the", 50.0, 680.0, 220.0));
        spans.push(run("whole text block", 275.0, 680.0, 175.0));

        let analysis = analyze_page_spans(&LETTER, &spans).expect("a two-column page");
        assert_eq!(analysis.columns.column_count, 2);
        assert_full_permutation(&analysis.visual_order, spans.len());
        assert_eq!(
            analysis.visual_order,
            vec![0, 2, 1, 3, 12, 13, 4, 6, 8, 10, 5, 7, 9, 11],
            "each accumulated column flushes before the banner; later columns follow it"
        );
    }

    #[test]
    fn a_single_column_page_of_full_width_lines_is_verified_as_one_column() {
        let spans = single_column_body(8);
        let analysis = analyze_page_spans(&LETTER, &spans).expect("a single column");
        assert_eq!(analysis.columns.column_count, 1);
        assert_eq!(analysis.columns.gutter, None);
        assert_eq!(analysis.columns.left_line_count, 8);
        assert_eq!(analysis.columns.right_line_count, 0);
        assert_eq!(analysis.columns.vertical_overlap_ratio, None);
        assert_eq!(analysis.columns.crossing_ratio, None);
        assert_eq!(analysis.visual_order, vec![0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn a_single_column_page_of_short_lines_is_verified_as_one_column() {
        // No corridor exists inside one column of short lines either.
        let spans: Vec<SpanInput<'static>> = (0..8)
            .map(|row| run(BODY_LINE, 72.0, 700.0 - 12.0 * row as f32, 200.0))
            .collect();
        let analysis = analyze_page_spans(&LETTER, &spans).expect("a single column");
        assert_eq!(analysis.columns.column_count, 1);
        assert_eq!(analysis.columns.left_line_count, 8);
    }

    #[test]
    fn a_right_aligned_rail_is_a_single_column_with_each_value_beside_its_entry() {
        // Prose on the left, page numbers against the right margin on the same
        // baselines: a failed two-column candidate that is a rail, not a
        // second column.
        let mut spans = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            spans.push(run(BODY_LINE, 50.0, y, 300.0));
            spans.push(run("12", 560.0, y, 25.0));
        }
        let analysis = analyze_page_spans(&LETTER, &spans).expect("a rail is not two columns");
        assert_eq!(analysis.columns.column_count, 1);
        assert_eq!(analysis.columns.gutter, None);
        assert_eq!(
            analysis.columns.left_line_count, 6,
            "the prose rows are the body"
        );
        assert_eq!(
            analysis.visual_order,
            vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            "each row is emitted left to right, keeping the value beside its entry"
        );
    }

    #[test]
    fn an_indented_marker_column_is_a_single_column_whatever_its_baselines() {
        // Three list items of three wrapped lines each, with the markers set
        // 4 pt off the text baselines (a vertically centred bullet): the rail
        // rule cannot claim them, the standalone-marker rule does.
        let text_baselines = [
            700.0f32, 688.0, 676.0, 660.0, 648.0, 636.0, 620.0, 608.0, 596.0,
        ];
        for marker in ["•", "1.", "1)", "(1)", "a)", "(a)"] {
            let mut spans: Vec<SpanInput<'static>> = text_baselines
                .iter()
                .map(|&y| run(BODY_LINE, 200.0, y, 300.0))
                .collect();
            for y in [684.0f32, 644.0, 604.0] {
                spans.push(run(marker, 180.0, y, 6.0));
            }
            let analysis =
                analyze_page_spans(&LETTER, &spans).expect("a marker column is one column");
            assert_eq!(analysis.columns.column_count, 1, "marker {marker:?}");
            assert_eq!(
                analysis.columns.left_line_count, 12,
                "marker {marker:?}: nine prose rows and three offset marker rows"
            );
            assert_full_permutation(&analysis.visual_order, spans.len());
            assert_eq!(
                analysis.visual_order,
                vec![0, 1, 9, 2, 3, 4, 10, 5, 6, 7, 11, 8],
                "marker {marker:?}: rows top to bottom, left to right"
            );
        }
    }

    #[test]
    fn bare_numbers_do_not_qualify_as_an_ordered_marker_column() {
        let text_baselines = [
            700.0f32, 688.0, 676.0, 660.0, 648.0, 636.0, 620.0, 608.0, 596.0,
        ];
        let mut spans: Vec<SpanInput<'static>> = text_baselines
            .iter()
            .map(|&y| run(BODY_LINE, 200.0, y, 300.0))
            .collect();
        for y in [684.0f32, 644.0, 604.0] {
            spans.push(run("2026", 160.0, y, 20.0));
        }

        assert_eq!(
            analyze_page_spans(&LETTER, &spans),
            None,
            "an unadorned year is not a list marker, and the offset rows are not an aligned rail"
        );
    }

    #[test]
    fn a_failed_candidate_that_is_no_rail_yields_no_layout() {
        // A narrow right run of body-sized prose under the three-row floor:
        // neither a second column nor a rail, so the page reports nothing
        // rather than guessing a single column.
        let mut spans = Vec::new();
        for row in 0..6 {
            spans.push(run(BODY_LINE, 50.0, 700.0 - 12.0 * row as f32, 300.0));
        }
        for row in 0..2 {
            spans.push(run(
                "the quarterly engineering report covers documentation review analysis summaries",
                402.0,
                700.0 - 12.0 * row as f32,
                300.0,
            ));
        }
        assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    }

    #[test]
    fn a_quarter_turned_page_reads_one_flow_in_its_own_frame() {
        // Horizontal text on a /Rotate 90 page reads sideways on the display, so
        // the page's own reading frame is the raw one: the same runs analyze to
        // the same single column, and render the same text, as on an upright
        // page.
        let rotated = PdfPageFrame {
            visible: LETTER.visible,
            rotation: 90,
        };
        let spans = single_column_body(8);
        let analysis = analyze_page_spans(&rotated, &spans).expect("a sideways page still reads");
        assert_eq!(analysis.columns.column_count, 1);
        assert_eq!(analysis.columns.gutter, None);
        assert_eq!(analysis.columns.left_line_count, 8);
        assert_eq!(analysis.visual_order, (0..8).collect::<Vec<usize>>());
        assert_eq!(
            render_visual_page_text(&rotated, &spans),
            render_visual_page_text(&LETTER, &spans),
            "the page turn does not change the text a reader takes in"
        );
    }

    #[test]
    fn sideways_two_column_prose_declines_because_a_quarter_turn_has_no_gutter() {
        for rotation in [90, 270] {
            let rotated = PdfPageFrame {
                visible: LETTER.visible,
                rotation,
            };
            assert_eq!(
                analyze_page_spans(&rotated, &two_column_body(6)),
                None,
                "a {rotation} degree page cannot publish a render-X gutter"
            );
            assert_eq!(render_visual_page_text(&rotated, &two_column_body(6)), None);
        }
    }

    #[test]
    fn a_half_turned_page_reports_the_mirrored_gutter_and_swapped_counts() {
        // Six rows in the reading-left column, five in the reading-right one.
        let mut spans = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            spans.push(run(BODY_LINE, 50.0, y, 200.0));
            if row < 5 {
                spans.push(run(BODY_LINE, 320.0, y, 200.0));
            }
        }
        let upright = analyze_page_spans(&LETTER, &spans).expect("a two-column page");
        assert_eq!(upright.columns.gutter, Some((250.0, 320.0)));
        assert_eq!(upright.columns.left_line_count, 6);
        assert_eq!(upright.columns.right_line_count, 5);

        let upside_down = PdfPageFrame {
            visible: LETTER.visible,
            rotation: 180,
        };
        let turned = analyze_page_spans(&upside_down, &spans).expect("a half turn reads too");
        assert_eq!(
            turned.columns.gutter,
            Some((612.0 - 320.0, 612.0 - 250.0)),
            "the corridor is published in render-X, where the reading-left column is on the right"
        );
        assert_eq!(turned.columns.left_line_count, 5, "render-left rows");
        assert_eq!(turned.columns.right_line_count, 6, "render-right rows");
        assert_eq!(
            turned.visual_order, upright.visual_order,
            "a half turn does not reorder the reading frame's own columns"
        );
        assert_eq!(
            render_visual_page_text(&upside_down, &spans),
            render_visual_page_text(&LETTER, &spans),
        );
    }

    /// The inverse projection the rotated fixtures place their runs with: a
    /// fixture states where a run must read, not where it is drawn.
    use super::frames::emitted_box;

    #[test]
    fn every_cardinal_page_and_content_pair_reads_a_one_flow_page() {
        // The same eight rows of prose, read in the local upright frame of each
        // of the sixteen cardinal page/content pairs. The fixture states where
        // the rows read and the projection places them on the page, so the
        // assertion is that the detector recovers exactly that layout.
        let local_rows: Vec<(f32, f32, f32, f32)> = (0..8)
            .map(|row| (50.0, 500.0 - 12.0 * row as f32, 200.0, BODY_FONT_PT))
            .collect();
        let upright: Vec<SpanInput<'static>> = local_rows
            .iter()
            .map(|&(_, y, _, _)| run(BODY_LINE, 50.0, y, 200.0))
            .collect();
        let expected_text = render_visual_page_text(&LETTER, &upright).expect("a single column");
        assert_eq!(expected_text.lines().count(), 8);

        for page_rotation in [0, 90, 180, 270] {
            for content_rotation in [0, 90, 180, 270] {
                let frame = PdfPageFrame {
                    visible: LETTER.visible,
                    rotation: page_rotation,
                };
                let spans: Vec<SpanInput<'static>> = local_rows
                    .iter()
                    .map(|&(x, y, width, height)| SpanInput {
                        bbox: emitted_box(
                            (x, y, width, height),
                            (612.0, 792.0),
                            page_rotation,
                            content_rotation,
                        ),
                        rotation_degrees: content_rotation as f32,
                        ..run(BODY_LINE, x, y, width)
                    })
                    .collect();
                let label = format!("page {page_rotation}, content {content_rotation}");
                let analysis = analyze_page_spans(&frame, &spans)
                    .unwrap_or_else(|| panic!("{label}: the rows must read as one flow"));
                assert_eq!(analysis.columns.column_count, 1, "{label}");
                assert_eq!(analysis.columns.gutter, None, "{label}");
                assert_eq!(analysis.columns.left_line_count, 8, "{label}");
                assert_eq!(
                    analysis.visual_order,
                    (0..8).collect::<Vec<usize>>(),
                    "{label}"
                );
                assert_full_permutation(&analysis.visual_order, spans.len());
                assert_eq!(
                    render_visual_page_text(&frame, &spans).as_deref(),
                    Some(expected_text.as_str()),
                    "{label}: the reading frame's own text"
                );
            }
        }
    }

    #[test]
    fn a_cropped_page_frames_its_columns_in_visible_space() {
        // A smaller, non-square visible extent (360 x 300) clips off-crop runs
        // to the tail and mirrors or swaps rotated gutters against its own
        // dimensions rather than Letter's.
        let crop_extent = (360.0, 300.0);
        let mut spans = Vec::new();
        for row in 0..6 {
            let y = 240.0 - 12.0 * row as f32;
            spans.push(run(BODY_LINE, 20.0, y, 130.0));
            if row < 5 {
                spans.push(run(BODY_LINE, 180.0, y, 150.0));
            }
        }
        // Two off-crop runs: one left of the crop origin (negative visible x)
        // and one right of the 360 pt crop edge (still inside Letter's 612 pt).
        let off_left = spans.len();
        spans.push(run("margin note left", -90.0, 240.0, 60.0));
        let off_right = spans.len();
        spans.push(run(BODY_LINE, 400.0, 240.0, 140.0));

        let upright = analyze_page_spans(
            &PdfPageFrame {
                visible: crop_extent,
                rotation: 0,
            },
            &spans,
        )
        .expect("cropped upright two-column page");
        assert_eq!(upright.columns.column_count, 2);
        assert_eq!(upright.columns.gutter, Some((150.0, 180.0)));
        assert_eq!(upright.columns.left_line_count, 6);
        assert_eq!(upright.columns.right_line_count, 5);
        assert_full_permutation(&upright.visual_order, spans.len());
        assert_eq!(
            &upright.visual_order[11..],
            &[off_left, off_right],
            "off-crop spans stay out of the body columns and tail the order"
        );

        let turned_180 = analyze_page_spans(
            &PdfPageFrame {
                visible: crop_extent,
                rotation: 180,
            },
            &spans,
        )
        .expect("cropped half-turned two-column page");
        assert_eq!(turned_180.columns.column_count, 2);
        assert_eq!(
            turned_180.columns.gutter,
            Some((360.0 - 180.0, 360.0 - 150.0)),
            "180-degree gutter mirrors across the 360 pt crop width"
        );
        assert_eq!(turned_180.columns.left_line_count, 5);
        assert_eq!(turned_180.columns.right_line_count, 6);
        assert_eq!(turned_180.visual_order, upright.visual_order);

        // Quarter-turned viewer-upright columns in the swapped 300 x 360
        // display frame, plus a run at display x = 320 (outside 300, inside
        // 360) that must clip off-page on both 90 and 270 turns.
        for rotation in [90, 270] {
            let mut rotated_spans = Vec::new();
            for row in 0..6 {
                let y = 300.0 - 12.0 * row as f32;
                rotated_spans.push(turned_run(
                    BODY_LINE,
                    emitted_box(
                        (15.0, y, 110.0, BODY_FONT_PT),
                        crop_extent,
                        rotation,
                        rotation,
                    ),
                    rotation as f32,
                ));
                if row < 5 {
                    rotated_spans.push(turned_run(
                        BODY_LINE,
                        emitted_box(
                            (155.0, y, 130.0, BODY_FONT_PT),
                            crop_extent,
                            rotation,
                            rotation,
                        ),
                        rotation as f32,
                    ));
                }
            }
            let off_display_right = rotated_spans.len();
            rotated_spans.push(turned_run(
                BODY_LINE,
                emitted_box(
                    (320.0, 300.0, 60.0, BODY_FONT_PT),
                    crop_extent,
                    rotation,
                    rotation,
                ),
                rotation as f32,
            ));

            let analysis = analyze_page_spans(
                &PdfPageFrame {
                    visible: crop_extent,
                    rotation,
                },
                &rotated_spans,
            )
            .unwrap_or_else(|| panic!("{rotation} degrees: cropped viewer-upright columns"));
            assert_eq!(analysis.columns.column_count, 2, "{rotation} degrees");
            assert_eq!(
                analysis.columns.gutter,
                Some((125.0, 155.0)),
                "{rotation} degrees: gutter sits in swapped 300 x 360 display space"
            );
            assert_eq!(analysis.columns.left_line_count, 6, "{rotation} degrees");
            assert_eq!(analysis.columns.right_line_count, 5, "{rotation} degrees");
            assert_full_permutation(&analysis.visual_order, rotated_spans.len());
            assert_eq!(
                analysis.visual_order.last(),
                Some(&off_display_right),
                "{rotation} degrees: run past the 300 pt swapped display width clips off-page"
            );
        }
    }

    /// One run drawn at `content_rotation` whose raw box is `bbox`.
    fn turned_run(
        text: &'static str,
        bbox: (f32, f32, f32, f32),
        content_rotation: f32,
    ) -> SpanInput<'static> {
        SpanInput {
            bbox,
            rotation_degrees: content_rotation,
            ..run(text, bbox.0, bbox.1, bbox.2)
        }
    }

    /// A sideways page of eight prose rows: drawn at 90 degrees, reading as one
    /// column of 12 pt pitch in its own upright frame.
    fn sideways_body() -> Vec<SpanInput<'static>> {
        (0..8)
            .map(|row| {
                let local_y = 500.0 - 12.0 * row as f32;
                turned_run(
                    BODY_LINE,
                    emitted_box((50.0, local_y, 200.0, BODY_FONT_PT), (612.0, 792.0), 0, 90),
                    90.0,
                )
            })
            .collect()
    }

    #[test]
    fn a_sideways_folio_above_the_body_reads_first() {
        let mut spans = single_column_body(8);
        // A 90 degree page number in the top margin: as wide as the body above
        // it is tall, and clear of it vertically.
        spans.push(turned_run(
            "Page 1",
            (300.0, 720.0, 40.0, BODY_FONT_PT),
            90.0,
        ));

        let analysis = analyze_page_spans(&LETTER, &spans).expect("a folio frame is not the body");
        assert_eq!(analysis.columns.column_count, 1);
        assert_eq!(
            analysis.columns.left_line_count, 9,
            "the minor frame's own row reads with the body's eight"
        );
        assert_eq!(analysis.visual_order[0], 8, "the frame above reads first");
        assert_full_permutation(&analysis.visual_order, spans.len());
        let text = render_visual_page_text(&LETTER, &spans).expect("the page reads");
        assert!(
            text.starts_with("Page 1\n\nquarterly"),
            "the folio opens its own block: {text:?}"
        );
    }

    #[test]
    fn a_sideways_margin_stamp_beside_two_column_prose_reads_last() {
        let mut spans = two_column_body(6);
        // A vertical arXiv-style stamp in the right margin: sideways ink whose
        // physical box sits clear of both columns in x.
        spans.push(turned_run("arXiv:2401", (600.0, 400.0, 60.0, 8.0), 90.0));

        let analysis =
            analyze_page_spans(&LETTER, &spans).expect("a margin stamp is not a third flow");
        assert_eq!(analysis.columns.column_count, 2);
        assert_eq!(analysis.columns.gutter, Some((250.0, 320.0)));
        assert_eq!(analysis.columns.left_line_count, 6);
        assert_eq!(analysis.columns.right_line_count, 6);
        assert!(
            analysis
                .columns
                .crossing_ratio
                .is_some_and(|ratio| ratio > 0.0 && ratio < MAX_CROSSING_RATIO),
            "the stamp counts as crossing text without swamping the columns"
        );
        assert_eq!(
            analysis.visual_order.last(),
            Some(&12),
            "a margin rail reads after the body it sits beside"
        );
        assert_full_permutation(&analysis.visual_order, spans.len());
        let text = render_visual_page_text(&LETTER, &spans).expect("the page reads");
        assert!(
            text.ends_with("\n\narXiv:2401"),
            "the stamp closes the page: {text:?}"
        );
    }

    #[test]
    fn an_upright_title_above_a_sideways_body_reads_first() {
        let mut spans = sideways_body();
        spans.push(run("Quarterly Review", 72.0, 600.0, 300.0));

        let analysis =
            analyze_page_spans(&LETTER, &spans).expect("an upright title frame is disjoint");
        assert_eq!(analysis.columns.column_count, 1);
        assert_eq!(analysis.columns.gutter, None);
        assert_eq!(
            analysis.columns.left_line_count, 9,
            "the title's row reads with the sideways body's eight"
        );
        assert_eq!(
            analysis.visual_order[0], 8,
            "the title reads before the body"
        );
        assert_full_permutation(&analysis.visual_order, spans.len());
        let text = render_visual_page_text(&LETTER, &spans).expect("the page reads");
        assert!(
            text.starts_with("Quarterly Review\n\n"),
            "the title opens the page: {text:?}"
        );
    }

    #[test]
    fn minor_frames_do_not_take_prose_heading_breaks() {
        let mut spans = single_column_body(8);
        for (text, local, font_size) in [
            ("annual review", (740.0, 312.0, 40.0, 14.0), 14.0),
            ("quarterly report", (728.0, 300.0, 40.0, 16.0), 16.0),
        ] {
            let bbox = emitted_box(local, (612.0, 792.0), 0, 90);
            spans.push(SpanInput {
                font_size,
                ..turned_run(text, bbox, 90.0)
            });
        }

        let visual = render_visual_page_text(&LETTER, &spans).expect("the minor frame reads");
        assert!(
            visual.starts_with("annual review\nquarterly report\n\n"),
            "the minor rows share one visual block: {visual:?}"
        );
        assert_eq!(
            render_paragraph_page_text(&LETTER, &spans).as_deref(),
            Some(visual.as_str()),
            "minor frames take no prose heading heuristics"
        );
    }

    #[test]
    fn a_rotated_label_inside_the_body_frame_yields_no_layout() {
        // Straddling the body on both axes: a rotated table header or a chart
        // label, whose place in the reading order would be a guess.
        let mut spans = single_column_body(8);
        spans.push(turned_run(
            BODY_LINE,
            (300.0, 640.0, 100.0, BODY_FONT_PT),
            90.0,
        ));
        assert_eq!(analyze_page_spans(&LETTER, &spans), None);
        assert_eq!(render_visual_page_text(&LETTER, &spans), None);
    }

    #[test]
    fn disjoint_minor_frames_read_above_below_and_beside_the_body() {
        let mut spans = single_column_body(8);
        spans.push(turned_run(
            "Page 1",
            (300.0, 720.0, 40.0, BODY_FONT_PT),
            90.0,
        ));
        spans.push(turned_run(
            "Page 2",
            (200.0, 580.0, 40.0, BODY_FONT_PT),
            180.0,
        ));
        spans.push(turned_run("arXiv:2401", (580.0, 500.0, 60.0, 8.0), 270.0));

        let analysis = analyze_page_spans(&LETTER, &spans)
            .expect("several pairwise-disjoint minor frames still read");
        assert_eq!(analysis.columns.column_count, 1);
        assert_eq!(analysis.columns.left_line_count, 11);
        assert_eq!(
            analysis.visual_order,
            vec![8, 0, 1, 2, 3, 4, 5, 6, 7, 9, 10],
            "the frame above, then the body, then the lower folio and margin stamp"
        );
        assert_full_permutation(&analysis.visual_order, spans.len());
        let body = [BODY_LINE; 8].join("\n");
        assert_eq!(
            render_visual_page_text(&LETTER, &spans).as_deref(),
            Some(format!("Page 1\n\n{body}\n\nPage 2\n\narXiv:2401").as_str())
        );
    }

    #[test]
    fn overlapping_minor_frames_yield_no_layout() {
        let mut spans = single_column_body(8);
        // Both frames clear the body vertically, but their display boxes share
        // area at x = 295..300, y = 730..740.
        spans.push(turned_run(
            "Page 1",
            (300.0, 720.0, 40.0, BODY_FONT_PT),
            90.0,
        ));
        spans.push(turned_run(
            "Page 2",
            (325.0, 740.0, 30.0, BODY_FONT_PT),
            180.0,
        ));

        assert_eq!(analyze_page_spans(&LETTER, &spans), None);
        assert_eq!(render_visual_page_text(&LETTER, &spans), None);
    }

    #[test]
    fn two_substantial_orientation_frames_yield_no_layout() {
        // An upright body and a sideways one, clear of each other: two pages'
        // worth of text, so there is no single reading order to publish.
        let mut spans = single_column_body(8);
        spans.extend(sideways_body());
        assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    }

    #[test]
    fn a_mirrored_run_yields_no_layout_while_a_mirrored_artifact_does_not() {
        let mut spans = two_column_body(6);
        let mirror = SpanInput {
            is_mirrored: true,
            ..run(BODY_LINE, 50.0, 600.0, 200.0)
        };
        spans.push(mirror);
        assert_eq!(
            analyze_page_spans(&LETTER, &spans),
            None,
            "a reflected run has no upright reading frame"
        );

        // Page furniture is read as it is drawn, reflected or not.
        let artifact = SpanInput {
            is_mirrored: true,
            is_furniture: true,
            ..run(BODY_LINE, 50.0, 600.0, 200.0)
        };
        let mut spans = two_column_body(6);
        spans.push(artifact);
        let analysis = analyze_page_spans(&LETTER, &spans).expect("furniture is not body flow");
        assert_eq!(analysis.visual_order.last(), Some(&12));
    }

    #[test]
    fn mixed_frames_read_the_same_page_whatever_the_engine_span_order() {
        // The permutation is a function of the geometry, with the engine's order
        // only breaking exact ties, so a producer that emits the same page in
        // another order must read the same way.
        let folio_page = || {
            let mut spans = single_column_body(8);
            spans.push(turned_run(
                "Page 1",
                (300.0, 720.0, 40.0, BODY_FONT_PT),
                90.0,
            ));
            spans
        };
        let stamp_page = || {
            let mut spans = two_column_body(6);
            spans.push(turned_run("arXiv:2401", (600.0, 400.0, 60.0, 8.0), 90.0));
            spans
        };
        for fixture in [folio_page(), stamp_page()] {
            let forward = analyze_page_spans(&LETTER, &fixture).expect("the page reads");
            let mut reversed_spans = fixture.clone();
            reversed_spans.reverse();
            let reversed = analyze_page_spans(&LETTER, &reversed_spans).expect("the page reads");
            assert_eq!(
                reversed.columns, forward.columns,
                "the verdict is order-free"
            );
            assert_eq!(
                render_visual_page_text(&LETTER, &reversed_spans),
                render_visual_page_text(&LETTER, &fixture),
                "the text is order-free"
            );
        }
    }

    #[test]
    fn sideways_runs_join_word_boundaries_in_their_own_reading_frame() {
        // Two runs drawn at 90 degrees abut along the page's y axis, so the
        // display boxes say nothing about whether they are one word. The kern
        // rule has to read the reading frame, where the runs are 0.5 pt or 3 pt
        // apart along the writing axis.
        let rows = |gap: f32| {
            let mut spans = Vec::new();
            for row in 0..8 {
                let local_y = 500.0 - 12.0 * row as f32;
                for (text, x) in [("Hel", 50.0), ("lo", 90.0 + gap)] {
                    let local =
                        emitted_box((x, local_y, 40.0, BODY_FONT_PT), (612.0, 792.0), 0, 90);
                    spans.push(turned_run(text, local, 90.0));
                }
            }
            spans
        };
        for (gap, expected) in [(0.5, "Hello"), (3.0, "Hel lo")] {
            let text = render_visual_page_text(&LETTER, &rows(gap)).expect("the page reads");
            assert_eq!(text.lines().count(), 8, "gap {gap}");
            assert!(
                text.lines().all(|line| line == expected),
                "gap {gap}: {text:?}"
            );
        }
    }

    #[test]
    fn sideways_paragraphs_break_on_their_own_measured_margins() {
        // One indented row among seven full-measure ones: the indent opens a
        // paragraph only if the measure reads the reading frame, where the
        // indented run starts 50 pt past the body margin. Its display box is the
        // same 10 pt wide at the same offset as every other row's, so a measure
        // taken there cannot see the indent at all.
        let rows = |sideways: bool| {
            let mut spans: Vec<SpanInput<'static>> = Vec::new();
            for row in 0..8 {
                let x = if row == 3 { 100.0 } else { 50.0 };
                let y = 500.0 - 12.0 * row as f32;
                spans.push(if sideways {
                    turned_run(
                        BODY_LINE,
                        emitted_box((x, y, 200.0, BODY_FONT_PT), (612.0, 792.0), 0, 90),
                        90.0,
                    )
                } else {
                    run(BODY_LINE, x, y, 200.0)
                });
            }
            spans
        };
        let upright = render_paragraph_page_text(&LETTER, &rows(false)).expect("the page reads");
        let sideways = render_paragraph_page_text(&LETTER, &rows(true)).expect("the page reads");
        let break_after =
            |text: &str| -> usize { text.lines().take_while(|line| !line.is_empty()).count() };
        assert_eq!(
            break_after(&upright),
            3,
            "the indented fourth row opens a paragraph: {upright:?}"
        );
        assert_eq!(
            sideways, upright,
            "a sideways page breaks its paragraphs where the same page upright does"
        );
    }

    #[test]
    fn a_non_cardinal_run_yields_no_layout_while_a_rotated_artifact_does_not() {
        let mut spans = two_column_body(6);
        let mut rotated = run(BODY_LINE, 50.0, 600.0, 200.0);
        rotated.rotation_degrees = 45.0;
        spans.push(rotated);
        assert_eq!(analyze_page_spans(&LETTER, &spans), None);

        // The same run declared an artifact is page furniture, not body flow.
        let mut artifact = run(BODY_LINE, 50.0, 600.0, 200.0);
        artifact.rotation_degrees = 90.0;
        artifact.is_furniture = true;
        let mut spans = two_column_body(6);
        spans.push(artifact);
        let analysis = analyze_page_spans(&LETTER, &spans).expect("artifact runs are not rows");
        assert_eq!(analysis.columns.column_count, 2);
        assert_full_permutation(&analysis.visual_order, spans.len());
        assert_eq!(
            analysis.visual_order.last(),
            Some(&12),
            "the artifact tails the permutation in engine order"
        );
    }

    #[test]
    fn an_inked_vertical_run_yields_no_layout() {
        let mut spans = two_column_body(6);
        let mut vertical = run("tategaki", 550.0, 400.0, 24.0);
        vertical.wmode = 1;
        spans.push(vertical);
        assert_eq!(analyze_page_spans(&LETTER, &spans), None);

        // A whitespace-only run carries no ink, so its writing mode says
        // nothing about the page; it separates no row either, so it tails the
        // permutation while still appearing in it exactly once.
        let mut inkless = run("   ", 550.0, 400.0, 24.0);
        inkless.wmode = 1;
        let mut spans = two_column_body(6);
        spans.push(inkless);
        let analysis = analyze_page_spans(&LETTER, &spans).expect("inkless runs are not rows");
        assert_full_permutation(&analysis.visual_order, spans.len());
        assert_eq!(analysis.visual_order.last(), Some(&12));
    }

    #[test]
    fn non_finite_or_degenerate_geometry_yields_no_layout_without_panicking() {
        let cases: [(&str, SpanInput<'static>); 11] = [
            (
                "non-finite origin",
                SpanInput {
                    bbox: (f32::NAN, 700.0, 200.0, BODY_FONT_PT),
                    ..run(BODY_LINE, 50.0, 700.0, 200.0)
                },
            ),
            (
                "infinite extent",
                SpanInput {
                    bbox: (50.0, f32::INFINITY, 200.0, BODY_FONT_PT),
                    ..run(BODY_LINE, 50.0, 700.0, 200.0)
                },
            ),
            (
                "non-finite font size",
                SpanInput {
                    font_size: f32::NAN,
                    ..run(BODY_LINE, 50.0, 700.0, 200.0)
                },
            ),
            (
                "non-finite rotation",
                SpanInput {
                    rotation_degrees: f32::INFINITY,
                    ..run(BODY_LINE, 50.0, 700.0, 200.0)
                },
            ),
            (
                "zero width",
                SpanInput {
                    bbox: (50.0, 700.0, 0.0, BODY_FONT_PT),
                    ..run(BODY_LINE, 50.0, 700.0, 200.0)
                },
            ),
            (
                "negative width",
                SpanInput {
                    bbox: (250.0, 700.0, -200.0, BODY_FONT_PT),
                    ..run(BODY_LINE, 50.0, 700.0, 200.0)
                },
            ),
            (
                "zero height",
                SpanInput {
                    bbox: (50.0, 700.0, 200.0, 0.0),
                    ..run(BODY_LINE, 50.0, 700.0, 200.0)
                },
            ),
            (
                "negative height",
                SpanInput {
                    bbox: (50.0, 700.0, 200.0, -BODY_FONT_PT),
                    ..run(BODY_LINE, 50.0, 700.0, 200.0)
                },
            ),
            (
                "zero font size",
                SpanInput {
                    font_size: 0.0,
                    ..run(BODY_LINE, 50.0, 700.0, 200.0)
                },
            ),
            (
                "negative font size",
                SpanInput {
                    font_size: -10.0,
                    ..run(BODY_LINE, 50.0, 700.0, 200.0)
                },
            ),
            (
                "nonempty whitespace with non-finite geometry",
                SpanInput {
                    text: " ",
                    bbox: (f32::NAN, 700.0, 200.0, BODY_FONT_PT),
                    ..run(BODY_LINE, 50.0, 700.0, 200.0)
                },
            ),
        ];
        for (label, bad) in cases {
            let mut spans = two_column_body(6);
            spans.push(bad);
            assert_eq!(analyze_page_spans(&LETTER, &spans), None, "{label}");
        }
    }

    #[test]
    fn a_dense_grid_yields_no_layout() {
        // Three columns present two corridors: ambiguous, so no layout at all.
        let mut spans = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            for x in [50.0f32, 230.0, 410.0] {
                spans.push(run(BODY_LINE, x, y, 150.0));
            }
        }
        assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    }

    #[test]
    fn pages_below_the_span_and_row_floors_yield_no_layout() {
        // Four rows of two columns: eight spans (at the span floor) but only
        // four visual rows.
        assert_eq!(analyze_page_spans(&LETTER, &two_column_body(4)), None);
        // Three rows of two columns: six spans, under the span floor too.
        assert_eq!(analyze_page_spans(&LETTER, &two_column_body(3)), None);
    }

    #[test]
    fn a_page_too_narrow_for_two_columns_yields_no_layout() {
        let narrow = PdfPageFrame {
            visible: (90.0, 792.0),
            rotation: 0,
        };
        assert_eq!(analyze_page_spans(&narrow, &two_column_body(6)), None);
    }

    // --- visual-mode text -------------------------------------------------

    /// Two 10 pt runs whose boxes abut, then a gap `gap` wide between them.
    fn kerning_pair(left: &'static str, right: &'static str, gap: f32) -> Vec<SpanInput<'static>> {
        vec![
            run(left, 50.0, 700.0, 100.0),
            run(right, 150.0 + gap, 700.0, 100.0),
        ]
    }

    #[test]
    fn tightly_kerned_same_style_runs_join_without_a_space() {
        // The 10 pt body font's own upper bound is 0.15 × 10 = 1.5 pt, so a run
        // starting at or before it is the next glyph of the same word.
        for gap in [0.0, 0.5, 1.5] {
            let spans = kerning_pair("Hel", "lo", gap);
            assert_eq!(
                join_line(&[0, 1], &spans),
                "Hello",
                "a {gap} pt same-style gap is one word"
            );
        }
        // The lower bound is the overlap allowance: half the font size back is
        // still one word.
        let overlapping = kerning_pair("Hel", "lo", -5.0);
        assert_eq!(join_line(&[0, 1], &overlapping), "Hello");
    }

    #[test]
    fn wide_gaps_and_strong_overlap_separate_words() {
        // Beyond the 1.5 pt same-style bound.
        let wide = kerning_pair("quarterly", "report", 1.6);
        assert_eq!(join_line(&[0, 1], &wide), "quarterly report");
        // A run starting more than half the font size behind the previous run's
        // right edge is overlapping ink, never a kern: the space stays.
        let backstepped = kerning_pair("quarterly", "report", -5.1);
        assert_eq!(join_line(&[0, 1], &backstepped), "quarterly report");
        let backstepped_far = kerning_pair("quarterly", "report", -40.0);
        assert_eq!(join_line(&[0, 1], &backstepped_far), "quarterly report");
    }

    #[test]
    fn a_style_transition_needs_near_touching_ink_to_join() {
        // A 1.2 pt gap is inside the 14 pt run's 0.15 × 14 = 2.1 pt same-style
        // bound, but a font-size change is a style boundary: only ink within
        // the 0.5 pt style bound is trusted, so a word is not fused across it.
        let spans = vec![
            run("quarterly", 50.0, 700.0, 100.0),
            sized_run("report", 151.2, 700.0, 100.0, 14.0),
        ];
        assert_eq!(join_line(&[0, 1], &spans), "quarterly report");

        // The same gap across a bold transition, at one font size.
        let mut bold = run("quarterly", 50.0, 700.0, 100.0);
        bold.is_bold = true;
        let spans = vec![bold, run("report", 151.2, 700.0, 100.0)];
        assert_eq!(join_line(&[0, 1], &spans), "quarterly report");

        // Ink that touches stays one word whatever the style. The style-change
        // ceiling is inclusive at 0.5 pt and separates immediately above it.
        for (gap, expected) in [(0.0, "Hello"), (0.5, "Hello"), (0.6, "Hel lo")] {
            let mut bold = run("Hel", 50.0, 700.0, 100.0);
            bold.is_bold = true;
            let spans = vec![bold, sized_run("lo", 150.0 + gap, 700.0, 100.0, 14.0)];
            assert_eq!(join_line(&[0, 1], &spans), expected, "gap {gap}");
        }
    }

    #[test]
    fn boundary_whitespace_separates_and_internal_runs_canonicalize() {
        // The producer's own boundary whitespace is the separator, emitted once.
        let spans = vec![
            run("quarterly ", 50.0, 700.0, 100.0),
            run("engineering", 400.0, 700.0, 100.0),
        ];
        assert_eq!(join_line(&[0, 1], &spans), "quarterly engineering");
        let spans = vec![
            run("quarterly", 50.0, 700.0, 100.0),
            run("  engineering", 400.0, 700.0, 100.0),
        ];
        assert_eq!(join_line(&[0, 1], &spans), "quarterly engineering");

        // Internal whitespace runs become one ASCII space, whatever they were.
        let spans = [run("quarterly \t\n engineering", 50.0, 700.0, 200.0)];
        assert_eq!(join_line(&[0], &spans), "quarterly engineering");

        // The line's own edges carry no whitespace.
        let spans = [run("  quarterly engineering  ", 50.0, 700.0, 200.0)];
        assert_eq!(join_line(&[0], &spans), "quarterly engineering");
    }

    /// One row of `hel` + a producer-drawn space run + `lo` whose boxes abut
    /// `0.25 pt` apart: the geometry alone would fuse the two into `hello`.
    fn kerned_word_split_by_a_space_run(baseline: f32) -> [SpanInput<'static>; 3] {
        [
            run("hel", 50.0, baseline, 100.0),
            run(" ", 150.0, baseline, 3.336),
            run("lo", 150.25, baseline, 100.0),
        ]
    }

    #[test]
    fn a_producer_drawn_space_run_outranks_the_geometric_kern() {
        let mut spans = Vec::new();
        for row in 0..8 {
            spans.extend(kerned_word_split_by_a_space_run(700.0 - 12.0 * row as f32));
        }

        let analysis = analyze_page_spans(&LETTER, &spans).expect("a verified single column");
        assert_eq!(
            analysis.visual_order,
            (0..spans.len()).collect::<Vec<usize>>(),
            "each separator run keeps its own place between its two words"
        );

        let text = render_visual_page_text(&LETTER, &spans).expect("a verified single column");
        assert_eq!(
            text,
            ["hel lo"; 8].join("\n"),
            "the producer's own space run is the separator, not a kern"
        );
    }

    #[test]
    fn separator_on_topmost_anchor_attaches_to_mixed_baseline_row() {
        // Row 0 mixes two baselines within `row_tolerance` (3 pt at 10 pt type):
        // the leftmost span sits 2 pt below the rightmost topmost span, and the
        // whitespace separator sits on the true topmost anchor baseline.
        let mut spans = vec![
            run("hel", 50.0, 698.0, 100.0),
            run(" ", 150.0, 700.0, 3.336),
            run("lo", 150.25, 700.0, 100.0),
        ];
        for row in 1..8 {
            spans.push(run(BODY_LINE, 50.0, 700.0 - 12.0 * row as f32, 200.0));
        }

        let analysis = analyze_page_spans(&LETTER, &spans).expect("a verified single column");
        assert_eq!(analysis.columns.column_count, 1);
        assert_eq!(
            analysis.visual_order,
            (0..spans.len()).collect::<Vec<usize>>(),
            "separator on the topmost anchor stays in-order on row 0 rather than trailing"
        );

        let text = render_visual_page_text(&LETTER, &spans).expect("a verified single column");
        assert!(
            text.starts_with("hel lo\n"),
            "attached separator keeps the word boundary instead of kerning: {text:?}"
        );
    }

    #[test]
    fn a_two_column_page_keeps_each_columns_own_separator_runs() {
        // Each column's row is one long run, then the producer's own space run,
        // then a word 0.25 pt after the run's right edge: the geometry alone
        // would fuse the tail into the word before it, and a run placed on the
        // wrong side of the gutter would reorder the columns.
        let mut spans = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            for x in [50.0f32, 320.0] {
                spans.push(run(BODY_LINE, x, y, 150.0));
                spans.push(run(" ", x + 150.0, y, 3.336));
                spans.push(run("tail", x + 150.25, y, 30.0));
            }
        }

        let analysis = analyze_page_spans(&LETTER, &spans).expect("a verified two-column page");
        assert_eq!(analysis.columns.column_count, 2);
        assert_full_permutation(&analysis.visual_order, spans.len());

        let text = render_visual_page_text(&LETTER, &spans).expect("a verified two-column page");
        let line = format!("{BODY_LINE} tail");
        let column = [line.as_str(); 6].join("\n");
        assert_eq!(text, format!("{column}\n\n{column}"));
    }

    #[test]
    fn separator_runs_do_not_change_column_vertical_evidence() {
        // The columns' ink overlaps for only 10 of their 70 points, below the
        // two-column vertical-overlap floor. Large fonts on whitespace-only
        // runs must not manufacture the missing overlap: separators carry no
        // column geometry, however the producer sized them.
        let mut spans = Vec::new();
        for row in 0..6 {
            let left_y = 700.0 - 12.0 * row as f32;
            let right_y = left_y - 60.0;
            spans.push(run(BODY_LINE, 50.0, left_y, 200.0));
            spans.push(run(BODY_LINE, 320.0, right_y, 200.0));
        }
        assert_eq!(analyze_page_spans(&LETTER, &spans), None);

        for row in 0..6 {
            let left_y = 700.0 - 12.0 * row as f32;
            let right_y = left_y - 60.0;
            spans.push(SpanInput {
                bbox: (250.0, left_y, 3.336, 200.0),
                font_size: 200.0,
                ..run(" ", 250.0, left_y, 3.336)
            });
            spans.push(SpanInput {
                bbox: (520.0, right_y, 3.336, 180.0),
                font_size: 180.0,
                ..run(" ", 520.0, right_y, 3.336)
            });
        }

        assert_eq!(
            analyze_page_spans(&LETTER, &spans),
            None,
            "whitespace-only runs must not change the column verdict"
        );
    }

    #[test]
    fn a_uniform_pitch_page_renders_one_line_per_row_and_no_blank_lines() {
        let spans = single_column_body(8);
        let text = render_visual_page_text(&LETTER, &spans).expect("a verified single column");
        let expected = [BODY_LINE; 8].join("\n");
        assert_eq!(text, expected, "uniform 12 pt leading is a soft wrap");
        assert!(!text.starts_with('\n') && !text.ends_with('\n'));
    }

    #[test]
    fn a_vertical_gap_wider_than_the_pitch_opens_a_block() {
        // Six 12 pt lines, a 40 pt paragraph gap, then two more: the gap is not
        // line pitch, so it separates blocks while the rows stay soft wraps.
        let mut spans = Vec::new();
        for baseline in [700.0f32, 688.0, 676.0, 664.0, 652.0, 640.0, 600.0, 588.0] {
            spans.push(run(BODY_LINE, 72.0, baseline, 468.0));
        }
        let text = render_visual_page_text(&LETTER, &spans).expect("a verified single column");
        let expected = format!(
            "{}\n\n{}",
            [BODY_LINE; 6].join("\n"),
            [BODY_LINE; 2].join("\n")
        );
        assert_eq!(text, expected);
    }

    #[test]
    fn vertical_gap_breaks_at_one_and_a_half_times_the_body_pitch() {
        let at_break: Vec<SpanInput<'static>> =
            [700.0, 688.0, 676.0, 664.0, 646.0, 634.0, 622.0, 610.0]
                .into_iter()
                .map(|y| run(BODY_LINE, 72.0, y, 468.0))
                .collect();
        assert_eq!(
            render_paragraph(&at_break),
            format!(
                "{}\n\n{}",
                [BODY_LINE; 4].join("\n"),
                [BODY_LINE; 4].join("\n")
            ),
            "18 pt is 1.5 times the 12 pt pitch, beyond the 1.45 factor"
        );

        let below_break: Vec<SpanInput<'static>> =
            [700.0, 688.0, 676.0, 664.0, 647.0, 635.0, 623.0, 611.0]
                .into_iter()
                .map(|y| run(BODY_LINE, 72.0, y, 468.0))
                .collect();
        assert_eq!(
            render_paragraph(&below_break),
            [BODY_LINE; 8].join("\n"),
            "17 pt remains below the 17.4 pt break threshold"
        );
    }

    #[test]
    fn a_two_column_page_renders_its_banner_and_each_column_as_blocks() {
        let mut spans = two_column_body(6);
        spans.insert(
            0,
            run(
                "page heading across the whole text block",
                50.0,
                720.0,
                400.0,
            ),
        );
        let text = render_visual_page_text(&LETTER, &spans).expect("a verified two-column page");
        let column = [BODY_LINE; 6].join("\n");
        let expected = format!("page heading across the whole text block\n\n{column}\n\n{column}");
        assert_eq!(text, expected);
    }

    #[test]
    fn a_banner_wrapped_onto_two_rows_stays_one_block() {
        // A title that wrapped onto two crossing rows is one band: its own rows
        // are soft wraps, and only the band's boundaries are block breaks.
        let mut spans = vec![
            run(
                "page heading across the whole text block of",
                50.0,
                740.0,
                400.0,
            ),
            run(
                "the quarterly engineering review, continued",
                50.0,
                724.0,
                400.0,
            ),
        ];
        spans.extend(two_column_body(6));
        let text = render_visual_page_text(&LETTER, &spans).expect("a verified two-column page");
        let column = [BODY_LINE; 6].join("\n");
        assert_eq!(
            text,
            format!(
                "page heading across the whole text block of\n\
                 the quarterly engineering review, continued\n\n{column}\n\n{column}"
            )
        );
    }

    #[test]
    fn a_right_aligned_rail_stays_on_its_entry_line() {
        let mut spans = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            spans.push(run(BODY_LINE, 50.0, y, 300.0));
            spans.push(run("12", 560.0, y, 25.0));
        }
        let text = render_visual_page_text(&LETTER, &spans).expect("a verified single column");
        let expected = vec![format!("{BODY_LINE} 12"); 6].join("\n");
        assert_eq!(text, expected);
    }

    #[test]
    fn every_non_whitespace_span_reaches_the_text_once_in_visual_order() {
        // Unique words per span so a drop, a duplication, or a reordering is
        // visible; the last two spans are page furniture the detector does not
        // place in a row, and a whitespace-only run that carries no word.
        let rows = [
            "alpha bravo charlie delta",
            "echo foxtrot golf hotel",
            "india juliet kilo november",
            "oscar papa quebec romeo",
            "sierra tango uniform victor",
            "whiskey xray yankee zulu",
        ];
        let mut spans = Vec::new();
        for (row, text) in rows.iter().enumerate() {
            let y = 700.0 - 12.0 * row as f32;
            spans.push(run(text, 50.0, y, 200.0));
            spans.push(run(text, 320.0, y, 200.0));
        }
        for (index, text) in ["alpine beacon", "cobalt drift"].into_iter().enumerate() {
            let mut artifact = run(text, 50.0, 600.0 - 12.0 * index as f32, 200.0);
            artifact.is_furniture = true;
            spans.push(artifact);
        }
        spans.push(run("   ", 50.0, 560.0, 20.0));

        let analysis = analyze_page_spans(&LETTER, &spans).expect("a verified two-column page");
        assert_full_permutation(&analysis.visual_order, spans.len());
        let text = render_visual_page_text(&LETTER, &spans).expect("a verified layout");

        let expected_words: Vec<&str> = analysis
            .visual_order
            .iter()
            .flat_map(|&index| spans[index].text.split_whitespace())
            .collect();
        let words: Vec<&str> = text.split_whitespace().collect();
        assert_eq!(
            words, expected_words,
            "the text reads exactly the published order, once per span"
        );
        assert!(!text.starts_with('\n') && !text.ends_with('\n'));
        assert!(
            !text.contains("\n\n\n"),
            "no blank line beyond a block break"
        );
    }

    #[test]
    fn a_page_without_a_layout_renders_no_visual_text() {
        // The rendered text is only as good as the layout it reads in: a page
        // the detector declines has no visual rendering, and the caller falls
        // back to the engine's own text. Here that is sideways two-column prose,
        // whose gutter has no render-X position, and a page below the row floor.
        let rotated = PdfPageFrame {
            visible: LETTER.visible,
            rotation: 90,
        };
        assert_eq!(render_visual_page_text(&rotated, &two_column_body(6)), None);
        assert_eq!(render_visual_page_text(&LETTER, &two_column_body(3)), None);
    }

    // --- paragraph restoration -------------------------------------------

    /// The paragraph rendering of a page the detector verifies as one flow.
    fn render_paragraph(spans: &[SpanInput<'_>]) -> String {
        render_paragraph_page_text(&LETTER, spans).expect("a verified single column")
    }

    /// One upright run with an explicit font size and weight.
    fn styled_run(
        text: &'static str,
        x: f32,
        y: f32,
        width: f32,
        font_size: f32,
        is_bold: bool,
    ) -> SpanInput<'static> {
        SpanInput {
            font_size,
            is_bold,
            ..run(text, x, y, width)
        }
    }

    #[test]
    fn paragraph_mode_keeps_uniform_leading_as_soft_wraps() {
        let spans = single_column_body(8);
        assert_eq!(
            render_paragraph(&spans),
            [BODY_LINE; 8].join("\n"),
            "uniform 12 pt leading is one paragraph, not eight"
        );
    }

    #[test]
    fn a_larger_short_line_opens_and_closes_a_heading_block() {
        let mut spans = vec![styled_run(
            "quarterly review",
            72.0,
            712.0,
            200.0,
            14.0,
            false,
        )];
        spans.extend(single_column_body(7));
        assert_eq!(
            render_paragraph(&spans),
            format!("quarterly review\n\n{}", [BODY_LINE; 7].join("\n")),
            "a larger heading is its own block, and the body follows as one"
        );
    }

    #[test]
    fn a_heading_wrapped_onto_two_lines_stays_one_block() {
        let mut spans = vec![
            styled_run(
                "quarterly engineering review of",
                72.0,
                724.0,
                300.0,
                14.0,
                false,
            ),
            styled_run("the whole program", 72.0, 712.0, 180.0, 14.0, false),
        ];
        spans.extend(single_column_body(6));
        assert_eq!(
            render_paragraph(&spans),
            format!(
                "quarterly engineering review of\nthe whole program\n\n{}",
                [BODY_LINE; 6].join("\n")
            ),
            "the wrapped rows of one heading stay soft wraps"
        );
    }

    #[test]
    fn consecutive_headings_of_different_styles_open_separate_blocks() {
        let mut spans = vec![
            styled_run("quarterly review", 72.0, 724.0, 200.0, 14.0, false),
            styled_run("SECOND HEADING", 72.0, 712.0, 200.0, 10.0, true),
        ];
        spans.extend(single_column_body(6));
        assert_eq!(
            render_paragraph(&spans),
            format!(
                "quarterly review\n\nSECOND HEADING\n\n{}",
                [BODY_LINE; 6].join("\n")
            ),
            "two headings of different styles are two blocks"
        );
    }

    #[test]
    fn a_bold_line_marks_a_heading_in_a_regular_flow() {
        // Full measure, so the short-line fit test cannot be what breaks it.
        let mut spans = vec![styled_run(
            BODY_LINE,
            72.0,
            712.0,
            468.0,
            BODY_FONT_PT,
            true,
        )];
        spans.extend(single_column_body(7));
        assert_eq!(
            render_paragraph(&spans),
            format!("{BODY_LINE}\n\n{}", [BODY_LINE; 7].join("\n")),
            "a bold line in a regular flow is a heading block"
        );
    }

    #[test]
    fn a_nonbold_line_marks_a_heading_in_a_bold_flow() {
        let mut spans: Vec<SpanInput<'static>> = (0..3)
            .map(|row| {
                styled_run(
                    BODY_LINE,
                    72.0,
                    700.0 - 12.0 * row as f32,
                    468.0,
                    BODY_FONT_PT,
                    true,
                )
            })
            .collect();
        spans.push(styled_run(
            BODY_LINE,
            72.0,
            664.0,
            468.0,
            BODY_FONT_PT,
            false,
        ));
        spans.extend((0..4).map(|row| {
            styled_run(
                BODY_LINE,
                72.0,
                652.0 - 12.0 * row as f32,
                468.0,
                BODY_FONT_PT,
                true,
            )
        }));
        assert_eq!(
            render_paragraph(&spans),
            format!(
                "{}\n\n{BODY_LINE}\n\n{}",
                [BODY_LINE; 3].join("\n"),
                [BODY_LINE; 4].join("\n")
            ),
            "a non-bold line in an all-bold flow is the same style transition in reverse"
        );
    }

    #[test]
    fn an_all_caps_line_marks_a_heading_in_a_regular_flow() {
        let mut spans = vec![styled_run(
            "QUARTERLY ENGINEERING REPORT FOR THE TEAM",
            72.0,
            712.0,
            468.0,
            BODY_FONT_PT,
            false,
        )];
        spans.extend(single_column_body(7));
        assert_eq!(
            render_paragraph(&spans),
            format!(
                "QUARTERLY ENGINEERING REPORT FOR THE TEAM\n\n{}",
                [BODY_LINE; 7].join("\n")
            ),
            "an all-capitals line is a heading block"
        );
    }

    #[test]
    fn an_all_caps_line_over_eighty_characters_is_running_text() {
        // Eighty capitals plus one space: the 81-character line is over the
        // heading ceiling even though it has only 80 non-whitespace scalars.
        let mut spans = vec![styled_run(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            72.0,
            712.0,
            468.0,
            BODY_FONT_PT,
            false,
        )];
        spans.extend(single_column_body(7));
        assert_eq!(
            render_paragraph(&spans),
            format!(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n{}",
                [BODY_LINE; 7].join("\n")
            ),
            "the heading's 80-character ceiling counts the whole rendered line"
        );
    }

    #[test]
    fn a_bullet_opens_a_block_and_its_indented_continuation_stays_wrapped() {
        let mut spans = single_column_body(4);
        spans.push(run("• quarterly engineering report", 72.0, 652.0, 468.0));
        spans.push(run(BODY_LINE, 90.0, 640.0, 450.0));
        spans.push(run("1. quarterly engineering report", 72.0, 628.0, 468.0));
        spans.push(run(BODY_LINE, 90.0, 616.0, 450.0));
        let prose = [BODY_LINE; 4].join("\n");
        assert_eq!(
            render_paragraph(&spans),
            format!(
                "{prose}\n\n• quarterly engineering report\n{BODY_LINE}\n\n\
                 1. quarterly engineering report\n{BODY_LINE}"
            ),
            "each item opens a block; its indented continuation wraps inside it"
        );
    }

    #[test]
    fn a_short_list_item_keeps_its_indented_continuation() {
        let mut spans = single_column_body(4);
        spans.push(run("• short item", 72.0, 652.0, 200.0));
        spans.push(run(BODY_LINE, 90.0, 640.0, 450.0));
        spans.push(run("1. quarterly engineering report", 72.0, 628.0, 468.0));
        spans.push(run(BODY_LINE, 90.0, 616.0, 450.0));
        let prose = [BODY_LINE; 4].join("\n");
        assert_eq!(
            render_paragraph(&spans),
            format!(
                "{prose}\n\n• short item\n{BODY_LINE}\n\n\
                 1. quarterly engineering report\n{BODY_LINE}"
            ),
            "a short first row is still part of its list item, not a paragraph end"
        );
    }

    #[test]
    fn a_styled_list_item_keeps_its_indented_continuation() {
        let mut spans = single_column_body(4);
        spans.push(styled_run(
            "• quarterly engineering report",
            72.0,
            652.0,
            468.0,
            BODY_FONT_PT,
            true,
        ));
        spans.push(run(BODY_LINE, 90.0, 640.0, 450.0));
        spans.push(run("1. quarterly engineering report", 72.0, 628.0, 468.0));
        spans.push(run(BODY_LINE, 90.0, 616.0, 450.0));
        let prose = [BODY_LINE; 4].join("\n");
        assert_eq!(
            render_paragraph(&spans),
            format!(
                "{prose}\n\n• quarterly engineering report\n{BODY_LINE}\n\n\
                 1. quarterly engineering report\n{BODY_LINE}"
            ),
            "the continuation belongs to the item even when the first row is bold"
        );
    }

    #[test]
    fn a_dedent_out_of_a_list_opens_a_block() {
        let mut spans = single_column_body(4);
        spans.push(run("• quarterly engineering report", 72.0, 652.0, 468.0));
        spans.push(run(BODY_LINE, 90.0, 640.0, 450.0));
        spans.push(run(BODY_LINE, 72.0, 628.0, 468.0));
        spans.push(run(BODY_LINE, 72.0, 616.0, 468.0));
        let prose = [BODY_LINE; 4].join("\n");
        assert_eq!(
            render_paragraph(&spans),
            format!(
                "{prose}\n\n• quarterly engineering report\n{BODY_LINE}\n\n{BODY_LINE}\n{BODY_LINE}"
            ),
            "the line that returns to the body margin ends the list"
        );
    }

    #[test]
    fn an_indented_first_line_opens_a_paragraph() {
        let mut spans = single_column_body(4);
        spans.push(run(BODY_LINE, 90.0, 652.0, 450.0));
        spans.extend((0..3).map(|row| run(BODY_LINE, 72.0, 640.0 - 12.0 * row as f32, 468.0)));
        let prose = [BODY_LINE; 4].join("\n");
        let tail = [BODY_LINE; 3].join("\n");
        assert_eq!(
            render_paragraph(&spans),
            format!("{prose}\n\n{BODY_LINE}\n{tail}"),
            "an indented first line starts a paragraph after a full-measure line"
        );
    }

    #[test]
    fn consecutive_indented_lines_stay_in_one_paragraph() {
        let mut spans = single_column_body(4);
        spans.push(run(BODY_LINE, 90.0, 652.0, 330.0));
        spans.extend((0..3).map(|row| run(BODY_LINE, 90.0, 640.0 - 12.0 * row as f32, 450.0)));
        let prose = [BODY_LINE; 4].join("\n");
        let indented = [BODY_LINE; 4].join("\n");
        assert_eq!(
            render_paragraph(&spans),
            format!("{prose}\n\n{indented}"),
            "only the first indented row opens a paragraph; later rows remain soft wraps"
        );
    }

    #[test]
    fn a_short_line_ending_a_sentence_opens_a_paragraph() {
        let mut spans: Vec<SpanInput<'static>> = (0..4)
            .map(|row| run(BODY_LINE, 72.0, 700.0 - 12.0 * row as f32, 468.0))
            .collect();
        spans.push(run("quarterly engineering report.", 72.0, 652.0, 328.0));
        spans.extend((0..3).map(|row| run(BODY_LINE, 72.0, 640.0 - 12.0 * row as f32, 468.0)));
        let prose = [BODY_LINE; 4].join("\n");
        let tail = [BODY_LINE; 3].join("\n");
        assert_eq!(
            render_paragraph(&spans),
            format!("{prose}\nquarterly engineering report.\n\n{tail}"),
            "a short sentence line ended its paragraph although a word still fit"
        );
    }

    #[test]
    fn a_short_line_without_sentence_punctuation_stays_a_soft_wrap() {
        let mut spans: Vec<SpanInput<'static>> = (0..4)
            .map(|row| run(BODY_LINE, 72.0, 700.0 - 12.0 * row as f32, 468.0))
            .collect();
        spans.push(run("quarterly engineering report", 72.0, 652.0, 328.0));
        spans.extend((0..3).map(|row| run(BODY_LINE, 72.0, 640.0 - 12.0 * row as f32, 468.0)));
        assert_eq!(
            render_paragraph(&spans),
            [BODY_LINE; 4]
                .into_iter()
                .chain(["quarterly engineering report"])
                .chain([BODY_LINE; 3])
                .collect::<Vec<_>>()
                .join("\n"),
            "a short line without sentence punctuation and above the short-fill floor keeps wrapping"
        );
    }

    #[test]
    fn a_very_short_line_without_punctuation_opens_a_paragraph() {
        // Fill is ~0.43, well below SHORT_LINE_FILL_BREAK (0.58), with no
        // trailing sentence punctuation, so the short-fill threshold opens the
        // paragraph break on its own.
        let mut spans: Vec<SpanInput<'static>> = (0..4)
            .map(|row| run(BODY_LINE, 72.0, 700.0 - 12.0 * row as f32, 468.0))
            .collect();
        spans.push(run(BODY_LINE, 72.0, 652.0, 200.0));
        spans.extend((0..3).map(|row| run(BODY_LINE, 72.0, 640.0 - 12.0 * row as f32, 468.0)));
        let head = [BODY_LINE; 5].join("\n");
        let tail = [BODY_LINE; 3].join("\n");
        assert_eq!(
            render_paragraph(&spans),
            format!("{head}\n\n{tail}"),
            "a line well below the short-fill threshold ends its paragraph without punctuation"
        );
    }

    #[test]
    fn a_narrow_column_below_the_measure_floor_keeps_visual_output() {
        // The body measure is 140 pt, below MIN_BODY_WIDTH_PT (150 pt). Even
        // with a short punctuated line that leaves room for the next line's
        // first word, paragraph mode must match visual mode because the column
        // is too narrow for short-line fit breaks.
        let mut spans: Vec<SpanInput<'static>> = (0..4)
            .map(|row| run(BODY_LINE, 72.0, 700.0 - 12.0 * row as f32, 140.0))
            .collect();
        spans.push(run("done.", 72.0, 652.0, 40.0));
        spans.push(run("next quarterly engineering report", 72.0, 640.0, 140.0));
        spans.extend((0..2).map(|row| run(BODY_LINE, 72.0, 628.0 - 12.0 * row as f32, 140.0)));
        let visual = render_visual_page_text(&LETTER, &spans).expect("a verified single column");
        assert_eq!(
            render_paragraph(&spans),
            visual,
            "a sub-150 pt column must not trigger short-line paragraph breaks"
        );
    }

    #[test]
    fn a_hyphen_wrapped_line_never_opens_a_paragraph() {
        // The line is short enough that its fill alone would open a block, but
        // a trailing hyphen means the word continues on the next line.
        let mut spans: Vec<SpanInput<'static>> = (0..4)
            .map(|row| run(BODY_LINE, 72.0, 700.0 - 12.0 * row as f32, 468.0))
            .collect();
        spans.push(run("quarterly-", 72.0, 652.0, 250.0));
        spans.extend((0..3).map(|row| run(BODY_LINE, 72.0, 640.0 - 12.0 * row as f32, 468.0)));
        assert_eq!(
            render_paragraph(&spans),
            [BODY_LINE; 4]
                .into_iter()
                .chain(["quarterly-"])
                .chain([BODY_LINE; 3])
                .collect::<Vec<_>>()
                .join("\n"),
            "a hyphen wrap is a soft wrap, not a paragraph end"
        );
    }

    #[test]
    fn unicode_hyphen_wraps_never_open_a_paragraph() {
        for wrapped in ["quarterly\u{00AD}", "quarterly\u{2011}"] {
            let mut spans: Vec<SpanInput<'static>> = (0..4)
                .map(|row| run(BODY_LINE, 72.0, 700.0 - 12.0 * row as f32, 468.0))
                .collect();
            spans.push(run(wrapped, 72.0, 652.0, 250.0));
            spans.extend((0..3).map(|row| run(BODY_LINE, 72.0, 640.0 - 12.0 * row as f32, 468.0)));
            assert_eq!(
                render_paragraph(&spans),
                [BODY_LINE; 4]
                    .into_iter()
                    .chain([wrapped])
                    .chain([BODY_LINE; 3])
                    .collect::<Vec<_>>()
                    .join("\n"),
                "a soft or non-breaking hyphen continues the word on the next row"
            );
        }
    }

    #[test]
    fn a_right_aligned_rail_page_keeps_one_flow_without_paragraph_breaks() {
        let mut spans: Vec<SpanInput<'static>> = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            spans.push(run("quarterly engineering report.", 50.0, y, 300.0));
            spans.push(run("12", 560.0, y, 25.0));
        }
        assert_eq!(
            render_paragraph(&spans),
            ["quarterly engineering report. 12"; 6].join("\n"),
            "a right-aligned rail is a value on its entry line, not a paragraph end"
        );
    }

    #[test]
    fn a_standalone_marker_column_is_not_a_paragraph_list() {
        // Markers drawn in their own column to the left of the prose are page
        // geometry, not inline list markers: paragraph mode keeps the visual
        // rendering rather than breaking around every marker row.
        let text_baselines = [
            700.0f32, 688.0, 676.0, 660.0, 648.0, 636.0, 620.0, 608.0, 596.0,
        ];
        let mut spans: Vec<SpanInput<'static>> = text_baselines
            .iter()
            .map(|&y| run(BODY_LINE, 200.0, y, 300.0))
            .collect();
        for y in [684.0f32, 644.0, 604.0] {
            spans.push(run("1.", 180.0, y, 6.0));
        }
        let visual = render_visual_page_text(&LETTER, &spans).expect("a verified single column");
        assert_eq!(render_paragraph(&spans), visual);
    }

    #[test]
    fn a_standalone_marker_does_not_end_a_short_body_line() {
        let text_baselines = [
            700.0f32, 688.0, 676.0, 660.0, 648.0, 636.0, 620.0, 608.0, 596.0,
        ];
        let mut spans: Vec<SpanInput<'static>> = text_baselines
            .iter()
            .enumerate()
            .map(|(row, &y)| run(BODY_LINE, 200.0, y, if row == 1 { 200.0 } else { 300.0 }))
            .collect();
        for y in [684.0f32, 644.0, 604.0] {
            spans.push(run("1.", 180.0, y, 6.0));
        }
        let visual = render_visual_page_text(&LETTER, &spans).expect("a verified single column");
        assert_eq!(
            render_paragraph(&spans),
            visual,
            "a marker drawn beside the prose is not the next line of an inline list"
        );
    }

    #[test]
    fn a_hanging_bullet_keeps_its_wrapped_item_text_in_one_block() {
        // Bullets drawn outdented, with all item text on the body margin: the
        // line is an inline list item, not a standalone marker column, so each
        // item opens its own block while its wrapped line stays in it.
        let mut spans: Vec<SpanInput<'static>> = (0..4)
            .map(|row| run(BODY_LINE, 72.0, 700.0 - 12.0 * row as f32, 468.0))
            .collect();
        for baseline in [652.0f32, 628.0] {
            spans.push(run("•", 50.0, baseline, 6.0));
            spans.push(run(BODY_LINE, 72.0, baseline, 468.0));
            spans.push(run(BODY_LINE, 72.0, baseline - 12.0, 468.0));
        }
        let prose = [BODY_LINE; 4].join("\n");
        assert_eq!(
            render_paragraph(&spans),
            format!("{prose}\n\n• {BODY_LINE}\n{BODY_LINE}\n\n• {BODY_LINE}\n{BODY_LINE}"),
            "a hanging bullet's wrapped item text stays in the item"
        );
    }

    #[test]
    fn different_heading_styles_in_a_crossing_band_open_separate_blocks() {
        let mut spans = vec![
            styled_run("annual review heading", 50.0, 740.0, 400.0, 14.0, false),
            styled_run("quarterly report subtitle", 50.0, 724.0, 400.0, 16.0, false),
        ];
        spans.extend(two_column_body(6));
        let column = [BODY_LINE; 6].join("\n");
        assert_eq!(
            render_paragraph_page_text(&LETTER, &spans).expect("a verified two-column page"),
            format!("annual review heading\n\nquarterly report subtitle\n\n{column}\n\n{column}"),
            "crossing-band rows follow the same heading-style rule as other lines"
        );
    }

    #[test]
    fn trailing_furniture_keeps_visual_separation() {
        let mut spans = two_column_body(6);
        for (text, baseline, font_size) in [
            ("artifact heading", 600.0, 14.0),
            ("artifact subtitle", 588.0, 16.0),
        ] {
            let mut artifact = styled_run(text, 50.0, baseline, 400.0, font_size, false);
            artifact.is_furniture = true;
            spans.push(artifact);
        }
        assert_eq!(
            render_paragraph_page_text(&LETTER, &spans),
            render_visual_page_text(&LETTER, &spans),
            "trailing artifacts are not crossing-band headings"
        );
    }

    #[test]
    fn a_two_column_page_keeps_each_columns_paragraphs_in_its_own_flow() {
        let mut spans = two_column_body(6);
        // The left column opens with a larger heading on its first row.
        spans[0] = styled_run("left column heading", 50.0, 700.0, 200.0, 14.0, false);
        assert_eq!(
            render_paragraph_page_text(&LETTER, &spans).expect("a verified two-column page"),
            format!(
                "left column heading\n\n{}\n\n{}",
                [BODY_LINE; 5].join("\n"),
                [BODY_LINE; 6].join("\n")
            ),
            "the heading breaks its own column; the other column is untouched"
        );

        // An indented row in the right column breaks only the right column;
        // the left column keeps its heading and five wrapped body lines.
        spans[7] = run(BODY_LINE, 338.0, 664.0, 182.0);
        assert_eq!(
            render_paragraph_page_text(&LETTER, &spans).expect("a verified two-column page"),
            format!(
                "left column heading\n\n{}\n\n{}\n\n{}",
                [BODY_LINE; 5].join("\n"),
                [BODY_LINE; 3].join("\n"),
                [BODY_LINE; 3].join("\n")
            ),
            "an indented row in the right column breaks only the right flow"
        );
    }

    #[test]
    fn paragraph_mode_preserves_every_span_in_visual_order() {
        let mut spans = single_column_body(6);
        spans.insert(0, run("• quarterly engineering report", 72.0, 724.0, 468.0));
        spans.insert(1, run(BODY_LINE, 90.0, 712.0, 450.0));
        let analysis = analyze_page_spans(&LETTER, &spans).expect("a verified single column");
        let expected_words: Vec<&str> = analysis
            .visual_order
            .iter()
            .flat_map(|&index| spans[index].text.split_whitespace())
            .collect();
        let text = render_paragraph(&spans);
        assert_eq!(
            text.split_whitespace().collect::<Vec<_>>(),
            expected_words,
            "every word appears exactly once, in the visual order"
        );
        assert!(!text.starts_with('\n') && !text.ends_with('\n'));
        assert!(!text.contains("\n\n\n"));
    }
}
