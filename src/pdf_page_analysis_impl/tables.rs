//! Vertical band decomposition and table record reconstruction for the primary
//! orientation frame.
//!
//! One page can stack blocks whose column schemas have nothing to do with each
//! other: prose, then a two-column table, then a heading, then a wider table.
//! [`detect_band_flow`] cuts the frame's rows into those blocks where the
//! schema actually changes, verifies each block on its own terms, and rebuilds
//! a table's wrapped cells into whole records so a multi-line description is
//! not split across the scalar values beside it.
//!
//! Everything here is one pass over the rows plus one bounded pass over each
//! band's cells. The running column union is capped at [`MAX_TABLE_COLUMNS`]
//! and a cell lookup scans at most that many columns, so a page still costs
//! `O(S log S)` time and `O(S)` memory like the rest of the detector.
//!
//! When no band verifies as a table the caller keeps the whole-page column
//! rules, so a page that read one way before this module existed reads exactly
//! that way now.

use std::collections::BTreeMap;

use super::{
    BANNER_WIDTH_SHARE, CandidateVerdict, ColumnLayout, CorridorScan, CrossingBodyIndex,
    FONT_BUCKET_PT, LineFlow, MAX_CROSSING_RATIO, MAX_SOFT_PITCH_FACTOR, MIN_SIDE_ALPHA_CHARS,
    MIN_SIDE_MEDIAN_ALPHA_CHARS, MIN_SIDE_MEDIAN_WIDTH_PT, MIN_SIDE_ROWS, OrientationFrame,
    PlacedSpan, PrimaryFlow, Row, Segment, SpanInput, VisualLine, band_rail_verdict,
    candidate_verdict, corridor_candidates, has_fused_column_corridor, has_ink, line_starts_marker,
    median_f32, median_usize, narrow_extent, narrow_gutter_verdict, share, single_column_lines,
    two_column_lines, vertical_gap_breaks,
};

/// The narrowest gap between two table columns. Ink closer than this belongs to
/// one cell, so a run the producer split with word spacing or kerning stays one
/// cell and an ordinary prose line never reads as a row of columns.
const MIN_TABLE_GUTTER_PT: f32 = 8.0;

/// The most columns a band can have. A row with more coarse columns than this
/// is a grid or a diagram rather than a table, and the whole page declines
/// instead of guessing at a schema it cannot hold.
const MAX_TABLE_COLUMNS: usize = 16;

/// Rows a multi-column band needs before its columns describe a table. A single
/// row reads inline left to right; two rows carry no baseline evidence at all.
const MIN_TABLE_ROWS: usize = 3;

/// A scalar cell: short text that names or categorizes rather than describes.
const SCALAR_MAX_CHARS: usize = 20;
const SCALAR_MAX_WORDS: usize = 3;

/// A numeric column: most of its cells are numbers, and every cell is short.
const NUMERIC_MIN_SHARE: f32 = 0.50;
const NUMERIC_MAX_WORDS: usize = 4;

/// The share of a description/value table's value cells that must sit on their
/// own description's baseline: a table's cells line up, an offset margin value
/// does not.
const ALIGNED_MIN_SHARE: f32 = 0.80;

/// A baseline gap longer than this multiple of the frame's pitch, or of the
/// body size, is a region break rather than the band's own leading.
const BAND_GAP_PITCH_FACTOR: f32 = 3.0;
const BAND_GAP_BODY_FACTOR: f32 = 2.5;

/// How much of a corridor a row has to leave in place to belong to the block
/// that established it. Text ranges drift line by line without moving a
/// corridor far; a cell reaching into the gutter moves it at once.
const CORRIDOR_RETAIN_SHARE: f32 = 0.5;

// --- banding -------------------------------------------------------------

/// What the primary frame's rows decompose into, and whether the page needs the
/// decomposition at all.
pub(super) enum BandFlow {
    /// No verified table band: the whole-page column rules apply unchanged.
    WholePage,
    /// Verified bands in reading order.
    Bands(PrimaryFlow),
    /// The bands cannot describe the page and the whole-page rules do not apply
    /// to it either: a table page carrying a block it cannot place, or two-flow
    /// blocks sitting in separate corridors.
    Decline,
}

/// Decompose the primary frame's rows into verified bands.
///
/// A band is only a verdict on the page in two of its three shapes. A table
/// band makes the page a table page, and a band shaped like a table that no rule
/// verifies declines the page: publishing it through the whole-page rules would
/// hand back a row-wise order that splits a cell from its values. Prose the band
/// rules are too small or too plain to judge is a fragment of the page's own
/// prose, so the whole-page rules answer for it exactly as they did before bands
/// existed, which is what keeps a short block above a section banner reading as
/// the article it belongs to.
pub(super) fn detect_band_flow(
    frame: &OrientationFrame,
    spans: &[SpanInput<'_>],
    body_font_size: f32,
    minor_alpha: usize,
) -> BandFlow {
    let Some(bands) = decompose_bands(&frame.rows, frame.local.0, body_font_size) else {
        return BandFlow::Decline;
    };
    if bands.len() == 1 {
        if bands[0].columns.len() < 2 {
            return BandFlow::WholePage;
        }
        return match verify_band(0, &bands, frame, spans, body_font_size, minor_alpha) {
            BandVerdict::Verified(band) => {
                match assemble(vec![band], frame, body_font_size, minor_alpha) {
                    Some(flow) => BandFlow::Bands(flow),
                    None => BandFlow::Decline,
                }
            }
            BandVerdict::ProseFragment => BandFlow::WholePage,
            BandVerdict::Invalid => BandFlow::Decline,
        };
    }
    if plain_single_column_bands(&bands, frame) {
        return BandFlow::WholePage;
    }
    let mut verified: Vec<VerifiedBand> = Vec::with_capacity(bands.len());
    let mut table = false;
    let mut invalid = false;
    let mut fragment = false;
    for index in 0..bands.len() {
        match verify_band(index, &bands, frame, spans, body_font_size, 0) {
            BandVerdict::Verified(band) => {
                table |= band.is_table();
                verified.push(band);
            }
            BandVerdict::Invalid => invalid = true,
            BandVerdict::ProseFragment => fragment = true,
        }
    }
    if invalid || (table && fragment) {
        // A table-shaped band no rule verifies, or a block whose place beside a
        // table is unknown: neither can be published.
        return BandFlow::Decline;
    }
    if !table {
        // Prose only: the whole-page rules answer for the page, provided the
        // bands that did verify would publish one gutter family.
        return if gutter_family(&verified).is_some() {
            BandFlow::WholePage
        } else {
            BandFlow::Decline
        };
    }
    match assemble(verified, frame, body_font_size, minor_alpha) {
        Some(flow) => BandFlow::Bands(flow),
        None => BandFlow::Decline,
    }
}

/// Whether every band is a plain single-column or crossing-title block, so
/// per-band verification can add neither a table, a two-flow gutter family,
/// nor an invalid band before the whole-page rules run.
///
/// A non-title single-column band can only verify as invalid through a fused
/// column corridor hidden inside a merged multi-run segment. Requiring every
/// non-title band's segments to hold at most one non-separator run makes that
/// impossible: the fused-corridor sweep then sees the same covered intervals
/// as the band's own corridor scan, so a corridor-free band cannot be
/// invalid.
fn plain_single_column_bands(bands: &[Band], frame: &OrientationFrame) -> bool {
    bands.iter().all(|band| {
        band.columns.len() < 2
            && (band.title
                || frame.rows[band.start..band.end].iter().all(|row| {
                    row.segments.iter().all(|segment| {
                        segment
                            .members
                            .iter()
                            .filter(|&&member| !frame.placed[member].is_separator())
                            .count()
                            <= 1
                    })
                }))
    })
}

/// One vertical band: consecutive rows of the frame that share one column
/// schema.
struct Band {
    /// The band's first row, as an index into the frame's row list.
    start: usize,
    /// One past the band's last row.
    end: usize,
    /// The band's merged column intervals, X-ordered. A row that runs across
    /// the whole content width contributes none: a banner is a crossing band
    /// of the block it interrupts, not a column of it.
    columns: Vec<(f32, f32)>,
    /// The band is one or more crossing rows, a block already complete: the
    /// block below it is a different block whatever shapes its first row has.
    title: bool,
}

/// Cut the frame's rows into bands at the points their column schemas diverge.
///
/// A crossing row (one whose ink runs across most of the content width, whether
/// as a single banner or as a banner beside a narrower run) opens no column of
/// its own. Each run of crossing rows is a prose block in its own right, so a
/// title beside a table never becomes a wrapped cell or alignment evidence.
/// Prose-only pages still delegate to the whole-page rules below.
///
/// `None` when a row is wider than [`MAX_TABLE_COLUMNS`] coarse columns: such a
/// page is a grid, and no band decomposition of it would be worth publishing.
fn decompose_bands(rows: &[Row], content_width: f32, body_font_size: f32) -> Option<Vec<Band>> {
    let pitch = frame_pitch(rows, body_font_size);
    let gap_limit = (BAND_GAP_PITCH_FACTOR * pitch).max(BAND_GAP_BODY_FACTOR * body_font_size);
    let mut bands: Vec<Band> = Vec::new();
    // The first crossing row since the last row that fitted a block, when it has
    // not yet resolved into one.
    let mut crossing_start: Option<usize> = None;
    for (index, row) in rows.iter().enumerate() {
        let columns = coarse_columns(row);
        if columns.len() > MAX_TABLE_COLUMNS {
            return None;
        }
        if is_banner_row(&columns, content_width) || row.is_crossing() {
            crossing_start.get_or_insert(index);
            continue;
        }
        if let Some(start) = crossing_start.take()
            && !push_title_band(&mut bands, &rows[start..index], start, index)
        {
            return None;
        }
        let above = rows.get(index.wrapping_sub(1));
        let gap = above.map_or(f32::INFINITY, |above| above.baseline - row.baseline);
        let soft_leading = above.is_some_and(|above| {
            !vertical_gap_breaks(above.baseline, row.baseline, body_font_size, Some(pitch))
        });
        // A row continues its block unless the block is a finished run of
        // crossing rows, or the row shifts a corridor the block already
        // established. A corridor that holds across a block's rows is what
        // makes its columns columns, and a row that moves it into the gutter
        // belongs to another block. A row that opens a new column where the
        // block has none simply widens the schema, which is how a table's first
        // row can be a wrapped description with its values further down.
        let continued = bands
            .last()
            .filter(|band| !band.title && gap <= gap_limit)
            .and_then(|band| keeps_corridors(&band.columns, &columns, soft_leading));
        if let Some(merged) = continued {
            let band = bands.last_mut().expect("a band holds the last row");
            band.end = index + 1;
            band.columns = merged;
            continue;
        }
        if let Some(band) = bands.last_mut() {
            band.end = index;
        }
        bands.push(Band {
            start: index,
            end: index + 1,
            columns,
            title: false,
        });
    }

    if let Some(start) = crossing_start
        && !push_title_band(&mut bands, &rows[start..], start, rows.len())
    {
        return None;
    }
    Some(bands)
}

/// Push a run of crossing rows as a band of its own.
///
/// `false` when the run's columns exceed [`MAX_TABLE_COLUMNS`], which declines
/// the page: a banner spread over a grid is not a block worth publishing.
fn push_title_band(bands: &mut Vec<Band>, run: &[Row], start: usize, end: usize) -> bool {
    let columns = run_columns(run);
    if columns.len() > MAX_TABLE_COLUMNS {
        return false;
    }
    bands.push(Band {
        start,
        end,
        columns,
        title: true,
    });
    true
}

/// Merge a row's coarse columns into `band` when the row preserves the
/// corridors the band already established and stays inside the table column
/// cap.
///
/// Rejects column collisions (two existing band columns fusing into one), a
/// single-column band absorbing a multi-column row into one merged column, and
/// a single-column row falling strictly inside an established corridor. Split
/// runs inside an established multi-column band stay in their cell column for
/// [`build_cells`] to combine. A soft-wrapped single-column continuation
/// (`soft_leading`) may widen its own column without shrinking adjacent
/// corridors below [`MIN_TABLE_GUTTER_PT`] (enforced by [`merge_columns`]).
/// Multi-column rows and rows after a vertical block gap must also retain at
/// least [`CORRIDOR_RETAIN_SHARE`] of each established corridor's total
/// whitespace across the merged corridors inside it, so a newly populated
/// middle cell subdividing a wide corridor stays in the band while an
/// interleaved column or a table row shifting into a gutter opens a new band.
fn keeps_corridors(
    band: &[(f32, f32)],
    row_columns: &[(f32, f32)],
    soft_leading: bool,
) -> Option<Vec<(f32, f32)>> {
    let merged = merge_columns(band, row_columns);
    if merged.len() > MAX_TABLE_COLUMNS {
        return None;
    }
    if band.len() == 1 && row_columns.len() > 1 && merged.len() == 1 {
        return None;
    }
    let mut mapped: Vec<usize> = Vec::with_capacity(band.len());
    for &(x0, x1) in band {
        let index = merged
            .iter()
            .position(|&(left, right)| left <= x0 && x1 <= right)?;
        mapped.push(index);
    }
    let single_column_continuation =
        soft_leading && row_columns.len() == 1 && merged.len() == band.len();
    for (position, pair) in mapped.windows(2).enumerate() {
        if pair[0] == pair[1] {
            return None;
        }
        if row_columns.len() == 1 && pair[1] > pair[0] + 1 {
            return None;
        }
        let before = band[position + 1].0 - band[position].1;
        if !single_column_continuation {
            let retained: f32 = merged[pair[0]..=pair[1]]
                .windows(2)
                .map(|corridor| {
                    let gap = corridor[1].0 - corridor[0].1;
                    debug_assert!(
                        gap >= MIN_TABLE_GUTTER_PT,
                        "merge_columns bridges every gap narrower than MIN_TABLE_GUTTER_PT"
                    );
                    gap
                })
                .sum();
            if retained < before * CORRIDOR_RETAIN_SHARE {
                return None;
            }
        }
    }
    Some(merged)
}

/// The merged coarse columns of a run of rows: the schema of a block whose rows
/// run across the content width. Stop at the first union over the column cap so
/// the running merge stays bounded even when the whole run will be refused.
fn run_columns(rows: &[Row]) -> Vec<(f32, f32)> {
    let mut columns = Vec::new();
    for row in rows {
        columns = merge_columns(&columns, &coarse_columns(row));
        if columns.len() > MAX_TABLE_COLUMNS {
            break;
        }
    }
    columns
}

/// Whether a row's coarse columns are one band running across most of the
/// content width: a title, a banner, a caption above a table.
fn is_banner_row(columns: &[(f32, f32)], content_width: f32) -> bool {
    columns.len() == 1 && columns[0].1 - columns[0].0 > BANNER_WIDTH_SHARE * content_width
}

/// The frame's own line pitch: the median baseline gap between consecutive rows,
/// ignoring gaps longer than a comfortable multiple of the body size, which are
/// region breaks rather than leading.
fn frame_pitch(rows: &[Row], body_font_size: f32) -> f32 {
    let max_pitch = MAX_SOFT_PITCH_FACTOR * body_font_size;
    let pitches: Vec<f32> = rows
        .windows(2)
        .map(|pair| pair[0].baseline - pair[1].baseline)
        .filter(|&pitch| pitch > 0.0 && pitch <= max_pitch)
        .collect();
    if pitches.is_empty() {
        body_font_size
    } else {
        median_f32(pitches)
    }
}

/// A row's coarse columns: its segments with every gap narrower than a table
/// gutter bridged, so a cell the producer split into several runs reads as one.
fn coarse_columns(row: &Row) -> Vec<(f32, f32)> {
    let mut columns: Vec<(f32, f32)> = Vec::with_capacity(row.segments.len());
    for segment in &row.segments {
        match columns.last_mut() {
            Some(last) if segment.x0 - last.1 < MIN_TABLE_GUTTER_PT => {
                last.1 = last.1.max(segment.x1);
            }
            _ => columns.push((segment.x0, segment.x1)),
        }
    }
    columns
}

/// Two X-ordered column lists merged, bridging every gap narrower than a table
/// gutter. The returned union is capped at [`MAX_TABLE_COLUMNS`] plus the one
/// entry that proves overflow, and the merge loop stops once overflow is
/// reached.
fn merge_columns(base: &[(f32, f32)], extra: &[(f32, f32)]) -> Vec<(f32, f32)> {
    let mut merged: Vec<(f32, f32)> = Vec::with_capacity(base.len() + extra.len());
    let (mut left, mut right) = (0usize, 0usize);
    while left < base.len() || right < extra.len() {
        let next = match (base.get(left), extra.get(right)) {
            (Some(a), Some(b)) if b.0 < a.0 => {
                right += 1;
                *b
            }
            (Some(a), _) => {
                left += 1;
                *a
            }
            (None, Some(b)) => {
                right += 1;
                *b
            }
            (None, None) => break,
        };
        match merged.last_mut() {
            Some(last) if next.0 - last.1 < MIN_TABLE_GUTTER_PT => last.1 = last.1.max(next.1),
            _ => merged.push(next),
        }
        if merged.len() > MAX_TABLE_COLUMNS {
            break;
        }
    }
    merged
}

/// One verified band: its row range, its deferred emission plan, and the
/// alphabetic evidence the page-level layout reports.
struct VerifiedBand {
    start: usize,
    end: usize,
    plan: BandPlan,
    /// The alphabetic scalars the band's rows carry.
    alpha_chars: usize,
}

/// Deferred emission plan for a verified band. Visual lines are materialized
/// only inside [`assemble`] once the page commits to banded emission.
enum BandPlan {
    /// One text flow.
    Prose,
    /// Two text flows with their verified corridor, row counts, vertical
    /// overlap, and body alphabetic scalars.
    Prose2Col {
        gutter: (f32, f32),
        side_rows: (usize, usize),
        vertical_overlap: f32,
        body_alpha: usize,
    },
    /// Reconstructed table records ready to emit.
    Table {
        cells: Vec<Vec<Option<Cell>>>,
        records: Vec<Record>,
        column_count: usize,
    },
}

impl VerifiedBand {
    /// Whether this band verified as table records.
    fn is_table(&self) -> bool {
        matches!(self.plan, BandPlan::Table { .. })
    }

    /// A single-flow band's summary.
    fn prose(band: &Band, rows: &[Row]) -> Self {
        Self {
            start: band.start,
            end: band.end,
            plan: BandPlan::Prose,
            alpha_chars: band_alpha(rows),
        }
    }

    /// A two-flow band's summary.
    fn two_column(
        band: &Band,
        rows: &[Row],
        gutter: (f32, f32),
        side_rows: (usize, usize),
        vertical_overlap: f32,
    ) -> Self {
        let body_alpha = rows
            .iter()
            .filter(|row| !row.is_crossing())
            .map(Row::alpha_chars)
            .sum();
        Self {
            start: band.start,
            end: band.end,
            plan: BandPlan::Prose2Col {
                gutter,
                side_rows,
                vertical_overlap,
                body_alpha,
            },
            alpha_chars: band_alpha(rows),
        }
    }

    /// A table band's summary.
    fn table(
        band: &Band,
        rows: &[Row],
        cells: Vec<Vec<Option<Cell>>>,
        records: Vec<Record>,
    ) -> Self {
        Self {
            start: band.start,
            end: band.end,
            plan: BandPlan::Table {
                cells,
                records,
                column_count: band.columns.len(),
            },
            alpha_chars: band_alpha(rows),
        }
    }
}

/// One band's alphabetic scalars.
fn band_alpha(rows: &[Row]) -> usize {
    rows.iter().map(Row::alpha_chars).sum()
}

/// One band's verdict.
enum BandVerdict {
    /// The band verifies as a flow of its own.
    Verified(VerifiedBand),
    /// The band is prose the band rules cannot judge: a fragment too short to
    /// carry the evidence they read, and not shaped like a table. The
    /// whole-page rules read those rows as they always have.
    ProseFragment,
    /// The band is shaped like a table and no rule can verify it. Publishing it
    /// would mean publishing an order that splits a cell from its values, so the
    /// page declines.
    Invalid,
}

/// Verify one band on its own terms: the whole-page column rules for a block of
/// prose, and the table rules for a block whose columns hold short cells.
fn verify_band(
    index: usize,
    bands: &[Band],
    frame: &OrientationFrame,
    spans: &[SpanInput<'_>],
    body_font_size: f32,
    minor_alpha: usize,
) -> BandVerdict {
    let band = &bands[index];
    let rows = &frame.rows[band.start..band.end];
    let placed = &frame.placed;
    let content_width = frame.local.0;
    let visible = (0.0, 0.0, frame.local.0, frame.local.1);
    let banner_width = BANNER_WIDTH_SHARE * content_width;
    let table = || verify_table(band, rows, placed, spans, body_font_size).into_verdict();

    // A single crossing row is a block of its own: it never opens a table. A
    // longer run of them is read by the rules below, which is what lets a wide
    // wrapped cell on a narrow page stay a table instead of becoming a heading.
    if band.end - band.start == 1 && (band.title || is_banner_row(&band.columns, content_width)) {
        return BandVerdict::Verified(VerifiedBand::prose(band, rows));
    }
    let scan = match narrow_extent(rows) {
        Some(sweep) => corridor_candidates(rows, sweep, visible, content_width),
        None => CorridorScan::None,
    };
    match scan {
        CorridorScan::None => {
            if has_fused_column_corridor(rows, placed, visible, content_width, banner_width) {
                if band.title && band.columns.len() <= 1 {
                    // A fused title above ordinary prose is still answered by
                    // the whole-page rules, which ignore crossing rows. Beside
                    // a table there is no such delegation, so the fragment
                    // declines rather than guessing that it was a title.
                    return BandVerdict::ProseFragment;
                }
                return BandVerdict::Invalid;
            }
            if band.columns.len() == 2
                && band_rail_verdict(
                    rows,
                    placed,
                    (band.columns[0].1, band.columns[1].0),
                    frame.row_tolerance,
                )
            {
                return BandVerdict::Verified(VerifiedBand::prose(band, rows));
            }
            if band.columns.len() >= 2 {
                // A table's own columns can all sit outside the page-wide
                // central corridor band. The coarse schema still has to be
                // verified rather than read as one prose flow. A dense prose
                // grid cannot delegate either: the whole-page sweep cannot
                // see its corridors and would publish it as a single flow.
                return match verify_table(band, rows, placed, spans, body_font_size) {
                    TableVerdict::DenseProse if !band.title => BandVerdict::Invalid,
                    verdict => verdict.into_verdict(),
                };
            }
            if !inline_row_resolves(index, bands, frame, spans) {
                return BandVerdict::Invalid;
            }
            BandVerdict::Verified(VerifiedBand::prose(band, rows))
        }
        CorridorScan::NarrowOnly(gutter) => {
            if narrow_gutter_verdict(rows, placed, gutter, frame.row_tolerance) {
                BandVerdict::Verified(VerifiedBand::prose(band, rows))
            } else {
                table()
            }
        }
        CorridorScan::One(gutter) => {
            // On multi-band pages `minor_alpha` is `0` here because the
            // page-level crossing share is measured once all bands verify; on
            // the single-band fast path `minor_alpha` is passed straight in.
            match candidate_verdict(rows, placed, gutter, frame.row_tolerance, minor_alpha) {
                Some(CandidateVerdict::TwoColumn {
                    gutter,
                    left_line_count,
                    right_line_count,
                    vertical_overlap_ratio,
                    crossing_ratio: _,
                }) => {
                    // A quarter-turned frame has no render-X gutter to publish,
                    // so sideways two-column prose declines rather than
                    // reporting a corridor along the wrong axis.
                    if matches!(frame.display_rotation, 0 | 180) {
                        BandVerdict::Verified(VerifiedBand::two_column(
                            band,
                            rows,
                            gutter,
                            (left_line_count, right_line_count),
                            vertical_overlap_ratio,
                        ))
                    } else {
                        table()
                    }
                }
                Some(CandidateVerdict::SingleColumn) => {
                    BandVerdict::Verified(VerifiedBand::prose(band, rows))
                }
                None => table(),
            }
        }
        CorridorScan::Ambiguous => table(),
    }
}

/// Whether a zero-corridor band resolves as an inline single flow.
///
/// A band of prose verifies through the whole-page rules however short it is,
/// with one exception: a single row between two multi-column bands could
/// equally be a wrapped continuation of the table above it, and nothing in its
/// geometry says which. Only a full-width banner or a row set in one style of
/// its own resolves that, and anything else declines. A single-row caption
/// above a table or note below a table is not sandwiched between multi-column
/// bands and stays an inline single flow.
fn inline_row_resolves(
    index: usize,
    bands: &[Band],
    frame: &OrientationFrame,
    spans: &[SpanInput<'_>],
) -> bool {
    let band = &bands[index];
    if band.end - band.start != 1 {
        return true;
    }
    let prev_is_multi = index
        .checked_sub(1)
        .and_then(|neighbour| bands.get(neighbour))
        .is_some_and(|neighbour| neighbour.columns.len() >= 2);
    let next_is_multi = bands
        .get(index + 1)
        .is_some_and(|neighbour| neighbour.columns.len() >= 2);
    if !(prev_is_multi && next_is_multi) {
        return true;
    }
    let Some(row_style) = row_style(&frame.rows[band.start], &frame.placed, spans) else {
        return false;
    };
    [&bands[index - 1], &bands[index + 1]]
        .into_iter()
        .all(|neighbour| {
            dominant_style(
                &frame.rows[neighbour.start..neighbour.end],
                &frame.placed,
                spans,
            )
            .is_some_and(|style| style != row_style)
        })
}

/// One run's style: the key continuation checks compare, so a bold section
/// subheader never merges into the description above it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct StyleKey<'a> {
    font_name: &'a str,
    font_bucket: i64,
    bold: bool,
    italic: bool,
}

/// One run's style key.
fn style_key<'a>(span: &SpanInput<'a>) -> StyleKey<'a> {
    StyleKey {
        font_name: span.font_name,
        font_bucket: (span.font_size / FONT_BUCKET_PT).floor() as i64,
        bold: span.is_bold,
        italic: span.is_italic,
    }
}

/// Whether two runs are set in the same style.
fn same_style(left: &SpanInput<'_>, right: &SpanInput<'_>) -> bool {
    style_key(left) == style_key(right)
}

/// The one style every inked run on a row shares, or `None` when the row mixes
/// styles: running text rather than a heading.
fn row_style<'a>(
    row: &Row,
    placed: &[PlacedSpan],
    spans: &[SpanInput<'a>],
) -> Option<StyleKey<'a>> {
    let mut style: Option<StyleKey<'a>> = None;
    for segment in &row.segments {
        for &member in &segment.members {
            let span = &spans[placed[member].index];
            if !has_ink(span.text) {
                continue;
            }
            let key = style_key(span);
            match style {
                Some(current) if current != key => return None,
                _ => style = Some(key),
            }
        }
    }
    style
}

/// The style most of a band's rows are set in, when at least one row is set in
/// a single style. Ties resolve to the earliest style in key order, so the
/// answer is a pure function of the rows.
fn dominant_style<'a>(
    rows: &[Row],
    placed: &[PlacedSpan],
    spans: &[SpanInput<'a>],
) -> Option<StyleKey<'a>> {
    let mut counts: BTreeMap<StyleKey<'a>, usize> = BTreeMap::new();
    for row in rows {
        if let Some(style) = row_style(row, placed, spans) {
            *counts.entry(style).or_default() += 1;
        }
    }
    let mut best: Option<(usize, StyleKey<'a>)> = None;
    for (style, count) in counts {
        if best.is_none_or(|(best_count, _)| count > best_count) {
            best = Some((count, style));
        }
    }
    best.map(|(_, style)| style)
}

// --- cells ---------------------------------------------------------------

/// One row's cell in one band column.
#[derive(Clone)]
struct Cell {
    /// Member span indices, X-ordered.
    members: Vec<usize>,
    /// The cell's extent in the reading frame.
    x0: f32,
    x1: f32,
    /// Non-whitespace scalars in the cell.
    chars: usize,
    /// Alphabetic scalars in the cell.
    alpha_chars: usize,
    /// Whitespace-separated words in the cell.
    words: usize,
    /// The first inked member: the cell's style.
    lead: usize,
    /// Whether the cell's text is a number.
    numeric: bool,
    /// Whether the cell opens with a bullet or ordered-list marker.
    marker: bool,
}

/// Every row's cells, indexed by band column: the corridor-indexed mask a
/// record is rebuilt from. A column a row leaves empty stays `None`, which is
/// what tells a blank cell from a wrapped continuation.
fn build_cells(
    rows: &[Row],
    columns: &[(f32, f32)],
    placed: &[PlacedSpan],
    spans: &[SpanInput<'_>],
) -> Vec<Vec<Option<Cell>>> {
    let mut cells: Vec<Vec<Option<Cell>>> = rows
        .iter()
        .map(|row| {
            let mut cells: Vec<Option<Cell>> = (0..columns.len()).map(|_| None).collect();
            for segment in &row.segments {
                let column = column_of(segment, columns);
                let lead = segment
                    .members
                    .iter()
                    .map(|&member| placed[member].index)
                    .find(|&index| has_ink(spans[index].text))
                    .unwrap_or(0);
                let cell = cells[column].get_or_insert_with(|| Cell {
                    members: Vec::new(),
                    x0: segment.x0,
                    x1: segment.x1,
                    chars: 0,
                    alpha_chars: 0,
                    words: 0,
                    lead,
                    numeric: false,
                    marker: false,
                });
                cell.members
                    .extend(segment.members.iter().map(|&member| placed[member].index));
                cell.x0 = cell.x0.min(segment.x0);
                cell.x1 = cell.x1.max(segment.x1);
                cell.chars += segment.chars;
                cell.alpha_chars += segment.alpha_chars;
                cell.words += segment.words;
            }
            cells
        })
        .collect();
    for cell in cells.iter_mut().flat_map(|row| row.iter_mut()).flatten() {
        cell.numeric = members_are_numeric(&cell.members, spans);
        cell.marker = line_starts_marker(spans[cell.lead].text);
    }
    cells
}

/// The band column a segment belongs to: the one it shares the most X with.
fn column_of(segment: &Segment, columns: &[(f32, f32)]) -> usize {
    let mut best = 0usize;
    let mut overlap = f32::NEG_INFINITY;
    for (index, &(x0, x1)) in columns.iter().enumerate() {
        let shared = segment.x1.min(x1) - segment.x0.max(x0);
        if shared > overlap {
            overlap = shared;
            best = index;
        }
    }
    best
}

/// Whether a cell's runs read as one number: digits, with the decimal, group,
/// currency, sign, percent, and parenthesised-negative forms producers use.
fn members_are_numeric(members: &[usize], spans: &[SpanInput<'_>]) -> bool {
    let mut digits = 0usize;
    for &member in members {
        for ch in spans[member].text.chars() {
            match ch {
                '0'..='9' => digits += 1,
                _ if is_numeric_separator(ch) => {}
                _ => return false,
            }
        }
    }
    digits > 0
}

/// The characters that can surround a number's digits without making its cell
/// text.
fn is_numeric_separator(ch: char) -> bool {
    matches!(
        ch,
        ',' | '.'
            | '\''
            | '-'
            | '+'
            | '('
            | ')'
            | '%'
            | '$'
            | '\u{00A0}'
            | '\u{00A3}'
            | '\u{00A5}'
            | '\u{20AC}'
            | '\u{202F}'
            | '\u{2212}'
    ) || ch.is_whitespace()
}

/// One band column's own statistics, measured over the cells it carries.
struct ColumnStats {
    cells: usize,
    alpha_chars: usize,
    median_chars: usize,
    median_alpha: usize,
    median_width: f32,
    max_words: usize,
    numeric_cells: usize,
}

impl ColumnStats {
    fn new(cells: &[Vec<Option<Cell>>], column: usize) -> Self {
        let mut chars: Vec<usize> = Vec::with_capacity(cells.len());
        let mut alpha: Vec<usize> = Vec::with_capacity(cells.len());
        let mut widths: Vec<f32> = Vec::with_capacity(cells.len());
        let mut alpha_chars = 0usize;
        let mut max_words = 0usize;
        let mut numeric_cells = 0usize;
        for cell in cells.iter().filter_map(|row| row[column].as_ref()) {
            chars.push(cell.chars);
            alpha.push(cell.alpha_chars);
            widths.push(cell.x1 - cell.x0);
            alpha_chars += cell.alpha_chars;
            max_words = max_words.max(cell.words);
            if cell.numeric {
                numeric_cells += 1;
            }
        }
        Self {
            cells: chars.len(),
            alpha_chars,
            median_chars: median_usize(chars),
            median_alpha: median_usize(alpha),
            median_width: median_f32(widths),
            max_words,
            numeric_cells,
        }
    }

    /// A short, few-worded cell: a label, a quantity, a category.
    fn is_scalar(&self) -> bool {
        self.median_chars < SCALAR_MAX_CHARS && self.max_words <= SCALAR_MAX_WORDS
    }

    /// A column whose cells are mostly numbers.
    fn is_numeric(&self) -> bool {
        share(self.numeric_cells, self.cells) >= NUMERIC_MIN_SHARE
            && self.max_words <= NUMERIC_MAX_WORDS
    }

    /// Whether the column alone clears the prose floor: enough cells of enough
    /// text, wide enough to be a column of prose rather than a value column.
    fn clears_prose_floor(&self) -> bool {
        self.cells >= MIN_SIDE_ROWS
            && self.alpha_chars >= MIN_SIDE_ALPHA_CHARS
            && self.median_alpha >= MIN_SIDE_MEDIAN_ALPHA_CHARS
            && self.median_width >= MIN_SIDE_MEDIAN_WIDTH_PT
    }
}

/// The shape a verified table band takes.
enum TableShape {
    /// A prose description column beside value columns.
    Description(usize),
    /// A compact schedule of value columns with no prose column.
    Schedule,
}

impl TableShape {
    /// The table's description column, when it has one.
    fn description(&self) -> Option<usize> {
        match self {
            TableShape::Description(column) => Some(*column),
            TableShape::Schedule => None,
        }
    }
}

/// A band's table verdict.
enum TableVerdict {
    /// Verified table records.
    Table(VerifiedBand),
    /// A single-row shaped band: reads inline left to right as prose without
    /// setting the page's table flag or delegating as an unplaced fragment.
    InlineProse(VerifiedBand),
    /// Shaped like a table, but no rule verifies it.
    Invalid,
    /// At least two columns clear the prose floor. Whether this can delegate
    /// depends on whether the whole-page rules can see the band's corridors.
    DenseProse,
    /// Not shaped like a table: prose the caller reads its own way.
    Prose,
}

impl TableVerdict {
    /// This table verdict as the band's verdict.
    fn into_verdict(self) -> BandVerdict {
        match self {
            TableVerdict::Table(band) | TableVerdict::InlineProse(band) => {
                BandVerdict::Verified(band)
            }
            TableVerdict::Invalid => BandVerdict::Invalid,
            TableVerdict::DenseProse | TableVerdict::Prose => BandVerdict::ProseFragment,
        }
    }
}

/// Verify a band as a table.
fn verify_table(
    band: &Band,
    rows: &[Row],
    placed: &[PlacedSpan],
    spans: &[SpanInput<'_>],
    body_font_size: f32,
) -> TableVerdict {
    if band.columns.len() < 2 {
        return TableVerdict::Prose;
    }
    let cells = build_cells(rows, &band.columns, placed, spans);
    let stats: Vec<ColumnStats> = (0..band.columns.len())
        .map(|column| ColumnStats::new(&cells, column))
        .collect();
    // Two columns of prose are two columns of prose. Rejecting them here keeps
    // a dense grid of text a page with no layout rather than a table.
    let prose: Vec<usize> = (0..stats.len())
        .filter(|&column| stats[column].clears_prose_floor())
        .collect();
    if prose.len() >= 2 {
        return TableVerdict::DenseProse;
    }
    // A band shaped like a table is a table the rules cannot verify, not prose,
    // however few rows it has: a description beside a price stays a table when it
    // is two rows long, and the page declines rather than reading its values
    // after its descriptions.
    let shaped = table_shaped(&stats);
    let unverified = || {
        if shaped {
            TableVerdict::Invalid
        } else {
            TableVerdict::Prose
        }
    };
    if rows.len() == 1 {
        // One row of cells reads inline, left to right, without flagging the
        // page as a table or leaving an unplaced fragment beside a real table.
        if !shaped {
            return TableVerdict::Prose;
        }
        return TableVerdict::InlineProse(VerifiedBand::prose(band, rows));
    }
    if rows.len() < MIN_TABLE_ROWS {
        return unverified();
    }
    let shape = match prose.first() {
        Some(&description) if description_table(&cells, &stats, description) => {
            TableShape::Description(description)
        }
        _ if schedule_table(&stats) => TableShape::Schedule,
        _ => return unverified(),
    };
    let pitch = frame_pitch(rows, body_font_size);
    let Some(records) = segment_records(&cells, &stats, &shape, rows, spans, body_font_size, pitch)
    else {
        return TableVerdict::Invalid;
    };
    TableVerdict::Table(VerifiedBand::table(band, rows, cells, records))
}

/// Whether a band's cells are shaped like a table: a description column with at
/// least one scalar or numeric value column to its right, or a numeric column
/// when no prose description column is present, in a band of more than one
/// column.
///
/// Aligned with [`description_table`] and [`schedule_table`] and measured per
/// column so the answer does not depend on the band's row count: a description
/// with a value column to its right or a prose-free numeric schedule is
/// table-shaped at any length, while a left-margin date rail beside prose, two
/// columns of text, or non-numeric labels alone are not.
fn table_shaped(stats: &[ColumnStats]) -> bool {
    if stats.len() < 2 {
        return false;
    }
    if let Some(description) = stats
        .iter()
        .position(|column| !column.is_scalar() && !column.is_numeric())
    {
        return stats[description + 1..]
            .iter()
            .any(|column| column.is_scalar() || column.is_numeric());
    }
    stats.iter().any(ColumnStats::is_numeric)
}

/// How one row of a description/value table relates to record boundaries.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RowRole {
    /// No populated column beside the description: a wrapped continuation, a
    /// subheader, or a gap-separated leading caption or trailing note.
    DescriptionOnly,
    /// Positive record anchor: carries a numeric value cell or a cell in a
    /// numeric column, carries two or more populated value columns beside the
    /// description, or carries any value column in an all-scalar table.
    Anchor,
    /// Carries exactly one populated non-numeric column beside the description
    /// while every numeric column in the table is blank on this row. Under
    /// uniform pitch this cannot be distinguished from a second wrapped scalar
    /// column versus a separate record whose numeric cell was left blank.
    AmbiguousScalarOnly,
}

/// Classify a row of a description/value table by its populated columns beside
/// `description`.
fn classify_row(
    row: &[Option<Cell>],
    stats: &[ColumnStats],
    description: usize,
    has_numeric: bool,
) -> RowRole {
    let mut beside_description = 0usize;
    let mut has_numeric_value = false;
    for (column, cell) in row.iter().enumerate() {
        if column == description {
            continue;
        }
        let Some(cell) = cell else {
            continue;
        };
        beside_description += 1;
        if stats[column].is_numeric() || cell.numeric {
            has_numeric_value = true;
        }
    }
    if beside_description == 0 {
        RowRole::DescriptionOnly
    } else if has_numeric_value || beside_description >= 2 || !has_numeric {
        RowRole::Anchor
    } else {
        RowRole::AmbiguousScalarOnly
    }
}

/// Whether a description/value table has at least one numeric column beside
/// `description`.
fn has_numeric_value_column(stats: &[ColumnStats], description: usize) -> bool {
    stats
        .iter()
        .enumerate()
        .any(|(column, stat)| column != description && stat.is_numeric())
}

/// T1 (description + scalar/numeric columns): one prose description column, at
/// least one value column to its right, and the anchored value cells on their
/// descriptions' baselines.
fn description_table(
    cells: &[Vec<Option<Cell>>],
    stats: &[ColumnStats],
    description: usize,
) -> bool {
    // A description with no value column to its right is not this shape: a
    // marker column on its left and text on its right is a list item, and the
    // whole-page rules read it as one.
    if description + 1 == stats.len() {
        return false;
    }
    let mut value_columns = 0usize;
    for (column, stat) in stats.iter().enumerate() {
        if column == description {
            continue;
        }
        if !(stat.is_scalar() || stat.is_numeric()) {
            return false;
        }
        value_columns += 1;
    }
    if value_columns == 0 {
        return false;
    }
    let has_numeric = has_numeric_value_column(stats, description);
    let mut anchored = 0usize;
    let mut aligned = 0usize;
    for row in cells {
        if classify_row(row, stats, description, has_numeric) != RowRole::Anchor {
            continue;
        }
        anchored += 1;
        if row[description].is_some() {
            aligned += 1;
        }
    }
    anchored > 0 && share(aligned, anchored) >= ALIGNED_MIN_SHARE
}

/// T2 (compact schedule): no prose column at all, and at least one numeric
/// column among the scalar or numeric ones.
fn schedule_table(stats: &[ColumnStats]) -> bool {
    let mut numeric = 0usize;
    let mut value_columns = 0usize;
    for stats in stats {
        if stats.is_numeric() {
            numeric += 1;
        }
        if stats.is_scalar() || stats.is_numeric() {
            value_columns += 1;
        } else {
            return false;
        }
    }
    numeric >= 1 && value_columns >= 2
}

// --- records -------------------------------------------------------------

/// One logical table record: the consecutive band rows a reader takes as one
/// entry, with its wrapped cell lines and its values.
struct Record {
    start: usize,
    end: usize,
}

/// Cut a band's rows into logical records.
///
/// A gap clearly wider than the band's own leading starts a new region. Within
/// a region the anchor rows decide the alignment: every row carrying an anchor
/// is its own record, one anchor owns a gap-separated region (including any
/// secondary wrapped scalar lines), and a region that begins with an anchor
/// reads top-aligned while one that ends with an anchor reads bottom-aligned.
/// A single description-only row separated by a vertical gap at the very top
/// or bottom of the band is preserved as a caption or trailing note. A region
/// with continuations on both ends, an ambiguous uniform-pitch scalar-only row,
/// or an interior/multi-row value-free region declines rather than guessing.
fn segment_records(
    cells: &[Vec<Option<Cell>>],
    stats: &[ColumnStats],
    shape: &TableShape,
    rows: &[Row],
    spans: &[SpanInput<'_>],
    body_font_size: f32,
    pitch: f32,
) -> Option<Vec<Record>> {
    let Some(description) = shape.description() else {
        // A schedule has no prose column, so every row is a complete record.
        return Some(
            (0..cells.len())
                .map(|row| Record {
                    start: row,
                    end: row + 1,
                })
                .collect(),
        );
    };
    let has_numeric = has_numeric_value_column(stats, description);
    let roles: Vec<RowRole> = cells
        .iter()
        .map(|row| classify_row(row, stats, description, has_numeric))
        .collect();

    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for row in 1..rows.len() {
        if vertical_gap_breaks(
            rows[row - 1].baseline,
            rows[row].baseline,
            body_font_size,
            Some(pitch),
        ) {
            groups.push((start, row));
            start = row;
        }
    }
    groups.push((start, rows.len()));

    let one_region = groups.len() == 1;
    let mut records: Vec<Record> = Vec::with_capacity(groups.len());
    for (group_index, &(group_start, group_end)) in groups.iter().enumerate() {
        let group = &roles[group_start..group_end];
        let anchored = group
            .iter()
            .filter(|&&role| role == RowRole::Anchor)
            .count();
        let ambiguous = group
            .iter()
            .filter(|&&role| role == RowRole::AmbiguousScalarOnly)
            .count();
        if anchored == group.len() {
            // Every row carries its own anchor: one record per row.
            records.extend((group_start..group_end).map(|row| Record {
                start: row,
                end: row + 1,
            }));
            continue;
        }
        if anchored == 0 {
            // A gap-separated single description-only row at the top or bottom
            // of the band is a table caption or trailing note. Interior and
            // multi-row value-free regions cannot tell wrapped blank-value
            // records from sub-items and fail closed.
            if groups.len() >= 2
                && group.len() == 1
                && (group_index == 0 || group_index + 1 == groups.len())
                && ambiguous == 0
            {
                records.push(Record {
                    start: group_start,
                    end: group_end,
                });
                continue;
            }
            return None;
        }
        if anchored == 1 {
            if one_region && ambiguous > 0 {
                // Without a record gap, an ambiguous scalar-only row cannot be
                // distinguished from a separate record with a blank numeric cell.
                return None;
            }
            let anchor = group
                .iter()
                .position(|&role| role == RowRole::Anchor)
                .expect("one anchor row is present");
            if one_region && anchor > 0 && anchor + 1 < group.len() {
                // An interior anchor row in the band's only region has no gap
                // or boundary alignment that gives the rows on both sides to
                // one record. They could be blank-value records or sub-items.
                return None;
            }
            // Region gaps or an anchor on the boundary supply the ownership
            // evidence for the rest of this region.
            records.push(Record {
                start: group_start,
                end: group_end,
            });
            continue;
        }
        if ambiguous > 0 {
            // In a multi-anchor region, an ambiguous scalar-only row could be
            // either a wrapped scalar continuation or a separate record whose
            // numeric cell was left blank.
            return None;
        }
        let first_anchored = group[0] == RowRole::Anchor;
        let second_anchored = group[1] == RowRole::Anchor;
        let last_anchored = group[group.len() - 1] == RowRole::Anchor;
        let prev_last_anchored = group[group.len() - 2] == RowRole::Anchor;
        let top_evidence = first_anchored && !second_anchored;
        let bottom_evidence = last_anchored && !prev_last_anchored;
        if top_evidence && bottom_evidence {
            return None;
        }
        if !top_evidence && !bottom_evidence && first_anchored && last_anchored {
            // Both boundaries are flat records. A continuation between them
            // could belong to either neighbour, so neither branch has evidence.
            return None;
        }
        if first_anchored && !bottom_evidence {
            // Two opening anchor rows provide no top-boundary signal, so
            // positive bottom evidence decides ownership instead of the first
            // row alone.
            let mut record_start = group_start;
            for (offset, &role) in group.iter().enumerate() {
                if offset > 0 && role == RowRole::Anchor {
                    records.push(Record {
                        start: record_start,
                        end: group_start + offset,
                    });
                    record_start = group_start + offset;
                }
            }
            records.push(Record {
                start: record_start,
                end: group_end,
            });
        } else if last_anchored {
            let mut record_start = group_start;
            for (offset, &role) in group.iter().enumerate() {
                if role == RowRole::Anchor {
                    records.push(Record {
                        start: record_start,
                        end: group_start + offset + 1,
                    });
                    record_start = group_start + offset + 1;
                }
            }
            if record_start < group_end {
                records.push(Record {
                    start: record_start,
                    end: group_end,
                });
            }
        } else {
            return None;
        }
    }
    Some(split_style_changes(records, cells, description, spans))
}

/// Split a record wherever a continuation row is set in another style, so a
/// bold section subheader opens its own record instead of merging into the
/// description above it, and wherever a continuation row opens a list item.
fn split_style_changes(
    records: Vec<Record>,
    cells: &[Vec<Option<Cell>>],
    description: usize,
    spans: &[SpanInput<'_>],
) -> Vec<Record> {
    let mut split: Vec<Record> = Vec::with_capacity(records.len());
    for record in records {
        let mut start = record.start;
        let mut reference: Option<usize> = None;
        for (row, row_cells) in cells.iter().enumerate().take(record.end).skip(record.start) {
            let Some(cell) = &row_cells[description] else {
                continue;
            };
            let breaks = row > start
                && reference.is_some_and(|lead| {
                    !same_style(&spans[lead], &spans[cell.lead]) || cell.marker
                });
            if breaks {
                split.push(Record { start, end: row });
                start = row;
            }
            reference = Some(cell.lead);
        }
        split.push(Record {
            start,
            end: record.end,
        });
    }
    split
}

/// Render each record as its own block of visual lines.
///
/// A record whose cells are all single lines reads left to right on one line. A
/// record with a wrapped column keeps the cell's own lines as soft wraps, puts
/// the columns before it on the first line, and appends the scalar columns
/// after it to the last line, so a wrapped description is never split across
/// the values beside it. Several wrapped columns read column by column in the
/// same way, and their trailing single-line cells join the last line once.
fn emit_records(
    cells: &[Vec<Option<Cell>>],
    records: &[Record],
    columns: usize,
) -> Vec<VisualLine> {
    let mut lines: Vec<VisualLine> = Vec::new();
    for record in records {
        let mut cell_lines: Vec<Vec<Vec<usize>>> = (0..columns).map(|_| Vec::new()).collect();
        for row in cells.iter().take(record.end).skip(record.start) {
            for (column, cell) in row.iter().enumerate() {
                if let Some(cell) = cell {
                    cell_lines[column].push(cell.members.clone());
                }
            }
        }
        let first_wrapped = (0..columns).find(|&column| cell_lines[column].len() >= 2);
        let Some(first_wrapped) = first_wrapped else {
            let members: Vec<usize> = cell_lines.into_iter().flatten().flatten().collect();
            if !members.is_empty() {
                lines.push(VisualLine::unmeasured(members, true, LineFlow::Table));
            }
            continue;
        };
        let mut cell_lines = cell_lines.into_iter();
        let mut prefix: Vec<usize> = Vec::new();
        for column_lines in cell_lines.by_ref().take(first_wrapped) {
            prefix.extend(column_lines.into_iter().flatten());
        }
        let mut record_lines: Vec<Vec<usize>> = Vec::new();
        for column_lines in cell_lines {
            let wrapped = column_lines.len() > 1;
            let mut column_lines = column_lines.into_iter();
            let Some(first) = column_lines.next() else {
                continue;
            };
            if record_lines.is_empty() {
                let mut members = std::mem::take(&mut prefix);
                members.extend(first);
                record_lines.push(members);
                record_lines.extend(column_lines);
            } else if wrapped {
                record_lines.push(first);
                record_lines.extend(column_lines);
            } else if let Some(last) = record_lines.last_mut() {
                last.extend(first);
            }
        }
        for (position, members) in record_lines.into_iter().enumerate() {
            if members.is_empty() {
                continue;
            }
            lines.push(VisualLine::unmeasured(
                members,
                position == 0,
                LineFlow::Table,
            ));
        }
    }
    lines
}

// --- the page's layout ---------------------------------------------------

/// Combined gutter corridor and minimum vertical overlap across the page's
/// verified two-column bands.
struct TwoColumnFamily {
    gutter: (f32, f32),
    vertical_overlap: f32,
}

/// The one render-X gutter family the page's two-flow bands share.
///
/// `Some(None)` when the page has no two-flow band, `Some(Some(family))` when
/// every one of them lies in one corridor family, and `None` when two of them
/// sit in separate corridors the layout cannot report at once.
fn gutter_family(bands: &[VerifiedBand]) -> Option<Option<TwoColumnFamily>> {
    let mut family: Option<TwoColumnFamily> = None;
    for band in bands {
        let BandPlan::Prose2Col {
            gutter,
            vertical_overlap,
            ..
        } = band.plan
        else {
            continue;
        };
        family = Some(match family {
            None => TwoColumnFamily {
                gutter,
                vertical_overlap,
            },
            Some(current) => {
                if gutter.0 > current.gutter.1 || current.gutter.0 > gutter.1 {
                    return None;
                }
                TwoColumnFamily {
                    gutter: (
                        current.gutter.0.min(gutter.0),
                        current.gutter.1.max(gutter.1),
                    ),
                    vertical_overlap: current.vertical_overlap.min(vertical_overlap),
                }
            }
        });
    }
    Some(family)
}

/// Materialize one verified band's visual lines.
fn build_band_lines(
    band: &VerifiedBand,
    frame: &OrientationFrame,
    body_font_size: f32,
) -> Vec<VisualLine> {
    let rows = &frame.rows[band.start..band.end];
    match &band.plan {
        BandPlan::Prose => single_column_lines(rows, &frame.placed, body_font_size),
        BandPlan::Prose2Col { gutter, .. } => {
            two_column_lines(rows, &frame.placed, *gutter, body_font_size)
        }
        BandPlan::Table {
            cells,
            records,
            column_count,
        } => emit_records(cells, records, *column_count),
    }
}

/// The page's layout and reading order from its verified bands, top to bottom.
///
/// A page whose bands are all one flow publishes one column. A page that also
/// carries two-flow prose keeps that verdict and its gutter, and everything
/// outside those two flows counts towards the crossing share: a page whose
/// tables carry most of its text is not a two-column page.
fn assemble(
    bands: Vec<VerifiedBand>,
    frame: &OrientationFrame,
    body_font_size: f32,
    minor_alpha: usize,
) -> Option<PrimaryFlow> {
    let family = gutter_family(&bands)?;
    let Some(family) = family else {
        let mut lines: Vec<VisualLine> = Vec::new();
        for band in &bands {
            lines.extend(build_band_lines(band, frame, body_font_size));
        }
        return Some(PrimaryFlow {
            columns: ColumnLayout {
                column_count: 1,
                gutter: None,
                left_line_count: lines.len(),
                right_line_count: 0,
                vertical_overlap_ratio: None,
                crossing_ratio: None,
            },
            lines,
        });
    };

    // Title rows are bands of their own, so the per-band two-column check
    // cannot see a banner that also carries body text on both sides. Test the
    // published union and each band's own gutter: overlapping shifted gutters
    // can hide a mixed row from the union's centre alone.
    let crossing = CrossingBodyIndex::new(&frame.rows);
    if crossing.mixes((family.gutter.0 + family.gutter.1) * 0.5)
        || bands.iter().any(|band| match band.plan {
            BandPlan::Prose2Col { gutter, .. } => crossing.mixes((gutter.0 + gutter.1) * 0.5),
            BandPlan::Prose | BandPlan::Table { .. } => false,
        })
    {
        return None;
    }
    let total_alpha: usize = bands.iter().map(|band| band.alpha_chars).sum::<usize>() + minor_alpha;
    let body_alpha: usize = bands
        .iter()
        .map(|band| match band.plan {
            BandPlan::Prose2Col { body_alpha, .. } => body_alpha,
            BandPlan::Prose | BandPlan::Table { .. } => 0,
        })
        .sum();
    let crossing_ratio = share(total_alpha.saturating_sub(body_alpha), total_alpha);
    if crossing_ratio > MAX_CROSSING_RATIO {
        return None;
    }
    let mut lines: Vec<VisualLine> = Vec::new();
    let mut side_rows = (0usize, 0usize);
    for band in &bands {
        if let BandPlan::Prose2Col {
            side_rows: (left, right),
            ..
        } = band.plan
        {
            side_rows.0 += left;
            side_rows.1 += right;
        }
        lines.extend(build_band_lines(band, frame, body_font_size));
    }
    Some(PrimaryFlow {
        columns: ColumnLayout {
            column_count: 2,
            gutter: Some(family.gutter),
            left_line_count: side_rows.0,
            right_line_count: side_rows.1,
            vertical_overlap_ratio: Some(family.vertical_overlap),
            crossing_ratio: Some(crossing_ratio),
        },
        lines,
    })
}

#[cfg(test)]
mod tests;
