//! The XLSX surfaces: the sparse-column compaction the oxide conversion lane
//! applies before rendering, and the structure builder with its cell-text
//! accounting, entry caps, and temporal decoding over `office_oxide`'s raw
//! layer.

use std::collections::HashMap;
use std::sync::Arc;

use crate::xlsx_temporal;

use super::{
    DEFAULT_XLSX_CELL_CHARS, MAX_STRUCTURE_ENTRIES, MAX_XLSX_STRUCTURE_TEXT_BYTES, XlsxCell,
    XlsxComment, XlsxDefinedName, XlsxHyperlink, XlsxScalar, XlsxSheet, XlsxStructure,
};

/// Maximum empty columns in an XLSX worksheet left uncompacted on
/// `backend="oxide"`. Normal spreadsheets with a handful of leading or visual
/// spacer columns keep their exact layout without cloning, while sparse sheets
/// (such as cells placed in column `XFD`, index 16,383) compact away all-empty
/// columns so GFM table rendering does not emit tens of megabytes of empty
/// `| |` padding.
const OXIDE_XLSX_MAX_EMPTY_COLS: usize = 16;

fn xlsx_cell_has_content(cell: &office_oxide::xlsx::Cell) -> bool {
    !matches!(cell.value, office_oxide::xlsx::CellValue::Empty) || cell.formula().is_some()
}

/// Collect the raw column span and sorted, deduplicated non-empty column
/// indices of one worksheet.
fn xlsx_sheet_column_profile(ws: &office_oxide::xlsx::Worksheet) -> (usize, Vec<u32>) {
    let mut raw_width = 0usize;
    let mut populated = Vec::new();
    for row in &ws.rows {
        for cell in &row.cells {
            raw_width = raw_width.max(cell.reference.col as usize + 1);
            if xlsx_cell_has_content(cell) {
                populated.push(cell.reference.col);
            }
        }
    }
    populated.sort_unstable();
    populated.dedup();
    (raw_width, populated)
}

pub(super) fn xlsx_has_sparse_empty_columns(doc: &office_oxide::xlsx::XlsxDocument) -> bool {
    doc.worksheets.iter().any(|ws| {
        if ws.rows.is_empty() {
            return false;
        }
        let (raw_width, populated) = xlsx_sheet_column_profile(ws);
        raw_width.saturating_sub(populated.len()) > OXIDE_XLSX_MAX_EMPTY_COLS
    })
}

/// Compact all-empty columns in sparse worksheets to dense 0-based indices so
/// `office_oxide`'s GFM table renderer only pads populated columns.
pub(super) fn compact_sparse_xlsx_columns(doc: &mut office_oxide::xlsx::XlsxDocument) {
    for ws in &mut doc.worksheets {
        if ws.rows.is_empty() {
            continue;
        }
        let (raw_width, populated) = xlsx_sheet_column_profile(ws);
        if raw_width.saturating_sub(populated.len()) <= OXIDE_XLSX_MAX_EMPTY_COLS {
            continue;
        }
        if populated.is_empty() {
            ws.rows.clear();
            continue;
        }
        for row in &mut ws.rows {
            row.cells.retain(xlsx_cell_has_content);
            for cell in &mut row.cells {
                if let Ok(dense_col) = populated.binary_search(&cell.reference.col) {
                    cell.reference.col = dense_col as u32;
                }
            }
        }
    }
}

/// The XLSX structure builder: sheets from the raw layer's OWN worksheet
/// list filtered by kind (chartsheets/dialogs are kind-tagged entries
/// INSIDE `worksheets` in the pinned office_oxide — `Worksheet::without_cells` — so the
/// filter is on `Worksheet.kind`, never a zip against `workbook.sheets`),
/// the used range computed from the parsed cells, and the cells' values
/// as the file states them.
pub(super) fn structure_xlsx(
    raw: &office_oxide::xlsx::XlsxDocument,
    max_cell_chars: Option<usize>,
) -> XlsxStructure {
    use office_oxide::ir::SheetKind;
    let mut walk = XlsxTextWalk::new(raw, max_cell_chars.unwrap_or(DEFAULT_XLSX_CELL_CHARS));

    // Phase 1: marshal and charge all file-controlled workbook and worksheet
    // metadata first (defined names, chartsheet names, unreadable-sheet and
    // unreadable-part names, then worksheet headers/merges/hyperlinks/comments)
    // against both the unified 200,000-entry cap and the 64 MiB cumulative
    // text budget so normal metadata survives cell fan-out while hostile
    // metadata stays bounded.
    let mut defined_names = Vec::new();
    for name in &raw.workbook.defined_names {
        let (capped_name, name_cut) = walk.cap_owned(&name.name);
        let (capped_value, value_cut) = walk.cap_owned(&name.value);
        let raw_sheet_name = name
            .local_sheet_id
            .and_then(|id| raw.workbook.sheets.get(id as usize))
            .map(|sheet| sheet.name.as_str());
        let (capped_sheet_name, sheet_cut) = walk.cap_opt(raw_sheet_name);
        let entry_bytes = capped_name
            .len()
            .saturating_add(capped_value.len())
            .saturating_add(capped_sheet_name.as_deref().map_or(0, str::len));
        let text_truncated = name_cut || value_cut || sheet_cut;
        if !walk.admit_metadata_entry(entry_bytes, text_truncated) {
            break;
        }
        defined_names.push(XlsxDefinedName {
            name: capped_name,
            value: capped_value,
            local_sheet_id: name.local_sheet_id,
            local_sheet_name: capped_sheet_name,
            hidden: name.hidden,
            text_truncated,
        });
    }

    let mut chartsheets = Vec::new();
    for ws in raw
        .worksheets
        .iter()
        .filter(|ws| matches!(ws.kind, SheetKind::Chart | SheetKind::Dialog))
    {
        let (capped_name, cut) = walk.cap_owned(&ws.name);
        if !walk.admit_metadata_entry(capped_name.len(), cut) {
            break;
        }
        chartsheets.push(capped_name);
    }

    let mut unreadable_sheets = Vec::new();
    for (name, _) in &raw.unreadable_sheets {
        let (capped_name, cut) = walk.cap_owned(name);
        if !walk.admit_metadata_entry(capped_name.len(), cut) {
            break;
        }
        unreadable_sheets.push(capped_name);
    }
    if raw.unreadable_sheets_omitted > 0 {
        walk.entries_truncated = true;
    }

    let mut unreadable_parts = Vec::new();
    for (name, _) in &raw.unreadable_parts {
        let (capped_name, cut) = walk.cap_owned(name);
        if !walk.admit_metadata_entry(capped_name.len(), cut) {
            break;
        }
        unreadable_parts.push(capped_name);
    }
    if raw.unreadable_parts_omitted > 0 {
        walk.entries_truncated = true;
    }

    let mut worksheets: Vec<(&office_oxide::xlsx::Worksheet, XlsxSheet)> = Vec::new();
    for ws in raw
        .worksheets
        .iter()
        .filter(|ws| matches!(ws.kind, SheetKind::Worksheet | SheetKind::Macro))
    {
        let Some(sheet) = structure_sheet_metadata(ws, &mut walk) else {
            break;
        };
        worksheets.push((ws, sheet));
    }

    // Phase 2: marshal cells afterward in document order against the
    // remaining entry and cumulative text budgets.
    let mut sheets = Vec::with_capacity(worksheets.len());
    for (ws, mut sheet) in worksheets {
        structure_sheet_cells(ws, &mut sheet.cells, &mut walk);
        sheets.push(sheet);
    }

    XlsxStructure {
        sheets,
        chartsheets,
        defined_names,
        date1904: raw.workbook.date1904,
        unreadable_sheets,
        unreadable_parts,
        entries_truncated: walk.entries_truncated,
        text_truncated: walk.text_truncated,
        number_format_omitted: walk.styles.number_format_omitted,
    }
}

/// The xlsx walk's budget and text state, shared across every sheet: the
/// per-field character cap, the unified entry cap, the shared-string memo,
/// the cumulative emitted-text budget, and the payload-level truncation
/// flags.
///
/// The memo is the fan-out bound: a string repeated across thousands of
/// cells is capped ONCE per SST index and the resulting `Arc<str>` is
/// cloned into every cell, so the payload holds one allocation per unique
/// string, never one per cell. All other file-controlled variable-length
/// text fields (inline/error/formula/comment/defined-name/hyperlink/sheet/
/// chartsheet/unreadable-sheet/unreadable-part/merged-cell strings) are
/// capped per field without interning. Temporal ISO values are bounded by
/// construction and exempt from `max_cell_chars`, and number-format codes
/// keep their own 255-scalar-value cap while charging their emitted UTF-8
/// bytes per cell.
struct XlsxTextWalk<'a> {
    raw: &'a office_oxide::xlsx::XlsxDocument,
    max_cell_chars: usize,
    /// Unified remaining entry budget ([`MAX_STRUCTURE_ENTRIES`]), charged by
    /// every admitted metadata entry (defined name, chartsheet, unreadable
    /// sheet, unreadable part, worksheet header, merged cell, hyperlink,
    /// comment) and every admitted cell.
    remaining_entries: usize,
    remaining_text_bytes: usize,
    shared: HashMap<u32, (Arc<str>, bool)>,
    /// The workbook style table, compiled at most once per distinct
    /// `cellXfs` index (format strings are bounded per style and shared via
    /// `Arc<str>`, while each emitted cell charges its `number_format` UTF-8
    /// bytes against `remaining_text_bytes`).
    styles: xlsx_temporal::StyleCompiler<'a>,
    /// True once the cumulative text budget stopped cell emission.
    budget_exhausted: bool,
    /// True when emission stopped at [`MAX_STRUCTURE_ENTRIES`] or when
    /// [`MAX_XLSX_STRUCTURE_TEXT_BYTES`] omitted any entry.
    entries_truncated: bool,
    /// True when any covered text field was capped, or the cumulative budget
    /// omitted an entry (`XlsxStructure::text_truncated`).
    text_truncated: bool,
}

/// Result of attempting to admit one XLSX structure entry against the unified
/// entry cap and cumulative text budget.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmissionOutcome {
    Admitted,
    EntryCapReached,
    TextBudgetReached,
}

impl<'a> XlsxTextWalk<'a> {
    fn new(raw: &'a office_oxide::xlsx::XlsxDocument, max_cell_chars: usize) -> Self {
        Self {
            raw,
            max_cell_chars,
            remaining_entries: MAX_STRUCTURE_ENTRIES,
            remaining_text_bytes: MAX_XLSX_STRUCTURE_TEXT_BYTES,
            shared: HashMap::new(),
            styles: xlsx_temporal::StyleCompiler::new(raw.styles.as_ref()),
            budget_exhausted: false,
            entries_truncated: false,
            text_truncated: false,
        }
    }

    /// The compiled number format for one cell's style index, `None` for an
    /// unstyled cell (or a workbook with no stylesheet part).
    fn compiled_style(&mut self, style_index: Option<u32>) -> Option<xlsx_temporal::CompiledStyle> {
        self.styles.compiled(style_index)
    }

    /// One shared string, capped once at the per-field limit and memoized
    /// by SST index. A missing index is the renderer's own empty string.
    fn shared_string(&mut self, index: u32) -> (Arc<str>, bool) {
        if let Some(hit) = self.shared.get(&index) {
            return hit.clone();
        }
        let text = self.raw.shared_strings.get(index).unwrap_or("");
        let (bounded, truncated) = cap_cell_text(text, self.max_cell_chars);
        let interned = (Arc::<str>::from(bounded), truncated);
        self.shared.insert(index, interned.clone());
        interned
    }

    /// An inline or error string the raw layer owns: capped at the per-field
    /// limit and copied into the cell's own `Arc` (the raw layer keeps
    /// ownership, so the payload cannot share it).
    fn borrowed_text(&self, text: &str) -> (Arc<str>, bool) {
        let (bounded, truncated) = cap_cell_text(text, self.max_cell_chars);
        (Arc::<str>::from(bounded), truncated)
    }

    /// Cap an owned string field at the per-field character limit.
    fn cap_owned(&self, text: &str) -> (String, bool) {
        let (bounded, truncated) = cap_cell_text(text, self.max_cell_chars);
        (bounded.to_string(), truncated)
    }

    /// Cap an optional string field at the per-field character limit.
    fn cap_opt(&self, text: Option<&str>) -> (Option<String>, bool) {
        match text {
            Some(s) => {
                let (bounded, truncated) = cap_cell_text(s, self.max_cell_chars);
                (Some(bounded.to_string()), truncated)
            }
            None => (None, false),
        }
    }

    /// Admit one XLSX entry against the unified entry cap and cumulative text
    /// budget, propagating shared truncation flags centrally. Entry-cap refusal
    /// sets only `entries_truncated`; text-budget refusal sets both
    /// `entries_truncated` and `text_truncated`.
    fn admit_entry(&mut self, bytes: usize, item_truncated: bool) -> AdmissionOutcome {
        if self.remaining_entries == 0 {
            self.entries_truncated = true;
            return AdmissionOutcome::EntryCapReached;
        }
        if bytes > self.remaining_text_bytes {
            self.entries_truncated = true;
            self.text_truncated = true;
            return AdmissionOutcome::TextBudgetReached;
        }
        self.remaining_entries -= 1;
        self.remaining_text_bytes -= bytes;
        self.text_truncated |= item_truncated;
        AdmissionOutcome::Admitted
    }

    /// Admit one metadata entry (or worksheet header) against the unified
    /// entry cap and cumulative text budget.
    fn admit_metadata_entry(&mut self, bytes: usize, item_truncated: bool) -> bool {
        matches!(
            self.admit_entry(bytes, item_truncated),
            AdmissionOutcome::Admitted
        )
    }

    /// Check whether another cell may be considered before inspecting it:
    /// refuses once either the entry cap or the cumulative text budget has
    /// already stopped cell emission.
    fn has_cell_capacity(&mut self) -> bool {
        if self.remaining_entries == 0 || self.budget_exhausted {
            self.entries_truncated = true;
            return false;
        }
        true
    }

    /// Admit one cell against the unified entry cap and cumulative text
    /// budget, latching `budget_exhausted` on text-budget exhaustion so later
    /// cells short-circuit before formatting.
    fn admit_cell_entry(&mut self, bytes: usize, item_truncated: bool) -> bool {
        match self.admit_entry(bytes, item_truncated) {
            AdmissionOutcome::Admitted => true,
            AdmissionOutcome::EntryCapReached => false,
            AdmissionOutcome::TextBudgetReached => {
                self.budget_exhausted = true;
                false
            }
        }
    }
}

/// Bound `text` to `limit` Unicode scalar values: the borrowed prefix and
/// whether anything was cut. UTF-8 codepoint-boundary safe and no
/// ellipsis. The `len() <= limit` fast path is O(1) and exact (a byte
/// count is never below the scalar count), so short strings are never
/// scanned.
fn cap_cell_text(text: &str, limit: usize) -> (&str, bool) {
    if text.len() <= limit {
        return (text, false);
    }
    match text.char_indices().nth(limit) {
        Some((cut, _)) => (&text[..cut], true),
        None => (text, false),
    }
}

/// The cell coordinate to report, with office_oxide 0.1.17's implicit-row
/// fallback corrected: its `xlsx/worksheet.rs` stores a `<c>` without `r`
/// with the enclosing row element's own 1-based `Row::index` in the 0-based
/// `CellRef::row` slot, while an explicit `c/@r` parses to `row - 1`. A
/// well-formed explicit reference inside `<row r="N">` is `N - 1`, so a cell
/// that sits at `N` came from the row default or from a malformed explicit
/// reference the parser placed there. A no-op for every well-formed sheet
/// once office_oxide defaults implicit cells to `row_index - 1`.
#[inline]
fn effective_xlsx_cell_ref(
    row_index: u32,
    cell_ref: &office_oxide::xlsx::CellRef,
) -> office_oxide::xlsx::CellRef {
    let row = if row_index > 0 && cell_ref.row == row_index {
        row_index - 1
    } else {
        cell_ref.row
    };
    office_oxide::xlsx::CellRef {
        col: cell_ref.col,
        row,
    }
}

/// Phase 1 for one worksheet: sheet header (`name`, `declared_dimension`,
/// and `damage`), computed used range, bounded merged ranges, hyperlinks and
/// comments, and upstream loss propagation. Returns `None` if the sheet's
/// header itself does not fit the remaining entry or cumulative text budget
/// (omitting the sheet whole).
fn structure_sheet_metadata(
    ws: &office_oxide::xlsx::Worksheet,
    walk: &mut XlsxTextWalk<'_>,
) -> Option<XlsxSheet> {
    let (name, name_cut) = walk.cap_owned(&ws.name);
    let (declared_dimension, dim_cut) = walk.cap_opt(ws.dimension.as_deref());
    let (damage, damage_cut) = walk.cap_opt(ws.damage.as_deref());
    let header_bytes = name
        .len()
        .saturating_add(declared_dimension.as_deref().map_or(0, str::len))
        .saturating_add(damage.as_deref().map_or(0, str::len));
    let header_cut = name_cut || dim_cut || damage_cut;
    if !walk.admit_metadata_entry(header_bytes, header_cut) {
        return None;
    }

    let state = match ws.state {
        office_oxide::xlsx::SheetState::Visible => "visible",
        office_oxide::xlsx::SheetState::Hidden => "hidden",
        office_oxide::xlsx::SheetState::VeryHidden => "veryHidden",
    };
    // The used range: computed from the parsed cells — min/max over
    // every present cell, styled-but-empty included (Excel's own
    // used-range notion). The declared <dimension> rides beside it for
    // provenance, never as the source.
    let mut min_row = u32::MAX;
    let mut min_col = u32::MAX;
    let mut max_row = 0u32;
    let mut max_col = 0u32;
    let mut any = false;
    for row in &ws.rows {
        for cell in &row.cells {
            let cell_ref = effective_xlsx_cell_ref(row.index, &cell.reference);
            any = true;
            min_row = min_row.min(cell_ref.row);
            min_col = min_col.min(cell_ref.col);
            max_row = max_row.max(cell_ref.row);
            max_col = max_col.max(cell_ref.col);
        }
    }
    let used_range = any.then(|| {
        format!(
            "{mincol}{minr}:{maxcol}{maxr}",
            mincol = office_oxide::xlsx::CellRef::col_name(min_col),
            minr = min_row + 1,
            maxcol = office_oxide::xlsx::CellRef::col_name(max_col),
            maxr = max_row + 1,
        )
    });

    let mut merged_cells = Vec::new();
    for range in &ws.merged_cells {
        let (capped_range, range_cut) = walk.cap_owned(range);
        if !walk.admit_metadata_entry(capped_range.len(), range_cut) {
            break;
        }
        merged_cells.push(capped_range);
    }

    let mut hyperlinks = Vec::new();
    for link in &ws.hyperlinks {
        let (cell_ref, ref_cut) = walk.cap_owned(&link.cell_ref);
        let (raw_href, raw_anchor) = match &link.target {
            office_oxide::xlsx::HyperlinkTarget::External(url) => (Some(url.as_ref()), None),
            office_oxide::xlsx::HyperlinkTarget::Internal(anchor) => (None, Some(anchor.as_str())),
        };
        let (href, href_cut) = walk.cap_opt(raw_href);
        let (anchor, anchor_cut) = walk.cap_opt(raw_anchor);
        let (tooltip, tooltip_cut) = walk.cap_opt(link.tooltip.as_deref());
        let entry_bytes = cell_ref
            .len()
            .saturating_add(href.as_deref().map_or(0, str::len))
            .saturating_add(anchor.as_deref().map_or(0, str::len))
            .saturating_add(tooltip.as_deref().map_or(0, str::len));
        let text_truncated = ref_cut || href_cut || anchor_cut || tooltip_cut;
        if !walk.admit_metadata_entry(entry_bytes, text_truncated) {
            break;
        }
        hyperlinks.push(XlsxHyperlink {
            cell_ref,
            href,
            anchor,
            tooltip,
            text_truncated,
        });
    }

    let mut comments = Vec::new();
    let mut local_comments_omitted = false;
    for comment in ws.comments.iter() {
        let (cell_ref, ref_cut) = walk.cap_owned(&comment.cell_ref);
        let (author, author_cut) = walk.cap_opt(comment.author.as_deref());
        let (text, text_cut) = walk.cap_owned(&comment.text);
        let entry_bytes = cell_ref
            .len()
            .saturating_add(author.as_deref().map_or(0, str::len))
            .saturating_add(text.len());
        let text_truncated = ref_cut || author_cut || text_cut;
        if !walk.admit_metadata_entry(entry_bytes, text_truncated) {
            local_comments_omitted = true;
            break;
        }
        comments.push(XlsxComment {
            cell_ref,
            author,
            text,
            text_truncated,
        });
    }

    Some(XlsxSheet {
        name,
        state,
        used_range,
        declared_dimension,
        max_row: any.then_some(max_row as usize),
        max_col: any.then_some(max_col as usize),
        cells: Vec::new(),
        merged_cells,
        hyperlinks,
        comments,
        formulas_dropped: ws.formulas_dropped,
        comments_truncated: ws.comments_truncated || local_comments_omitted,
        damage,
    })
}

/// Phase 2 for one worksheet: marshal cells in document order against the
/// unified entry cap and remaining cumulative text budget.
fn structure_sheet_cells(
    ws: &office_oxide::xlsx::Worksheet,
    cells: &mut Vec<XlsxCell>,
    walk: &mut XlsxTextWalk<'_>,
) {
    let date1904 = walk.raw.workbook.date1904;
    'outer: for row in &ws.rows {
        for cell in &row.cells {
            if !walk.has_cell_capacity() {
                break 'outer;
            }
            let style = walk.compiled_style(cell.style_index);
            let (kind, value, value_truncated, raw_serial) = match &cell.value {
                office_oxide::xlsx::CellValue::Empty => ("empty", None, false, None),
                office_oxide::xlsx::CellValue::Number(n) => {
                    // A numeric cell's number format decides whether the serial
                    // is a calendar/duration value or an ordinary number. The
                    // section is picked by the value's sign in O(1); the format
                    // itself was classified once, at style-compile time.
                    match style
                        .as_ref()
                        .and_then(|style| style.sections.for_value(*n))
                    {
                        Some(declared) => {
                            let (kind, value) =
                                match xlsx_temporal::decode_serial(*n, date1904, declared) {
                                    Some((decoded, text)) => {
                                        (decoded.as_str(), Some(XlsxScalar::Text(text.into())))
                                    }
                                    // The value is not representable: report the
                                    // declared kind and keep the serial.
                                    None => (declared.as_str(), None),
                                };
                            (kind, value, false, Some(*n))
                        }
                        None => ("number", Some(XlsxScalar::Number(*n)), false, None),
                    }
                }
                office_oxide::xlsx::CellValue::String(s) => {
                    let (text, capped) = walk.borrowed_text(s);
                    ("string", Some(XlsxScalar::Text(text)), capped, None)
                }
                // The shared-string dereference is the structure leg's own
                // job (the cell keeps the index at rest): capped once per
                // SST index and shared by every referencing cell.
                office_oxide::xlsx::CellValue::SharedString(idx) => {
                    let (text, capped) = walk.shared_string(*idx);
                    ("string", Some(XlsxScalar::Text(text)), capped, None)
                }
                office_oxide::xlsx::CellValue::Boolean(b) => {
                    ("boolean", Some(XlsxScalar::Bool(*b)), false, None)
                }
                office_oxide::xlsx::CellValue::Error(e) => {
                    let (text, capped) = walk.borrowed_text(e.as_str());
                    ("error", Some(XlsxScalar::Text(text)), capped, None)
                }
                // `t="d"` cells are re-normalized through jiff: strict
                // ISO-8601 with the `T` separator and fractional seconds kept.
                office_oxide::xlsx::CellValue::Date(date) => {
                    match xlsx_temporal::normalise_iso(date) {
                        Some((decoded, text)) => (
                            decoded.as_str(),
                            Some(XlsxScalar::Text(text.into())),
                            false,
                            None,
                        ),
                        None => {
                            let declared = if date.hour == 0
                                && date.minute == 0
                                && date.second == 0
                                && date.millisecond == 0
                            {
                                "date"
                            } else {
                                "datetime"
                            };
                            (declared, None, false, None)
                        }
                    }
                }
            };
            let (formula, formula_truncated) = walk.cap_opt(cell.formula());
            let number_format_id = style.as_ref().and_then(|style| style.number_format_id);
            let number_format = style.as_ref().and_then(|style| style.number_format.clone());
            let value_bytes = match &value {
                Some(XlsxScalar::Text(text)) => text.len(),
                Some(XlsxScalar::Bool(_) | XlsxScalar::Number(_)) | None => 0,
            };
            let formula_bytes = formula.as_deref().map_or(0, str::len);
            let number_format_bytes = number_format.as_deref().map_or(0, str::len);
            let emitted_text_bytes = value_bytes
                .saturating_add(formula_bytes)
                .saturating_add(number_format_bytes);
            if !walk.admit_cell_entry(emitted_text_bytes, value_truncated || formula_truncated) {
                break 'outer;
            }
            let cell_ref = effective_xlsx_cell_ref(row.index, &cell.reference);
            cells.push(XlsxCell {
                reference: cell_ref.to_string(),
                row: cell_ref.row as usize,
                col: cell_ref.col as usize,
                kind,
                value,
                has_cached_value: formula.is_some()
                    && !matches!(cell.value, office_oxide::xlsx::CellValue::Empty),
                formula,
                raw_serial,
                number_format_id,
                number_format,
                value_truncated,
                formula_truncated,
            });
        }
    }
}
