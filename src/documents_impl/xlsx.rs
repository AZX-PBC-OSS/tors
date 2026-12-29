//! The XLSX surfaces: the sparse-column compaction the oxide conversion lane
//! applies before rendering, and the structure builder with its cell-text
//! accounting, entry caps, and temporal decoding over `office_oxide`'s raw
//! layer.

use std::collections::HashMap;
use std::sync::Arc;

use crate::xlsx_temporal;

use super::budget::{Admission, StructureBudget, cap_text};
use super::{
    DEFAULT_XLSX_CELL_CHARS, XlsxCell, XlsxComment, XlsxDefinedName, XlsxHyperlink, XlsxScalar,
    XlsxSheet, XlsxStructure, XlsxTab,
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

/// One worksheet's column profile: the raw column span and the sorted,
/// deduplicated populated column indices.
struct XlsxColumnProfile {
    /// One past the highest column index any cell occupies, styled-empty
    /// cells included.
    raw_width: usize,
    /// The distinct column indices of cells with content, ascending.
    populated: Vec<u32>,
}

impl XlsxColumnProfile {
    /// True when the raw span holds more content-free columns (no cells, or
    /// only styled-empty ones) than [`OXIDE_XLSX_MAX_EMPTY_COLS`] allows,
    /// so compaction pays.
    fn is_sparse(&self) -> bool {
        self.raw_width.saturating_sub(self.populated.len()) > OXIDE_XLSX_MAX_EMPTY_COLS
    }
}

/// Collect one worksheet's raw column span and sorted, deduplicated
/// non-empty column indices.
fn xlsx_sheet_column_profile(ws: &office_oxide::xlsx::Worksheet) -> XlsxColumnProfile {
    #[cfg(test)]
    note_profile_pass();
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
    XlsxColumnProfile {
        raw_width,
        populated,
    }
}

/// The oxide lane's XLSX GFM markdown: worksheets whose column span holds more
/// than [`OXIDE_XLSX_MAX_EMPTY_COLS`] all-empty columns are compacted to dense
/// 0-based column indices first, so `office_oxide`'s table renderer pads only
/// populated columns instead of emitting megabytes of empty `| |` cells.
///
/// The workbook reaches this as a borrow out of `office_oxide::Document`, and
/// the pinned office_oxide 0.1.17 offers no way round one copy when compaction
/// pays: `Document` exposes its XLSX document only through `as_xlsx(&self)` —
/// no owning or mutable accessor — and its `with_parse_stack` parse guard is
/// private, so reparsing into an owned `XlsxDocument` through
/// `XlsxDocument::from_reader` would give up the guarded parse stack, the
/// parse-slot bound, and `Document::from_reader`'s encrypted-OOXML refusal
/// wording ("unsupported format: …" there, "unsupported feature: …" from the
/// raw layer). A sparse workbook therefore pays one whole-workbook clone —
/// dense workbooks pay none — so the compaction can mutate; each worksheet's
/// column profile is computed once here and reused by the compaction pass.
pub(super) fn xlsx_markdown(xlsx: &office_oxide::xlsx::XlsxDocument) -> String {
    let profiles: Vec<XlsxColumnProfile> = xlsx
        .worksheets
        .iter()
        .map(xlsx_sheet_column_profile)
        .collect();
    if !profiles.iter().any(XlsxColumnProfile::is_sparse) {
        return xlsx.to_markdown();
    }
    #[cfg(test)]
    note_workbook_clone();
    let mut compacted = xlsx.clone();
    for (ws, profile) in compacted.worksheets.iter_mut().zip(&profiles) {
        if !profile.is_sparse() {
            continue;
        }
        if profile.populated.is_empty() {
            // Every cell is styled-empty: the sheet renders no table either
            // way, so drop the rows rather than renumber empty cells.
            ws.rows.clear();
            continue;
        }
        for row in &mut ws.rows {
            row.cells.retain(xlsx_cell_has_content);
            for cell in &mut row.cells {
                if let Ok(dense_col) = profile.populated.binary_search(&cell.reference.col) {
                    cell.reference.col = dense_col as u32;
                }
            }
        }
    }
    compacted.to_markdown()
}

#[cfg(test)]
thread_local! {
    static PROFILE_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static WORKBOOK_CLONES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_profile_pass() {
    PROFILE_PASSES.with(|count| count.set(count.get() + 1));
}

#[cfg(test)]
fn note_workbook_clone() {
    WORKBOOK_CLONES.with(|count| count.set(count.get() + 1));
}

/// Per-worksheet column profiles this thread has computed, and whole-workbook
/// clones this thread has paid for sparse compaction. Used to pin that each
/// profile is computed once per extraction and that dense workbooks pay no
/// clone.
#[cfg(test)]
pub(super) fn xlsx_profile_passes() -> usize {
    PROFILE_PASSES.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(super) fn xlsx_workbook_clones() -> usize {
    WORKBOOK_CLONES.with(std::cell::Cell::get)
}

/// The XLSX structure builder: sheets from the raw layer's OWN worksheet
/// list filtered by kind (chartsheets/dialogs are kind-tagged entries
/// INSIDE `worksheets` in the pinned office_oxide — `Worksheet::without_cells` — so the
/// filter is on `Worksheet.kind`, never a zip against `workbook.sheets`),
/// the declared tab order classified over the raw layer's declared list
/// with parsed worksheets and unreadable records joined by name, the used
/// range computed from the parsed cells, and the cells' values as the file
/// states them.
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
        walk.budget.note_entries_truncated();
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
        walk.budget.note_entries_truncated();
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

    // Declared tab order: one linear classification over the declared sheet
    // list joined by name with parsed worksheets and unreadable records,
    // emitted after the existing Phase 1 metadata and before Phase 2 cells.
    let mut plans = XlsxTabPlans::classify(raw);
    let mut tabs = Vec::new();
    for sheet in &raw.workbook.sheets {
        let kind = plans.next_kind(&sheet.name);
        let (capped_name, cut) = walk.cap_owned(&sheet.name);
        if !walk.admit_metadata_entry(capped_name.len(), cut) {
            break;
        }
        tabs.push(XlsxTab {
            name: capped_name,
            kind,
        });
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
        tabs,
        defined_names,
        date1904: raw.workbook.date1904,
        unreadable_sheets,
        unreadable_parts,
        entries_truncated: walk.budget.entries_truncated(),
        text_truncated: walk.budget.text_truncated(),
        number_format_omitted: walk.styles.number_format_omitted,
    }
}

/// The longest sheet name office_oxide keeps on an `unreadable_sheets`
/// record (its `MAX_REPORT_CHARS`): a declared name past this matches only
/// its 256-scalar prefix.
const UNREADABLE_SHEET_NAME_CHARS: usize = 256;

/// One declared name group's emit plan: either the parsed kinds consumed in
/// `raw.worksheets` order for every occurrence, or one fixed outcome.
enum XlsxTabPlan {
    Kinds {
        kinds: Vec<&'static str>,
        next: usize,
    },
    Fixed(&'static str),
}

/// Per-declared-name tab resolution over the raw layer's three name-keyed
/// sources: the declared list (order and names), parsed worksheets (exact
/// kind, order-preserving subsequence, no relationship id) and unreadable
/// records (name-only, capped at 100 and cut to 256 scalars, not guaranteed
/// declared order). Grouping by exact raw name keeps every lookup linear and
/// lets the emission walk read the declared order straight from
/// `workbook.sheets`.
struct XlsxTabPlans<'a> {
    plans: HashMap<&'a str, XlsxTabPlan>,
}

impl<'a> XlsxTabPlans<'a> {
    fn classify(raw: &'a office_oxide::xlsx::XlsxDocument) -> Self {
        use office_oxide::ir::SheetKind;

        let mut declared_counts: HashMap<&str, usize> = HashMap::new();
        for sheet in &raw.workbook.sheets {
            *declared_counts.entry(sheet.name.as_str()).or_insert(0) += 1;
        }

        let mut parsed_kinds: HashMap<&str, Vec<&'static str>> = HashMap::new();
        for worksheet in &raw.worksheets {
            let kind = match worksheet.kind {
                SheetKind::Worksheet => "worksheet",
                SheetKind::Macro => "macro",
                SheetKind::Chart => "chart",
                SheetKind::Dialog => "dialog",
            };
            parsed_kinds
                .entry(worksheet.name.as_str())
                .or_default()
                .push(kind);
        }

        let mut unreadable_counts: HashMap<&str, usize> = HashMap::new();
        for (name, _) in &raw.unreadable_sheets {
            *unreadable_counts.entry(name.as_str()).or_insert(0) += 1;
        }

        // Distinct declared names sharing the 256-scalar prefix the raw layer
        // keeps cannot be told apart by an unreadable record; only a parsed
        // worksheet's exact name resolves them. Leave those groups unknown
        // rather than mislabel an ordinal.
        let mut distinct_names_per_prefix: HashMap<&str, usize> = HashMap::new();
        for name in declared_counts.keys() {
            let prefix = cap_text(name, UNREADABLE_SHEET_NAME_CHARS).0;
            *distinct_names_per_prefix.entry(prefix).or_insert(0) += 1;
        }

        let mut plans = HashMap::new();
        for (&name, &declared) in &declared_counts {
            let parsed = parsed_kinds.remove(name).unwrap_or_default();
            let parsed_count = parsed.len();
            let prefix = cap_text(name, UNREADABLE_SHEET_NAME_CHARS).0;
            let unreadable = if distinct_names_per_prefix.get(prefix).copied().unwrap_or(0) == 1 {
                unreadable_counts.get(prefix).copied().unwrap_or(0)
            } else {
                0
            };
            let plan = if parsed_count == declared && parsed_count > 0 {
                XlsxTabPlan::Kinds {
                    kinds: parsed,
                    next: 0,
                }
            } else if parsed_count == 0 && unreadable == declared {
                XlsxTabPlan::Fixed("unreadable")
            } else {
                // Mixed outcomes, neither parsed nor reported, or reports
                // beyond the raw layer's cap: never guess an ordinal.
                XlsxTabPlan::Fixed("unknown")
            };
            plans.insert(name, plan);
        }
        Self { plans }
    }

    fn next_kind(&mut self, declared_name: &str) -> &'static str {
        match self
            .plans
            .get_mut(declared_name)
            .expect("every declared tab name has a plan")
        {
            XlsxTabPlan::Kinds { kinds, next } => {
                let kind = kinds[*next];
                *next += 1;
                kind
            }
            XlsxTabPlan::Fixed(kind) => kind,
        }
    }
}

/// The xlsx walk's state, shared across every sheet: the per-field character
/// cap, the shared [`StructureBudget`], the shared-string memo, and the
/// cell-emission latch.
///
/// The memo is the fan-out bound: a string repeated across thousands of
/// cells is capped ONCE per SST index and the resulting `Arc<str>` is
/// cloned into every cell, so the payload holds one allocation per unique
/// string, never one per cell. All other file-controlled variable-length
/// text fields (inline/error/formula/comment/defined-name/hyperlink/sheet/tab/
/// chartsheet/unreadable-sheet/unreadable-part/merged-cell strings) are
/// capped per field without interning. Temporal ISO values are bounded by
/// construction and exempt from `max_cell_chars`, and number-format codes
/// keep their own 255-scalar-value cap while charging their emitted UTF-8
/// bytes per cell.
struct XlsxTextWalk<'a> {
    raw: &'a office_oxide::xlsx::XlsxDocument,
    max_cell_chars: usize,
    /// The unified entry and emitted-text budget ([`MAX_STRUCTURE_ENTRIES`],
    /// [`super::MAX_STRUCTURE_TEXT_BYTES`]), charged by every admitted
    /// metadata entry (defined name, chartsheet, tab, unreadable sheet,
    /// unreadable part, worksheet header, merged cell, hyperlink, comment) and
    /// every admitted cell.
    budget: StructureBudget,
    shared: HashMap<u32, (Arc<str>, bool)>,
    /// The workbook style table, compiled at most once per distinct
    /// `cellXfs` index (format strings are bounded per style and shared via
    /// `Arc<str>`, while each emitted cell charges its `number_format` UTF-8
    /// bytes against the text budget).
    styles: xlsx_temporal::StyleCompiler<'a>,
    /// True once the cumulative text budget stopped cell emission.
    budget_exhausted: bool,
}

impl<'a> XlsxTextWalk<'a> {
    fn new(raw: &'a office_oxide::xlsx::XlsxDocument, max_cell_chars: usize) -> Self {
        Self {
            raw,
            max_cell_chars,
            budget: StructureBudget::new(),
            shared: HashMap::new(),
            styles: xlsx_temporal::StyleCompiler::new(raw.styles.as_ref()),
            budget_exhausted: false,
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
        let (bounded, truncated) = cap_text(text, self.max_cell_chars);
        let interned = (Arc::<str>::from(bounded), truncated);
        self.shared.insert(index, interned.clone());
        interned
    }

    /// An inline or error string the raw layer owns: capped at the per-field
    /// limit and copied into the cell's own `Arc` (the raw layer keeps
    /// ownership, so the payload cannot share it).
    fn borrowed_text(&self, text: &str) -> (Arc<str>, bool) {
        let (bounded, truncated) = cap_text(text, self.max_cell_chars);
        (Arc::<str>::from(bounded), truncated)
    }

    /// Cap an owned string field at the per-field character limit.
    fn cap_owned(&self, text: &str) -> (String, bool) {
        let (bounded, truncated) = cap_text(text, self.max_cell_chars);
        (bounded.to_string(), truncated)
    }

    /// Cap an optional string field at the per-field character limit.
    fn cap_opt(&self, text: Option<&str>) -> (Option<String>, bool) {
        match text {
            Some(s) => {
                let (bounded, truncated) = cap_text(s, self.max_cell_chars);
                (Some(bounded.to_string()), truncated)
            }
            None => (None, false),
        }
    }

    /// Admit one XLSX entry against the unified entry cap and cumulative text
    /// budget, propagating shared truncation flags centrally.
    fn admit_entry(&mut self, bytes: usize, item_truncated: bool) -> Admission {
        self.budget.admit(bytes, item_truncated)
    }

    /// Admit one metadata entry (or worksheet header) against the unified
    /// entry cap and cumulative text budget.
    fn admit_metadata_entry(&mut self, bytes: usize, item_truncated: bool) -> bool {
        matches!(self.admit_entry(bytes, item_truncated), Admission::Admitted)
    }

    /// Check whether another cell may be considered before inspecting it:
    /// refuses once either the entry cap or the cumulative text budget has
    /// already stopped cell emission.
    fn has_cell_capacity(&mut self) -> bool {
        if !self.budget.has_entries() || self.budget_exhausted {
            self.budget.note_entries_truncated();
            return false;
        }
        true
    }

    /// Admit one cell against the unified entry cap and cumulative text
    /// budget, latching `budget_exhausted` on text-budget exhaustion so later
    /// cells short-circuit before formatting.
    fn admit_cell_entry(&mut self, bytes: usize, item_truncated: bool) -> bool {
        match self.admit_entry(bytes, item_truncated) {
            Admission::Admitted => true,
            Admission::EntryCapReached => false,
            Admission::TextBudgetReached => {
                self.budget_exhausted = true;
                false
            }
        }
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
