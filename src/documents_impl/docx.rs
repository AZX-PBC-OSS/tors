//! The DOCX reading surfaces: the structure builder over `office_oxide`'s raw
//! layer and the prose derivation the markdown-shaped parts of that structure
//! share.

use std::borrow::Cow;

use super::budget::{Admission, MAX_UNREADABLE_PARTS, StructureBudget, cap_field};
use super::{
    DocxBlock, DocxCell, DocxImage, DocxLink, DocxStructure, DocxTable, MAX_STRUCTURE_ENTRIES,
};

/// The DOCX structure builder: walks the raw layer's body once, applying
/// the heading ladder (the markdown lane's direct and stylesheet
/// `w:outlineLvl` checks plus the converter's `Heading1..9` style-name
/// convention), list membership on effective paragraph properties, the
/// block-text walk, and the table grids.
///
/// Every materialized object charges the shared [`StructureBudget`]: one entry
/// per block, nested table, cell, link, image, section break, and reported
/// footnote/endnote/comment, plus the UTF-8 bytes of the text each emits (prose whole, metadata capped at the
/// shared field ceiling). The walk stops at the first refusal and the payload
/// says so, because the budget never recovers: the kept prefix stays in
/// document order.
pub(super) fn structure_docx(raw: &office_oxide::docx::DocxDocument) -> DocxStructure {
    let styles = raw.styles.as_ref();
    let mut budget = StructureBudget::new();
    // Diagnostics first, the way the xlsx builder marshals metadata first: a
    // hostile body cannot cost the payload its record of what went wrong.
    let mut unreadable_parts = Vec::new();
    for part in raw.unreadable_parts.iter().take(MAX_UNREADABLE_PARTS) {
        let (part, capped) = cap_field(part);
        if !admitted(budget.admit(part.len(), capped)) {
            break;
        }
        unreadable_parts.push(part.to_string());
    }
    if raw.unreadable_parts.len() > unreadable_parts.len() || raw.unreadable_parts_omitted > 0 {
        budget.note_entries_truncated();
    }

    // The note bodies stay out of this payload, but their reported counts are
    // part of its bounded metadata and spend entries before body blocks.
    'notes: for count in [raw.footnotes.len(), raw.endnotes.len(), raw.comments.len()] {
        for _ in 0..count {
            if !budget.admit_entry(false) {
                break 'notes;
            }
        }
    }

    // `section_breaks` is monotonically non-decreasing in document order;
    // advance one cursor so assigning every block's section is
    // O(blocks + breaks). The admitted prefix keeps the raw order (the
    // payload's `verbatim` contract); the assignment sorts its own copy, as
    // it always has for a hostile unsorted list.
    let mut section_breaks =
        Vec::with_capacity(raw.body.section_breaks.len().min(MAX_STRUCTURE_ENTRIES));
    for &at in &raw.body.section_breaks {
        if !budget.admit_entry(false) {
            break;
        }
        section_breaks.push(at);
    }
    let sorted_breaks: Cow<'_, [usize]> = if section_breaks.is_sorted() {
        Cow::Borrowed(&section_breaks)
    } else {
        let mut copy = section_breaks.clone();
        copy.sort_unstable();
        Cow::Owned(copy)
    };
    let mut section = 0usize;
    let mut blocks = Vec::with_capacity(raw.body.elements.len().min(MAX_STRUCTURE_ENTRIES));
    for (index, element) in raw.body.elements.iter().enumerate() {
        while sorted_breaks
            .get(section)
            .is_some_and(|&count| count <= index)
        {
            section += 1;
        }
        let block = match element {
            office_oxide::docx::BlockElement::Paragraph(p) => {
                let outline = docx_prose::outline_level(p, styles);
                // List membership is on the EFFECTIVE properties (the
                // markdown lane's own rule): Word's "List Bullet"/"List
                // Number" styles carry `w:numPr` in the STYLE, and a
                // direct-`w:pPr` read reports None for exactly the lists
                // the markdown renders.
                let effective = match styles {
                    Some(sheet) => sheet.effective_paragraph_properties(p.properties.as_ref()),
                    None => p.properties.clone().unwrap_or_default(),
                };
                let numbering = effective
                    .numbering_ref
                    .as_ref()
                    .filter(|nr| nr.num_id != 0)
                    .map(|nr| (nr.num_id, nr.ilvl));
                let (num_id, ilvl, list_format, start_number) = match numbering {
                    Some((num_id, ilvl)) => {
                        let format = raw
                            .numbering
                            .as_ref()
                            .and_then(|n| n.resolve_level(num_id, ilvl))
                            .map(|level| number_format_name(&level.format));
                        let start = raw
                            .numbering
                            .as_ref()
                            .and_then(|n| n.resolve_start(num_id, ilvl));
                        (Some(num_id), Some(ilvl), format, start)
                    }
                    None => (None, None, None, None),
                };
                let (style_id, style_capped) =
                    cap_optional(p.properties.as_ref().and_then(|pp| pp.style_id.as_deref()));
                let (list_format, format_capped) = cap_optional(list_format.as_deref());
                let text = docx_prose::paragraph_text(p, styles);
                let metadata_bytes = style_id.as_ref().map_or(0, String::len)
                    + list_format.as_ref().map_or(0, String::len);
                if !admitted(
                    budget.admit(text.len() + metadata_bytes, style_capped || format_capped),
                ) {
                    break;
                }
                let mut block = DocxBlock {
                    index,
                    section,
                    kind: if outline.is_some() {
                        "heading"
                    } else if numbering.is_some() {
                        "list_item"
                    } else {
                        "paragraph"
                    },
                    text,
                    level: outline.map(|o| (o as usize + 1).clamp(1, 6) as u8),
                    outline_level: outline,
                    style_id,
                    num_id,
                    ilvl,
                    list_format,
                    start_number,
                    table: None,
                    ..DocxBlock::default()
                };
                if !push_links(&mut block.links, p, &mut budget)
                    || !push_images(&mut block.images, p, raw, &mut budget)
                {
                    break;
                }
                block
            }
            office_oxide::docx::BlockElement::Table(table) => {
                // The block and the table object it carries are two entries;
                // the caption is a capped metadata field charged with the
                // table.
                let (caption, caption_capped) = cap_optional(
                    table
                        .properties
                        .as_ref()
                        .and_then(|properties| properties.caption.as_deref()),
                );
                let caption_bytes = caption.as_ref().map_or(0, String::len);
                if !admitted(budget.admit(caption_bytes, caption_capped))
                    || !budget.admit_entry(false)
                {
                    break;
                }
                DocxBlock {
                    index,
                    section,
                    kind: "table",
                    // PINNED: a table block's own text is "" — the cells
                    // carry the text (a table block's text would double it).
                    text: String::new(),
                    table: Some(docx_prose::table_structure_budgeted(
                        table,
                        styles,
                        caption,
                        &mut budget,
                    )),
                    ..DocxBlock::default()
                }
            }
        };
        blocks.push(block);
    }
    DocxStructure {
        blocks,
        // The partition law `block.section` derives from: a document with
        // no body-level sectPr is ONE section. When the budget cut the break
        // list, the kept prefix defines the partition and
        // `entries_truncated` says so.
        sections: section_breaks.len() + 1,
        section_breaks,
        footnotes: raw.footnotes.len(),
        endnotes: raw.endnotes.len(),
        comments: raw.comments.len(),
        unreadable_parts,
        entries_truncated: budget.entries_truncated(),
        text_truncated: budget.text_truncated(),
        has_macros: raw.has_macros,
    }
}

/// Charge and push one paragraph's hyperlinks. Returns `false` when the budget
/// refused one, at which point the block is dropped whole.
///
/// A link's `text` is the prose of the runs it carries, so it charges the
/// cumulative text budget like the paragraph's own text and is never chopped
/// at a scalar count: the same characters reported twice (once in
/// `DocxBlock::text`, once here) must not disagree. Its target fields are
/// metadata and take the shared field cap.
fn push_links(
    out: &mut Vec<DocxLink>,
    paragraph: &office_oxide::docx::paragraph::Paragraph,
    budget: &mut StructureBudget,
) -> bool {
    for link in docx_prose::paragraph_links(paragraph) {
        let text = link.text;
        let (href, href_capped) = cap_optional(link.href.as_deref());
        let (anchor, anchor_capped) = cap_optional(link.anchor.as_deref());
        let (fragment, fragment_capped) = cap_optional(link.fragment.as_deref());
        let (tooltip, tooltip_capped) = cap_optional(link.tooltip.as_deref());
        let bytes = text.len()
            + href.as_ref().map_or(0, String::len)
            + anchor.as_ref().map_or(0, String::len)
            + fragment.as_ref().map_or(0, String::len)
            + tooltip.as_ref().map_or(0, String::len);
        let capped = href_capped || anchor_capped || fragment_capped || tooltip_capped;
        if !admitted(budget.admit(bytes, capped)) {
            return false;
        }
        out.push(DocxLink {
            text,
            href,
            anchor,
            fragment,
            tooltip,
        });
    }
    true
}

/// Charge and push one paragraph's pictures. Returns `false` when the budget
/// refused one, at which point the block is dropped whole.
fn push_images(
    out: &mut Vec<DocxImage>,
    paragraph: &office_oxide::docx::paragraph::Paragraph,
    raw: &office_oxide::docx::DocxDocument,
    budget: &mut StructureBudget,
) -> bool {
    for image in docx_prose::paragraph_images(paragraph, raw) {
        let (relationship_id, rid_capped) = cap_field(&image.relationship_id);
        let relationship_id = relationship_id.to_string();
        let (file_ext, ext_capped) = cap_optional(image.file_ext.as_deref());
        let (description, description_capped) = cap_optional(image.description.as_deref());
        let bytes = relationship_id.len()
            + file_ext.as_ref().map_or(0, String::len)
            + description.as_ref().map_or(0, String::len);
        if !admitted(budget.admit(bytes, rid_capped || ext_capped || description_capped)) {
            return false;
        }
        out.push(DocxImage {
            relationship_id,
            file_ext,
            description,
            ..image
        });
    }
    true
}

/// Cap an optional metadata field at the shared field ceiling.
fn cap_optional(text: Option<&str>) -> (Option<String>, bool) {
    text.map_or((None, false), |text| {
        let (text, capped) = cap_field(text);
        (Some(text.to_string()), capped)
    })
}

/// Whether an admission emitted the entry.
fn admitted(admission: Admission) -> bool {
    matches!(admission, Admission::Admitted)
}

/// The numbering format's own name (the file's vocabulary, snake_case:
/// "decimal", "bullet", "lower_letter", …; an unrecognized `w:numFmt`
/// value rides verbatim).
fn number_format_name(format: &office_oxide::docx::NumberFormat) -> String {
    use office_oxide::docx::NumberFormat;
    match format {
        NumberFormat::Decimal => "decimal".to_string(),
        NumberFormat::Bullet => "bullet".to_string(),
        NumberFormat::LowerLetter => "lower_letter".to_string(),
        NumberFormat::UpperLetter => "upper_letter".to_string(),
        NumberFormat::LowerRoman => "lower_roman".to_string(),
        NumberFormat::UpperRoman => "upper_roman".to_string(),
        NumberFormat::None => "none".to_string(),
        NumberFormat::Other(other) => other.clone(),
    }
}

/// The seam's own re-derivation of the office_oxide block-text/heading
/// helpers it needs for the structure payload (the crate keeps them
/// private; the upstream ask is the bundle — `resolve_heading_level` +
/// per-paragraph effective props + per-block text + the grid walks — not
/// one hook). Each helper is pinned against the markdown lane's own
/// behavior by fixture.
pub(super) mod docx_prose {
    use office_oxide::docx::document::BlockElement;
    use office_oxide::docx::hyperlink::HyperlinkTarget;
    use office_oxide::docx::image::DrawingInfo;
    use office_oxide::docx::paragraph::{Paragraph, ParagraphContent, Run, RunContent};
    use office_oxide::docx::styles::StyleSheet;
    use office_oxide::docx::table::{MergeType, Table};

    use super::super::budget::{Admission, StructureBudget};

    /// The single gridSpan clamp, mirroring the raw layer's own
    /// `MAX_GRID_SPAN` (crate-private): Word's table limit is 63
    /// columns; 1000 leaves headroom and keeps a hostile `w:gridSpan`
    /// from sizing anything unboundedly.
    const MAX_GRID_SPAN: u32 = 1_000;

    /// The heading ladder's 0-based outline level for one paragraph:
    /// direct `w:outlineLvl` → the stylesheet's `basedOn` chain
    /// (`resolve_outline_level`) → the `Heading1..9` style-ID convention
    /// → the `heading 1..9` style-NAME convention. The first two rungs
    /// are the markdown lane's own two-rung ladder (docx/text.rs); the
    /// convention rung is the converter's (convert_docx.rs), a disclosed
    /// SUPERSET: a paragraph only the convention rung names a heading is
    /// reported here but renders as plain text on `backend="oxide"`.
    pub fn outline_level(p: &Paragraph, styles: Option<&StyleSheet>) -> Option<u8> {
        let props = p.properties.as_ref()?;
        if let Some(level) = props.outline_level {
            return Some(level);
        }
        let style_id = props.style_id.as_ref()?;
        let sheet = styles?;
        if let Some(level) = sheet.resolve_outline_level(style_id) {
            return Some(level);
        }
        if let Some(level) = heading_level_from_style_name(style_id) {
            return Some(level);
        }
        sheet
            .styles
            .get(style_id)
            .and_then(|style| style.name.as_deref())
            .and_then(heading_level_from_style_name)
    }

    /// The converter's naming-convention rung: `Heading1..9` (style id or
    /// style name, trimmed, case-insensitive) → 0-based level.
    fn heading_level_from_style_name(name: &str) -> Option<u8> {
        let lower = name.trim().to_ascii_lowercase();
        let digits: u8 = lower.strip_prefix("heading")?.trim().parse().ok()?;
        ((1..=9).contains(&digits)).then(|| digits - 1)
    }

    /// One block's visible text: paragraphs join their runs (hidden runs
    /// resolved through the style chain), tables walk their cells.
    /// Whitespace-trimmed at the BLOCK edges (block boundaries carry the
    /// separation; interior breaks and tabs ride verbatim).
    pub fn block_text(elements: &[BlockElement], styles: Option<&StyleSheet>) -> String {
        let mut out = String::new();
        blocks_text(elements, styles, &mut out);
        out.trim().to_string()
    }

    /// One paragraph's text.
    pub fn paragraph_text(p: &Paragraph, styles: Option<&StyleSheet>) -> String {
        let style_id = p.properties.as_ref().and_then(|pp| pp.style_id.as_deref());
        let mut out = String::new();
        for content in &p.content {
            match content {
                ParagraphContent::Run(run) => run_text(run, style_id, styles, &mut out),
                ParagraphContent::Hyperlink(hyperlink) => {
                    for run in &hyperlink.runs {
                        run_text(run, style_id, styles, &mut out);
                    }
                }
            }
        }
        out.trim().to_string()
    }

    fn blocks_text(elements: &[BlockElement], styles: Option<&StyleSheet>, out: &mut String) {
        for element in elements {
            match element {
                BlockElement::Paragraph(p) => {
                    let text = paragraph_text_inner(p, styles);
                    if !text.is_empty() {
                        if !out.is_empty() && !out.ends_with(['\n', ' ', '\t']) {
                            out.push('\n');
                        }
                        out.push_str(&text);
                    }
                    out.push('\n');
                }
                // A cell can hold a table; the walk recurses (the same
                // shape the markdown lane's own walker has).
                BlockElement::Table(table) => {
                    for row in &table.rows {
                        for cell in &row.cells {
                            blocks_text(&cell.content, styles, out);
                        }
                    }
                }
            }
        }
    }

    /// The paragraph walk WITHOUT the trim (the text-box recursion needs
    /// the raw shape the markdown lane's own walker produces).
    fn paragraph_text_inner(p: &Paragraph, styles: Option<&StyleSheet>) -> String {
        let style_id = p.properties.as_ref().and_then(|pp| pp.style_id.as_deref());
        let mut out = String::new();
        for content in &p.content {
            match content {
                ParagraphContent::Run(run) => run_text(run, style_id, styles, &mut out),
                ParagraphContent::Hyperlink(hyperlink) => {
                    for run in &hyperlink.runs {
                        run_text(run, style_id, styles, &mut out);
                    }
                }
            }
        }
        out
    }

    /// One run's text, the markdown lane's own `plain_text_run` rules:
    /// hidden runs (`w:vanish`, resolved through the style chain —
    /// `effective_hidden` is public; the table-style layer it also folds
    /// is `pub(crate)`, so a cell's table-style-hidden run is NOT caught:
    /// disclosed), text, breaks, tabs, chart/diagram text, text-box
    /// prose (recursed, separated), form-field display text, note-ref
    /// marks skipped, unresolvable deferred parts dropped.
    fn run_text(
        run: &Run,
        paragraph_style_id: Option<&str>,
        styles: Option<&StyleSheet>,
        out: &mut String,
    ) {
        if styles.is_some_and(|sheet| {
            sheet.effective_hidden(paragraph_style_id, run.properties.as_ref())
        }) {
            return;
        }
        for content in &run.content {
            match content {
                RunContent::Text(text) => out.push_str(text),
                // Every break kind separates: a line break is a newline,
                // and page/column breaks separate text the same way on
                // the plain-text lane.
                RunContent::Break(_) => out.push('\n'),
                RunContent::Tab => out.push('\t'),
                // A drawing has no text of its own — except a native
                // chart or SmartArt diagram, whose text was resolved
                // from the referenced part at open time.
                RunContent::Drawing(drawing) => {
                    let lines: Vec<&str> = drawing
                        .chart_text
                        .iter()
                        .chain(drawing.dgm_text.iter())
                        .map(String::as_str)
                        .collect();
                    if !lines.is_empty() {
                        if !out.is_empty() && !out.ends_with(['\n', ' ', '\t']) {
                            out.push('\n');
                        }
                        out.push_str(&lines.join("\n"));
                        out.push('\n');
                    }
                }
                // Text-box prose is block content: separated from the
                // surrounding run, recursed (a text box is not formatted
                // by the table it sits in — the markdown lane's own
                // rule).
                RunContent::TextBox(blocks) => {
                    let mut inner = String::new();
                    blocks_text(blocks, styles, &mut inner);
                    let inner = inner.trim();
                    if !inner.is_empty() {
                        if !out.is_empty() && !out.ends_with(['\n', ' ', '\t']) {
                            out.push('\n');
                        }
                        out.push_str(inner);
                        out.push('\n');
                    }
                }
                // The citation point carries no text; the note body is
                // not part of the block.
                RunContent::FootnoteRef(..)
                | RunContent::EndnoteRef(..)
                | RunContent::CommentRef(_)
                | RunContent::CommentRangeStart(_) => {}
                // The field's display text is surfaced when the field
                // carries no cached result runs of its own (the plain
                // text lane's exact rule).
                RunContent::FormField(field) => {
                    if let Some(text) = &field.display_text {
                        out.push_str(text);
                    }
                }
                // Resolved into a TextBox during open when the reference
                // could be followed; an unresolvable one is dropped.
                RunContent::DeferredPart(_) => {}
            }
        }
    }

    /// One paragraph's hyperlinks, in order: target kind split into
    /// href/anchor, the runs' text joined.
    pub fn paragraph_links(p: &Paragraph) -> Vec<super::DocxLink> {
        let mut out = Vec::new();
        for content in &p.content {
            let ParagraphContent::Hyperlink(hyperlink) = content else {
                continue;
            };
            let mut text = String::new();
            for run in &hyperlink.runs {
                for content in &run.content {
                    if let RunContent::Text(text_piece) = content {
                        text.push_str(text_piece);
                    }
                }
            }
            let (href, anchor) = match &hyperlink.target {
                HyperlinkTarget::External(url) => (Some(url.to_string()), None),
                HyperlinkTarget::Internal(anchor) => (None, Some(anchor.clone())),
            };
            out.push(super::DocxLink {
                text: text.trim().to_string(),
                href,
                anchor,
                fragment: hyperlink.fragment.clone(),
                tooltip: hyperlink.tooltip.clone(),
            });
        }
        out
    }

    /// One paragraph's real pictures, in order: drawings with a
    /// relationship id (embedded `r:embed` or linked `r:link`) — a
    /// DrawingML shape (empty rid) is not a picture and is filtered.
    /// Extents are EMU ÷ 12700.0, `None` when the declared extent is
    /// not positive (an undeclared extent is 0). Text-box drawings are
    /// not collected here (the text walk recurses; the image list stays
    /// anchored to the block's own runs).
    pub fn paragraph_images(
        p: &Paragraph,
        doc: &office_oxide::docx::DocxDocument,
    ) -> Vec<super::DocxImage> {
        let mut out = Vec::new();
        for content in &p.content {
            let runs: &[Run] = match content {
                ParagraphContent::Run(run) => std::slice::from_ref(run),
                ParagraphContent::Hyperlink(hyperlink) => &hyperlink.runs,
            };
            for run in runs {
                for content in &run.content {
                    let RunContent::Drawing(drawing) = content else {
                        continue;
                    };
                    push_image(drawing, doc, &mut out);
                }
            }
        }
        out
    }

    fn push_image(
        drawing: &DrawingInfo,
        doc: &office_oxide::docx::DocxDocument,
        out: &mut Vec<super::DocxImage>,
    ) {
        let rid = if drawing.relationship_id.is_empty() {
            drawing.linked_image_rid.as_deref()
        } else {
            Some(drawing.relationship_id.as_str())
        };
        let Some(rid) = rid else {
            return;
        };
        let width_pt = (drawing.width.0 > 0).then(|| drawing.width.0 as f32 / 12700.0);
        let height_pt = (drawing.height.0 > 0).then(|| drawing.height.0 as f32 / 12700.0);
        out.push(super::DocxImage {
            relationship_id: rid.to_string(),
            file_ext: doc
                .picture(rid)
                .and_then(|(_, ext)| ext.map(str::to_string)),
            description: drawing.description.clone(),
            width_pt,
            height_pt,
            inline: drawing.inline,
            decorative: drawing.decorative,
        });
    }

    /// One table's grid: rows/columns from the raw layer's own numbers,
    /// cells in row-major order with gridSpan-accumulated columns and
    /// vMerge-walked row spans. Each materialized cell charges the shared
    /// budget (one entry plus its text), the walk stops at the first refusal,
    /// and the grid metadata (rows/cols/widths/caption) stays complete while
    /// the KEPT cells stay row-major.
    pub fn table_structure_budgeted(
        table: &Table,
        styles: Option<&StyleSheet>,
        caption: Option<String>,
        budget: &mut StructureBudget,
    ) -> super::DocxTable {
        // Each row's cells' starting columns, derived on demand: a row's
        // index is materialized only when the walk visits it or looks
        // below it (see [`ensure_starts`]), so a budget exhausted early
        // never pays for the rows it never reaches.
        let mut starts: Vec<Option<Vec<usize>>> = vec![None; table.rows.len()];
        let mut cells = Vec::new();
        'outer: for (row_index, row) in table.rows.iter().enumerate() {
            for (cell_index, cell) in row.cells.iter().enumerate() {
                let text = block_text(&cell.content, styles);
                if !matches!(budget.admit(text.len(), false), Admission::Admitted) {
                    break 'outer;
                }
                let col = ensure_starts(table, &mut starts, row_index)[cell_index];
                // A vMerge Restart spans the same-column Continue cells
                // below it; a Continue cell is emitted as its own cell
                // (disclosed as inside the Restart span), row span 1.
                let row_span = match cell
                    .properties
                    .as_ref()
                    .and_then(|props| props.vertical_merge)
                {
                    Some(MergeType::Restart) => {
                        let mut span = 1usize;
                        let mut below = row_index + 1;
                        while below < table.rows.len() {
                            // The row's starts are non-decreasing (each
                            // cell spends at least one column), so the
                            // binary search lands on the FIRST match
                            // `position` would find — exact parity even
                            // if saturating sums ever made them repeat.
                            let below_starts = ensure_starts(table, &mut starts, below);
                            let index = below_starts.partition_point(|&start| start < col);
                            if below_starts.get(index) != Some(&col) {
                                break;
                            }
                            let merged = &table.rows[below].cells[index];
                            match merged
                                .properties
                                .as_ref()
                                .and_then(|props| props.vertical_merge)
                            {
                                Some(MergeType::Continue) => {
                                    span += 1;
                                    below += 1;
                                }
                                _ => break,
                            }
                        }
                        span
                    }
                    _ => 1,
                };
                cells.push(super::DocxCell {
                    row: row_index,
                    col,
                    text,
                    row_span,
                    col_span: grid_span(cell) as usize,
                });
            }
        }
        super::DocxTable {
            rows: table.rows.len(),
            cols: table.grid.len(),
            col_widths_twips: table.grid.iter().map(|width| width.0).collect(),
            cells,
            caption,
        }
    }

    /// Row `row_index`'s cell starting columns (the raw layer's
    /// `grid_starts` walk, re-derived with the same clamp), materializing
    /// the row's slot on first use and returning the cached slice after.
    fn ensure_starts<'a>(
        table: &Table,
        starts: &'a mut [Option<Vec<usize>>],
        row_index: usize,
    ) -> &'a [usize] {
        starts[row_index]
            .get_or_insert_with(|| {
                let mut col = 0usize;
                table.rows[row_index]
                    .cells
                    .iter()
                    .map(|cell| {
                        let start = col;
                        col = col.saturating_add(grid_span(cell) as usize);
                        start
                    })
                    .collect()
            })
            .as_slice()
    }

    /// The cell's `w:gridSpan`, clamped to `1..=MAX_GRID_SPAN` (the raw
    /// layer's own clamp; the value is untrusted).
    fn grid_span(cell: &office_oxide::docx::table::TableCell) -> u32 {
        cell.properties
            .as_ref()
            .and_then(|props| props.grid_span)
            .unwrap_or(1)
            .clamp(1, MAX_GRID_SPAN)
    }
}
