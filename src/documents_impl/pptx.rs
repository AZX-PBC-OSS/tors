//! The PPTX structure builder: office_oxide's raw PresentationML layer turned
//! into the payload's nine classes, charging every materialized object and its
//! emitted text against the shared [`StructureBudget`].
//!
//! The shape walk is iterative (an explicit stack), so a hostile nesting depth
//! costs heap rather than stack, and it never exposes image bytes: a picture
//! reports its relationship id, format, and link target only.

use office_oxide::pptx::{
    BulletStyle, GraphicContent, HyperlinkInfo, HyperlinkTarget, PptxDocument, Shape, Slide, Table,
    TextBody, TextContent, TextParagraph,
};

use super::budget::{Admission, MAX_UNREADABLE_PARTS, StructureBudget, cap_field};
use super::types::MAX_GRID_SPAN;
use super::{
    MAX_STRUCTURE_ENTRIES, PptxCell, PptxComment, PptxImage, PptxLink, PptxParagraph, PptxShape,
    PptxSlide, PptxStructure, PptxTable,
};

/// The PPTX structure builder.
pub(super) fn structure_pptx(raw: &PptxDocument) -> PptxStructure {
    let mut budget = StructureBudget::new();
    // Diagnostics first, the way the xlsx builder marshals metadata first: a
    // hostile body cannot cost the payload its record of what went wrong.
    let mut unreadable_parts = Vec::new();
    for (part, reason) in raw.unreadable_parts.iter().take(MAX_UNREADABLE_PARTS) {
        let (part, part_capped) = cap_field(part);
        let (reason, reason_capped) = cap_field(reason);
        let entry = format!("{part}: {reason}");
        if !admitted(budget.admit(entry.len(), part_capped || reason_capped)) {
            break;
        }
        unreadable_parts.push(entry);
    }
    if raw.unreadable_parts.len() > unreadable_parts.len() || raw.unreadable_parts_omitted > 0 {
        budget.note_entries_truncated();
    }

    let mut slides = Vec::with_capacity(raw.slides.len().min(MAX_STRUCTURE_ENTRIES));
    for (index, slide) in raw.slides.iter().enumerate() {
        let (name, name_capped) = cap_optional(&slide.name);
        let (damage, damage_capped) = match slide.parse_error.as_deref() {
            Some(damage) => {
                let (damage, capped) = cap_field(damage);
                (Some(damage.to_string()), capped)
            }
            None => (None, false),
        };
        let bytes = name.as_ref().map_or(0, String::len) + damage.as_ref().map_or(0, String::len);
        if !admitted(budget.admit(bytes, name_capped || damage_capped)) {
            break;
        }
        let mut built = PptxSlide {
            index,
            name,
            hidden: slide.hidden,
            damage,
            ..PptxSlide::default()
        };
        let complete = fill_slide(&mut built, slide, &mut budget);
        slides.push(built);
        if !complete {
            break;
        }
    }

    PptxStructure {
        slides,
        has_macros: raw.has_macros,
        unreadable_parts,
        entries_truncated: budget.entries_truncated(),
        text_truncated: budget.text_truncated(),
    }
}

/// Fill one slide's shapes, notes, and comments. Returns `false` once the
/// budget refused an object: the slide keeps what was admitted and the caller
/// stops (the budget never recovers, so later objects cannot fit either).
fn fill_slide(slide: &mut PptxSlide, raw: &Slide, budget: &mut StructureBudget) -> bool {
    let mut stack: Vec<(&Shape, Option<usize>)> =
        raw.shapes.iter().rev().map(|shape| (shape, None)).collect();
    while let Some((shape, parent)) = stack.pop() {
        let Some(built) = build_shape(shape, parent, slide.shapes.len(), budget) else {
            return false;
        };
        let index = built.index;
        slide.shapes.push(built);
        if let Shape::Group(group) = shape {
            // Children follow their group in preorder: pushed reversed so they
            // pop in file order, with `parent` pointing back at the group.
            for child in group.children.iter().rev() {
                stack.push((child, Some(index)));
            }
        }
    }
    if let Some(notes) = raw.notes.as_deref() {
        for paragraph in &notes.paragraphs {
            if !push_paragraph(&mut slide.notes, paragraph, budget) {
                return false;
            }
        }
    }
    for comment in raw.comments() {
        let (author, author_capped) = match &comment.author {
            Some(author) => cap_optional(author),
            None => (None, false),
        };
        // A comment's body is user-visible text, not a label: it takes the
        // cumulative text budget and is never chopped at a scalar count.
        let text = &comment.text;
        let bytes = text.len() + author.as_ref().map_or(0, String::len);
        if !admitted(budget.admit(bytes, author_capped)) {
            return false;
        }
        slide.comments.push(PptxComment {
            author,
            text: text.clone(),
        });
    }
    true
}

/// One shape into its payload entry: the entry itself plus its own metadata
/// (name, alt text, placeholder role), its click-action link, its paragraphs,
/// its table, or its picture metadata.
fn build_shape(
    shape: &Shape,
    parent: Option<usize>,
    index: usize,
    budget: &mut StructureBudget,
) -> Option<PptxShape> {
    let (id, raw_name, raw_alt, text_body, placeholder, hyperlink, kind, graphic) = match shape {
        Shape::AutoShape(auto) => (
            auto.id,
            Some(auto.name.as_str()),
            auto.alt_text.as_deref(),
            auto.text_body.as_ref(),
            auto.placeholder.as_ref(),
            auto.hyperlink.as_ref(),
            "shape",
            None,
        ),
        Shape::Picture(picture) => (
            picture.id,
            Some(picture.name.as_str()),
            picture.alt_text.as_deref(),
            None,
            None,
            picture.hyperlink.as_ref(),
            "picture",
            None,
        ),
        Shape::Group(group) => (
            group.id,
            Some(group.name.as_str()),
            None,
            None,
            None,
            None,
            "group",
            None,
        ),
        Shape::Connector(connector) => (
            connector.id,
            Some(connector.name.as_str()),
            None,
            None,
            None,
            None,
            "connector",
            None,
        ),
        Shape::GraphicFrame(frame) => {
            let kind = match &frame.content {
                GraphicContent::Table(_) => "table",
                GraphicContent::OleObject(_) => "ole_object",
                GraphicContent::Text(_) | GraphicContent::Unknown => "graphic",
            };
            (
                frame.id,
                Some(frame.name.as_str()),
                None,
                None,
                None,
                None,
                kind,
                Some(&frame.content),
            )
        }
    };
    let (name, name_capped) = raw_name.map_or((None, false), cap_optional);
    let (alt_text, alt_capped) = raw_alt.map_or((None, false), cap_optional);
    let (placeholder, placeholder_capped) = placeholder
        .and_then(|info| info.ph_type.as_deref())
        .map_or((None, false), cap_optional);
    // The index rides the raw placeholder even when the role string is
    // unnamed: a caller matching placeholders by `idx` needs it either way.
    let placeholder_index = placeholder_idx(shape);
    let metadata_bytes = name.as_ref().map_or(0, String::len)
        + alt_text.as_ref().map_or(0, String::len)
        + placeholder.as_ref().map_or(0, String::len);
    if !admitted(budget.admit(
        metadata_bytes,
        name_capped || alt_capped || placeholder_capped,
    )) {
        return None;
    }
    let mut built = PptxShape {
        index,
        parent,
        id,
        kind,
        name,
        alt_text,
        placeholder,
        placeholder_index,
        ..PptxShape::default()
    };
    if let Some(hyperlink) = hyperlink {
        built.link = Some(build_link(hyperlink, String::new(), budget)?);
    }
    if let Some(body) = text_body {
        for paragraph in &body.paragraphs {
            if !push_paragraph(&mut built.paragraphs, paragraph, budget) {
                return None;
            }
        }
    }
    if let Some(content) = graphic {
        match content {
            GraphicContent::Table(table) => {
                if !budget.admit_entry(false) {
                    return None;
                }
                built.table = Some(build_table(table, budget)?);
            }
            GraphicContent::Text(lines) => {
                for line in lines.iter() {
                    if !admitted(budget.admit(line.len(), false)) {
                        return None;
                    }
                    built.paragraphs.push(PptxParagraph {
                        kind: "paragraph",
                        text: line.clone(),
                        ..PptxParagraph::default()
                    });
                }
            }
            GraphicContent::OleObject(_) | GraphicContent::Unknown => {}
        }
    }
    if let Shape::Picture(picture) = shape {
        // Metadata only: the raw layer's deprecated `data` field and its
        // `slide_picture` accessor are deliberately never touched, so a
        // picture's bytes are never emitted through this payload.
        let (relationship_id, rid_capped) = picture
            .embed_rid
            .as_deref()
            .map_or((None, false), cap_optional);
        let (file_ext, ext_capped) = picture
            .format
            .as_deref()
            .map_or((None, false), cap_optional);
        let (link_target, target_capped) = picture
            .link_target
            .as_deref()
            .map_or((None, false), cap_optional);
        let bytes = relationship_id.as_ref().map_or(0, String::len)
            + file_ext.as_ref().map_or(0, String::len)
            + link_target.as_ref().map_or(0, String::len);
        if !admitted(budget.admit(bytes, rid_capped || ext_capped || target_capped)) {
            return None;
        }
        built.image = Some(PptxImage {
            relationship_id,
            file_ext,
            link_target,
        });
    }
    Some(built)
}

/// One paragraph into `out`, charging its entry and its text (plus a declared
/// marker). Returns `false` when the budget refused it.
fn push_paragraph(
    out: &mut Vec<PptxParagraph>,
    raw: &TextParagraph,
    budget: &mut StructureBudget,
) -> bool {
    let (marker, marker_capped) = match &raw.bullet {
        Some(BulletStyle::Char(marker)) => cap_optional(marker),
        _ => (None, false),
    };
    let list_format = match &raw.bullet {
        Some(BulletStyle::Char(_)) => Some("char"),
        Some(BulletStyle::AutoNum { .. }) => Some("auto_num"),
        Some(BulletStyle::Picture { .. }) => Some("picture"),
        Some(BulletStyle::None) | None => None,
    };
    let start_number = match &raw.bullet {
        Some(BulletStyle::AutoNum { start_at, .. }) => start_at.filter(|&n| n != 1),
        _ => None,
    };
    let text = paragraph_text(raw);
    let bytes = text.len() + marker.as_ref().map_or(0, String::len);
    if !admitted(budget.admit(bytes, marker_capped)) {
        return false;
    }
    let mut paragraph = PptxParagraph {
        kind: if list_format.is_some() {
            "list_item"
        } else {
            "paragraph"
        },
        level: raw.level,
        text,
        list_format,
        start_number,
        marker,
        links: Vec::new(),
    };
    if !push_paragraph_links(&mut paragraph.links, raw, budget) {
        return false;
    }
    out.push(paragraph);
    true
}

/// One hyperlink into its payload entry: text, target split into `href` or
/// `anchor`, tooltip, all charged against the shared budget. The link's `text`
/// is the prose of the runs carrying it, so it takes the cumulative text
/// budget rather than the metadata field cap (the same characters reported in
/// `PptxParagraph::text` must not be chopped here); the target fields are
/// metadata and take the field cap.
fn build_link(
    hyperlink: &HyperlinkInfo,
    text: String,
    budget: &mut StructureBudget,
) -> Option<PptxLink> {
    let (href, anchor, target_capped) = match &hyperlink.target {
        HyperlinkTarget::External(url) => {
            let (url, capped) = cap_field(url);
            (Some(url.to_string()), None, capped)
        }
        HyperlinkTarget::Internal(anchor) => {
            let (anchor, capped) = cap_field(anchor);
            (None, Some(anchor.to_string()), capped)
        }
    };
    let (tooltip, tooltip_capped) = hyperlink
        .tooltip
        .as_deref()
        .map_or((None, false), cap_optional);
    let bytes = text.len()
        + href.as_ref().map_or(0, String::len)
        + anchor.as_ref().map_or(0, String::len)
        + tooltip.as_ref().map_or(0, String::len);
    if !admitted(budget.admit(bytes, target_capped || tooltip_capped)) {
        return None;
    }
    Some(PptxLink {
        text,
        href,
        anchor,
        tooltip,
    })
}

/// The horizontal cursor for one table row: the next physical cell slot, and
/// the exclusive end of the span a non-continuation cell has claimed.
#[derive(Default)]
struct RowSlots {
    next: usize,
    covered_until: usize,
}

impl RowSlots {
    /// Places one cell and returns its starting column. An `hMerge`
    /// continuation takes the next physical cell slot and leaves the covering
    /// span alone, so a conformant continuation lands inside the merge instead
    /// of pushing the rest of the row right. Any other cell starts at the first
    /// slot no earlier non-continuation span covers.
    fn place(&mut self, h_merge: bool, col_span: usize) -> usize {
        let start = if h_merge {
            self.next
        } else {
            self.next.max(self.covered_until)
        };
        self.next = start.saturating_add(1);
        if !h_merge {
            self.covered_until = start.saturating_add(col_span);
        }
        start
    }
}

/// One DrawingML table: rows in order, cells row-major with their
/// merge-continuation cells kept. An `hMerge` continuation takes the next
/// physical cell slot, while other cells start after earlier non-continuation
/// spans. `cols` is the widest cell extent, so a contradictory `gridSpan` on a
/// continuation cell still leaves the cell inside the declared grid.
fn build_table(raw: &Table, budget: &mut StructureBudget) -> Option<PptxTable> {
    let mut cols = 0usize;
    let mut cells = Vec::new();
    for (row_index, row) in raw.rows.iter().enumerate() {
        let mut slots = RowSlots::default();
        for cell in &row.cells {
            let col_span = cell.grid_span.clamp(1, MAX_GRID_SPAN) as usize;
            let col = slots.place(cell.h_merge, col_span);
            let text = cell.text_body.as_ref().map(cell_text).unwrap_or_default();
            if !admitted(budget.admit(text.len(), false)) {
                return None;
            }
            let mut built = PptxCell {
                row: row_index,
                col,
                text,
                row_span: cell.row_span.clamp(1, MAX_GRID_SPAN) as usize,
                col_span,
                h_merge: cell.h_merge,
                v_merge: cell.v_merge,
                links: Vec::new(),
            };
            if let Some(body) = cell.text_body.as_ref() {
                for paragraph in &body.paragraphs {
                    if !push_paragraph_links(&mut built.links, paragraph, budget) {
                        return None;
                    }
                }
            }
            cols = cols.max(col.saturating_add(col_span));
            cells.push(built);
        }
    }
    Some(PptxTable {
        rows: raw.rows.len(),
        cols,
        first_row_header: raw.first_row_header,
        last_row_header: raw.last_row_header,
        cells,
    })
}

/// One paragraph's visible text: runs and field display text joined, each
/// `a:br` a newline. Verbatim (no trimming): a paragraph's own spacing is
/// content here, unlike a docx block's edges.
fn paragraph_text(paragraph: &TextParagraph) -> String {
    let mut out = String::new();
    for content in &paragraph.content {
        match content {
            TextContent::Run(run) => out.push_str(&run.text),
            TextContent::LineBreak => out.push('\n'),
            TextContent::Field(field) => out.push_str(&field.text),
        }
    }
    out
}

/// One cell's text: its paragraphs joined, one per line.
fn cell_text(body: &TextBody) -> String {
    let mut out = String::new();
    for (index, paragraph) in body.paragraphs.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(&paragraph_text(paragraph));
    }
    out
}

/// Whether two run hyperlinks resolve to the same destination and tooltip.
fn same_hyperlink(a: &HyperlinkInfo, b: &HyperlinkInfo) -> bool {
    let same_target = match (&a.target, &b.target) {
        (HyperlinkTarget::External(x), HyperlinkTarget::External(y))
        | (HyperlinkTarget::Internal(x), HyperlinkTarget::Internal(y)) => x == y,
        _ => false,
    };
    same_target && a.tooltip == b.tooltip
}

/// Append a paragraph's logical hyperlinks to `out`, coalescing immediately
/// adjacent runs that carry the same `(target, tooltip)` into one `PptxLink`
/// whose `text` joins their run text. Non-link runs, different links, line
/// breaks, and fields flush any open run group so non-adjacent links stay
/// distinct. Charges `StructureBudget` once per logical link without
/// pre-collecting an intermediate vector.
fn push_paragraph_links(
    out: &mut Vec<PptxLink>,
    paragraph: &TextParagraph,
    budget: &mut StructureBudget,
) -> bool {
    let mut active: Option<(&HyperlinkInfo, String)> = None;
    for content in &paragraph.content {
        match content {
            TextContent::Run(run) => match run.hyperlink.as_ref() {
                Some(hyperlink) => match active.as_mut() {
                    Some((current, text)) if same_hyperlink(current, hyperlink) => {
                        text.push_str(&run.text);
                    }
                    _ => {
                        if let Some((prev, prev_text)) = active.take() {
                            let Some(link) = build_link(prev, prev_text, budget) else {
                                return false;
                            };
                            out.push(link);
                        }
                        active = Some((hyperlink, run.text.clone()));
                    }
                },
                None => {
                    if let Some((prev, prev_text)) = active.take() {
                        let Some(link) = build_link(prev, prev_text, budget) else {
                            return false;
                        };
                        out.push(link);
                    }
                }
            },
            TextContent::LineBreak | TextContent::Field(_) => {
                if let Some((prev, prev_text)) = active.take() {
                    let Some(link) = build_link(prev, prev_text, budget) else {
                        return false;
                    };
                    out.push(link);
                }
            }
        }
    }
    if let Some((prev, prev_text)) = active {
        let Some(link) = build_link(prev, prev_text, budget) else {
            return false;
        };
        out.push(link);
    }
    true
}

/// A shape's placeholder index (`p:ph idx`), independent of whether the role
/// string is named.
fn placeholder_idx(shape: &Shape) -> Option<u32> {
    match shape {
        Shape::AutoShape(auto) => auto.placeholder.as_ref().and_then(|info| info.idx),
        _ => None,
    }
}

/// Cap an optional metadata field; empty becomes `None` (a shape or slide that
/// declares no name reports `None`, never an empty string).
fn cap_optional(text: &str) -> (Option<String>, bool) {
    if text.is_empty() {
        return (None, false);
    }
    let (text, capped) = cap_field(text);
    (Some(text.to_string()), capped)
}

/// Whether an admission emitted the entry.
fn admitted(admission: Admission) -> bool {
    matches!(admission, Admission::Admitted)
}
