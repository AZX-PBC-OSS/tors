//! Binding-private shared views of the extraction payloads.
//!
//! The `tors-core` structs own their payloads outright (`String`, `Vec`,
//! `Vec<u8>`), and they are the only shape the core crate may hand over (its
//! field types are public API). A binding that stored them as returned would
//! deep-clone the payload on every Python attribute access. These mirrors
//! exist only in this crate: each is built ONCE per call inside `py.detach`
//! immediately after extraction, and replaces every owned payload with a
//! shared leaf —
//!
//! - `Arc<str>` for an owned string,
//! - `Arc<[Arc<T>]>` for a list of entries, each element its own `Arc`, so a
//!   caller retaining one leaf never retains its parent or its siblings,
//! - `Arc<[T]>` for a list of plain values (no owned payload to share),
//! - `Arc<...>` for a nested container, a node's attribute map, and an
//!   image's decode result (whose own bytes are shared with it).
//!
//! Getters then clone handles instead of payloads. A leaf that needs no
//! separate sharing is the core type itself, held as `Arc<CoreType>`, so the
//! mirrors stay a container-only concern.
//!
//! The trade is one shared-count header (and one allocator rounding) per leaf,
//! paid once here instead of a payload copy per attribute access: container
//! and leaf structs move into their `Arc`, while `Arc::<str>::from(String)`
//! copies string bytes once at construction into a single-allocation DST.
//!
//! Every mirror derives `PartialEq` field for field, so the pyclasses' `==`
//! stays value-based over the complete projected payload (never `Arc` pointer
//! identity): two views compare equal exactly when the core payloads they
//! were built from would.

use std::collections::HashMap;
use std::sync::Arc;

use tors::documents_impl;
use tors::msg_impl;
use tors::pdf_impl;

/// A `Vec<String>`'s entries as independently shared string leaves.
fn shared_strs(values: Vec<String>) -> Arc<[Arc<str>]> {
    values.into_iter().map(Arc::<str>::from).collect()
}

/// A list of entries as independently shared leaves (one `Arc` each).
fn shared_leaves<T, I>(values: I) -> Arc<[Arc<T>]>
where
    I: IntoIterator<Item = T>,
{
    values.into_iter().map(Arc::new).collect()
}

/// One `page_images` unit: [`pdf_impl::PageImagesData`] with its image list
/// shared element-wise (retaining one image frees the page's other images).
#[derive(Debug, PartialEq)]
pub(crate) struct SharedPageImages {
    pub(crate) page_index: usize,
    pub(crate) format: Arc<str>,
    pub(crate) geometry: Option<pdf_impl::PageBox>,
    pub(crate) images: Arc<[Arc<SharedImageEntry>]>,
}

impl From<pdf_impl::PageImagesData> for SharedPageImages {
    fn from(entry: pdf_impl::PageImagesData) -> Self {
        Self {
            page_index: entry.page_index,
            format: Arc::from(entry.format),
            geometry: entry.geometry,
            images: shared_leaves(entry.images.into_iter().map(SharedImageEntry::from)),
        }
    }
}

/// One image: [`pdf_impl::PageImageEntry`] with its metadata strings shared
/// and its decode result its own `Arc`, so a retained `ImageBytes` never
/// retains the entry or its siblings and `.data` is a handle clone.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedImageEntry {
    pub(crate) bbox: Option<(f32, f32, f32, f32)>,
    pub(crate) width_px: u32,
    pub(crate) height_px: u32,
    pub(crate) rotation_degrees: f32,
    pub(crate) paint_order: u32,
    pub(crate) color_space: Arc<str>,
    pub(crate) color_space_declared: bool,
    pub(crate) indexed_base: Option<Arc<str>>,
    pub(crate) bits_per_component: u8,
    pub(crate) byte_size_compressed: u64,
    pub(crate) filters: Arc<[Arc<str>]>,
    pub(crate) is_inline: bool,
    pub(crate) data: Arc<pdf_impl::ImageBytes>,
}

impl From<pdf_impl::PageImageEntry> for SharedImageEntry {
    fn from(entry: pdf_impl::PageImageEntry) -> Self {
        Self {
            bbox: entry.bbox,
            width_px: entry.width_px,
            height_px: entry.height_px,
            rotation_degrees: entry.rotation_degrees,
            paint_order: entry.paint_order,
            color_space: Arc::from(entry.color_space),
            color_space_declared: entry.color_space_declared,
            indexed_base: entry.indexed_base.map(Arc::<str>::from),
            bits_per_component: entry.bits_per_component,
            byte_size_compressed: entry.byte_size_compressed,
            filters: shared_strs(entry.filters),
            is_inline: entry.is_inline,
            data: Arc::new(entry.data),
        }
    }
}

/// The DOCX payload: [`documents_impl::DocxStructure`] with its blocks shared
/// element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedDocxStructure {
    pub(crate) blocks: Arc<[Arc<SharedDocxBlock>]>,
    pub(crate) sections: usize,
    pub(crate) section_breaks: Arc<[usize]>,
    pub(crate) footnotes: usize,
    pub(crate) endnotes: usize,
    pub(crate) comments: usize,
    pub(crate) unreadable_parts: Arc<[Arc<str>]>,
    pub(crate) entries_truncated: bool,
    pub(crate) text_truncated: bool,
    pub(crate) has_macros: bool,
}

impl From<documents_impl::DocxStructure> for SharedDocxStructure {
    fn from(docx: documents_impl::DocxStructure) -> Self {
        Self {
            blocks: shared_leaves(docx.blocks.into_iter().map(SharedDocxBlock::from)),
            sections: docx.sections,
            section_breaks: docx.section_breaks.into(),
            footnotes: docx.footnotes,
            endnotes: docx.endnotes,
            comments: docx.comments,
            unreadable_parts: shared_strs(docx.unreadable_parts),
            entries_truncated: docx.entries_truncated,
            text_truncated: docx.text_truncated,
            has_macros: docx.has_macros,
        }
    }
}

/// One DOCX block: [`documents_impl::DocxBlock`] with its table, links and
/// images each independently shared.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedDocxBlock {
    pub(crate) index: usize,
    pub(crate) section: usize,
    pub(crate) kind: &'static str,
    pub(crate) text: Arc<str>,
    pub(crate) level: Option<u8>,
    pub(crate) outline_level: Option<u8>,
    pub(crate) style_id: Option<Arc<str>>,
    pub(crate) num_id: Option<u32>,
    pub(crate) ilvl: Option<u8>,
    pub(crate) list_format: Option<Arc<str>>,
    pub(crate) start_number: Option<u32>,
    pub(crate) table: Option<Arc<SharedDocxTable>>,
    pub(crate) links: Arc<[Arc<documents_impl::DocxLink>]>,
    pub(crate) images: Arc<[Arc<documents_impl::DocxImage>]>,
}

impl From<documents_impl::DocxBlock> for SharedDocxBlock {
    fn from(block: documents_impl::DocxBlock) -> Self {
        Self {
            index: block.index,
            section: block.section,
            kind: block.kind,
            text: Arc::from(block.text),
            level: block.level,
            outline_level: block.outline_level,
            style_id: block.style_id.map(Arc::<str>::from),
            num_id: block.num_id,
            ilvl: block.ilvl,
            list_format: block.list_format.map(Arc::<str>::from),
            start_number: block.start_number,
            table: block
                .table
                .map(|table| Arc::new(SharedDocxTable::from(table))),
            links: shared_leaves(block.links),
            images: shared_leaves(block.images),
        }
    }
}

/// One DOCX table grid: [`documents_impl::DocxTable`] with its cells shared
/// element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedDocxTable {
    pub(crate) rows: usize,
    pub(crate) cols: usize,
    pub(crate) col_widths_twips: Arc<[i32]>,
    pub(crate) cells: Arc<[Arc<documents_impl::DocxCell>]>,
    pub(crate) caption: Option<Arc<str>>,
}

impl From<documents_impl::DocxTable> for SharedDocxTable {
    fn from(table: documents_impl::DocxTable) -> Self {
        Self {
            rows: table.rows,
            cols: table.cols,
            col_widths_twips: table.col_widths_twips.into(),
            cells: shared_leaves(table.cells),
            caption: table.caption.map(Arc::<str>::from),
        }
    }
}

/// One PPTX paragraph with its text and links shared independently.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedPptxParagraph {
    pub(crate) kind: &'static str,
    pub(crate) level: u32,
    pub(crate) text: Arc<str>,
    pub(crate) list_format: Option<&'static str>,
    pub(crate) start_number: Option<u32>,
    pub(crate) marker: Option<Arc<str>>,
    pub(crate) links: Arc<[Arc<documents_impl::PptxLink>]>,
}

impl From<documents_impl::PptxParagraph> for SharedPptxParagraph {
    fn from(paragraph: documents_impl::PptxParagraph) -> Self {
        Self {
            kind: paragraph.kind,
            level: paragraph.level,
            text: Arc::from(paragraph.text),
            list_format: paragraph.list_format,
            start_number: paragraph.start_number,
            marker: paragraph.marker.map(Arc::<str>::from),
            links: shared_leaves(paragraph.links),
        }
    }
}

/// One PPTX cell with its text and links shared independently.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedPptxCell {
    pub(crate) row: usize,
    pub(crate) col: usize,
    pub(crate) text: Arc<str>,
    pub(crate) row_span: usize,
    pub(crate) col_span: usize,
    pub(crate) h_merge: bool,
    pub(crate) v_merge: bool,
    pub(crate) links: Arc<[Arc<documents_impl::PptxLink>]>,
}

impl From<documents_impl::PptxCell> for SharedPptxCell {
    fn from(cell: documents_impl::PptxCell) -> Self {
        Self {
            row: cell.row,
            col: cell.col,
            text: Arc::from(cell.text),
            row_span: cell.row_span,
            col_span: cell.col_span,
            h_merge: cell.h_merge,
            v_merge: cell.v_merge,
            links: shared_leaves(cell.links),
        }
    }
}

/// The PPTX payload: [`documents_impl::PptxStructure`] with its slides shared
/// element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedPptxStructure {
    pub(crate) slides: Arc<[Arc<SharedPptxSlide>]>,
    pub(crate) has_macros: bool,
    pub(crate) unreadable_parts: Arc<[Arc<str>]>,
    pub(crate) entries_truncated: bool,
    pub(crate) text_truncated: bool,
}

impl From<documents_impl::PptxStructure> for SharedPptxStructure {
    fn from(pptx: documents_impl::PptxStructure) -> Self {
        Self {
            slides: shared_leaves(pptx.slides.into_iter().map(SharedPptxSlide::from)),
            has_macros: pptx.has_macros,
            unreadable_parts: shared_strs(pptx.unreadable_parts),
            entries_truncated: pptx.entries_truncated,
            text_truncated: pptx.text_truncated,
        }
    }
}

/// One slide: [`documents_impl::PptxSlide`] with its shapes, notes, and
/// comments each independently shared.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedPptxSlide {
    pub(crate) index: usize,
    pub(crate) name: Option<Arc<str>>,
    pub(crate) hidden: bool,
    pub(crate) shapes: Arc<[Arc<SharedPptxShape>]>,
    pub(crate) notes: Arc<[Arc<SharedPptxParagraph>]>,
    pub(crate) comments: Arc<[Arc<documents_impl::PptxComment>]>,
    pub(crate) damage: Option<Arc<str>>,
}

impl From<documents_impl::PptxSlide> for SharedPptxSlide {
    fn from(slide: documents_impl::PptxSlide) -> Self {
        Self {
            index: slide.index,
            name: slide.name.map(Arc::<str>::from),
            hidden: slide.hidden,
            shapes: shared_leaves(slide.shapes.into_iter().map(SharedPptxShape::from)),
            notes: shared_leaves(slide.notes.into_iter().map(SharedPptxParagraph::from)),
            comments: shared_leaves(slide.comments),
            damage: slide.damage.map(Arc::<str>::from),
        }
    }
}

/// One shape: [`documents_impl::PptxShape`] with its paragraphs, table,
/// image, and link each independently shared.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedPptxShape {
    pub(crate) index: usize,
    pub(crate) parent: Option<usize>,
    pub(crate) id: u32,
    pub(crate) kind: &'static str,
    pub(crate) name: Option<Arc<str>>,
    pub(crate) paragraphs: Arc<[Arc<SharedPptxParagraph>]>,
    pub(crate) alt_text: Option<Arc<str>>,
    pub(crate) placeholder: Option<Arc<str>>,
    pub(crate) placeholder_index: Option<u32>,
    pub(crate) table: Option<Arc<SharedPptxTable>>,
    pub(crate) image: Option<Arc<documents_impl::PptxImage>>,
    pub(crate) link: Option<Arc<documents_impl::PptxLink>>,
}

impl From<documents_impl::PptxShape> for SharedPptxShape {
    fn from(shape: documents_impl::PptxShape) -> Self {
        Self {
            index: shape.index,
            parent: shape.parent,
            id: shape.id,
            kind: shape.kind,
            name: shape.name.map(Arc::<str>::from),
            paragraphs: shared_leaves(shape.paragraphs.into_iter().map(SharedPptxParagraph::from)),
            alt_text: shape.alt_text.map(Arc::<str>::from),
            placeholder: shape.placeholder.map(Arc::<str>::from),
            placeholder_index: shape.placeholder_index,
            table: shape
                .table
                .map(|table| Arc::new(SharedPptxTable::from(table))),
            image: shape.image.map(Arc::new),
            link: shape.link.map(Arc::new),
        }
    }
}

/// One PPTX table grid: [`documents_impl::PptxTable`] with its cells shared
/// element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedPptxTable {
    pub(crate) rows: usize,
    pub(crate) cols: usize,
    pub(crate) first_row_header: bool,
    pub(crate) last_row_header: bool,
    pub(crate) cells: Arc<[Arc<SharedPptxCell>]>,
}

impl From<documents_impl::PptxTable> for SharedPptxTable {
    fn from(table: documents_impl::PptxTable) -> Self {
        Self {
            rows: table.rows,
            cols: table.cols,
            first_row_header: table.first_row_header,
            last_row_header: table.last_row_header,
            cells: shared_leaves(table.cells.into_iter().map(SharedPptxCell::from)),
        }
    }
}

/// The XLSX payload: [`documents_impl::XlsxStructure`] with its sheets and
/// names shared element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedXlsxStructure {
    pub(crate) sheets: Arc<[Arc<SharedXlsxSheet>]>,
    pub(crate) chartsheets: Arc<[Arc<str>]>,
    pub(crate) defined_names: Arc<[Arc<documents_impl::XlsxDefinedName>]>,
    pub(crate) date1904: bool,
    pub(crate) unreadable_sheets: Arc<[Arc<str>]>,
    pub(crate) unreadable_parts: Arc<[Arc<str>]>,
    pub(crate) entries_truncated: bool,
    pub(crate) text_truncated: bool,
    pub(crate) number_format_omitted: bool,
}

impl From<documents_impl::XlsxStructure> for SharedXlsxStructure {
    fn from(xlsx: documents_impl::XlsxStructure) -> Self {
        Self {
            sheets: shared_leaves(xlsx.sheets.into_iter().map(SharedXlsxSheet::from)),
            chartsheets: shared_strs(xlsx.chartsheets),
            defined_names: shared_leaves(xlsx.defined_names),
            date1904: xlsx.date1904,
            unreadable_sheets: shared_strs(xlsx.unreadable_sheets),
            unreadable_parts: shared_strs(xlsx.unreadable_parts),
            entries_truncated: xlsx.entries_truncated,
            text_truncated: xlsx.text_truncated,
            number_format_omitted: xlsx.number_format_omitted,
        }
    }
}

/// One worksheet: [`documents_impl::XlsxSheet`] with its cells, merges,
/// links and comments each independently shared.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedXlsxSheet {
    pub(crate) name: Arc<str>,
    pub(crate) state: &'static str,
    pub(crate) used_range: Option<Arc<str>>,
    pub(crate) declared_dimension: Option<Arc<str>>,
    pub(crate) max_row: Option<usize>,
    pub(crate) max_col: Option<usize>,
    pub(crate) cells: Arc<[Arc<documents_impl::XlsxCell>]>,
    pub(crate) merged_cells: Arc<[Arc<str>]>,
    pub(crate) hyperlinks: Arc<[Arc<documents_impl::XlsxHyperlink>]>,
    pub(crate) comments: Arc<[Arc<documents_impl::XlsxComment>]>,
    pub(crate) formulas_dropped: usize,
    pub(crate) comments_truncated: bool,
    pub(crate) damage: Option<Arc<str>>,
}

impl From<documents_impl::XlsxSheet> for SharedXlsxSheet {
    fn from(sheet: documents_impl::XlsxSheet) -> Self {
        Self {
            name: Arc::from(sheet.name),
            state: sheet.state,
            used_range: sheet.used_range.map(Arc::<str>::from),
            declared_dimension: sheet.declared_dimension.map(Arc::<str>::from),
            max_row: sheet.max_row,
            max_col: sheet.max_col,
            cells: shared_leaves(sheet.cells),
            merged_cells: shared_strs(sheet.merged_cells),
            hyperlinks: shared_leaves(sheet.hyperlinks),
            comments: shared_leaves(sheet.comments),
            formulas_dropped: sheet.formulas_dropped,
            comments_truncated: sheet.comments_truncated,
            damage: sheet.damage.map(Arc::<str>::from),
        }
    }
}

/// The ODT payload: [`documents_impl::OdtStructure`] with its block lists
/// shared element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedOdtStructure {
    pub(crate) blocks: Arc<[Arc<SharedOdfBlock>]>,
    pub(crate) footnotes: Arc<[Arc<SharedOdfBlock>]>,
    pub(crate) endnotes: Arc<[Arc<SharedOdfBlock>]>,
    pub(crate) comments: Arc<[Arc<SharedOdfBlock>]>,
    pub(crate) unreadable_parts: Arc<[Arc<str>]>,
    pub(crate) entries_truncated: bool,
    pub(crate) text_truncated: bool,
}

impl From<documents_impl::OdtStructure> for SharedOdtStructure {
    fn from(odt: documents_impl::OdtStructure) -> Self {
        Self {
            blocks: shared_leaves(odt.blocks.into_iter().map(SharedOdfBlock::from)),
            footnotes: shared_leaves(odt.footnotes.into_iter().map(SharedOdfBlock::from)),
            endnotes: shared_leaves(odt.endnotes.into_iter().map(SharedOdfBlock::from)),
            comments: shared_leaves(odt.comments.into_iter().map(SharedOdfBlock::from)),
            unreadable_parts: shared_strs(odt.unreadable_parts),
            entries_truncated: odt.entries_truncated,
            text_truncated: odt.text_truncated,
        }
    }
}

/// The ODS payload: [`documents_impl::OdsStructure`] with its sheets shared
/// element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedOdsStructure {
    pub(crate) sheets: Arc<[Arc<SharedOdfTable>]>,
    pub(crate) unreadable_parts: Arc<[Arc<str>]>,
    pub(crate) entries_truncated: bool,
    pub(crate) text_truncated: bool,
}

impl From<documents_impl::OdsStructure> for SharedOdsStructure {
    fn from(ods: documents_impl::OdsStructure) -> Self {
        Self {
            sheets: shared_leaves(ods.sheets.into_iter().map(SharedOdfTable::from)),
            unreadable_parts: shared_strs(ods.unreadable_parts),
            entries_truncated: ods.entries_truncated,
            text_truncated: ods.text_truncated,
        }
    }
}

/// The ODP payload: [`documents_impl::OdpStructure`] with its slides shared
/// element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedOdpStructure {
    pub(crate) slides: Arc<[Arc<SharedOdpSlide>]>,
    pub(crate) unreadable_parts: Arc<[Arc<str>]>,
    pub(crate) entries_truncated: bool,
    pub(crate) text_truncated: bool,
}

impl From<documents_impl::OdpStructure> for SharedOdpStructure {
    fn from(odp: documents_impl::OdpStructure) -> Self {
        Self {
            slides: shared_leaves(odp.slides.into_iter().map(SharedOdpSlide::from)),
            unreadable_parts: shared_strs(odp.unreadable_parts),
            entries_truncated: odp.entries_truncated,
            text_truncated: odp.text_truncated,
        }
    }
}

/// One ODP slide with its notes and comments independently shared.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedOdpSlide {
    pub(crate) index: usize,
    pub(crate) name: Option<Arc<str>>,
    pub(crate) blocks: Arc<[Arc<SharedOdfBlock>]>,
    pub(crate) notes: Arc<[Arc<SharedOdfBlock>]>,
    pub(crate) comments: Arc<[Arc<SharedOdfBlock>]>,
}

impl From<documents_impl::OdpSlide> for SharedOdpSlide {
    fn from(slide: documents_impl::OdpSlide) -> Self {
        Self {
            index: slide.index,
            name: slide.name.map(Arc::<str>::from),
            blocks: shared_leaves(slide.blocks.into_iter().map(SharedOdfBlock::from)),
            notes: shared_leaves(slide.notes.into_iter().map(SharedOdfBlock::from)),
            comments: shared_leaves(slide.comments.into_iter().map(SharedOdfBlock::from)),
        }
    }
}

/// One ODF block with its table, links, and images independently shared.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedOdfBlock {
    pub(crate) kind: &'static str,
    pub(crate) text: Arc<str>,
    pub(crate) level: Option<u32>,
    pub(crate) style_name: Option<Arc<str>>,
    pub(crate) table: Option<Arc<SharedOdfTable>>,
    pub(crate) links: Arc<[Arc<documents_impl::OdfLink>]>,
    pub(crate) images: Arc<[Arc<documents_impl::OdfImage>]>,
}

impl From<documents_impl::OdfBlock> for SharedOdfBlock {
    fn from(block: documents_impl::OdfBlock) -> Self {
        Self {
            kind: block.kind,
            text: Arc::from(block.text),
            level: block.level,
            style_name: block.style_name.map(Arc::<str>::from),
            table: block
                .table
                .map(|table| Arc::new(SharedOdfTable::from(table))),
            links: shared_leaves(block.links),
            images: shared_leaves(block.images),
        }
    }
}

/// One ODF table or sheet with its cells shared element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedOdfTable {
    pub(crate) name: Option<Arc<str>>,
    pub(crate) rows: usize,
    pub(crate) cols: usize,
    pub(crate) header_rows: usize,
    pub(crate) cells: Arc<[Arc<documents_impl::OdfCell>]>,
}

impl From<documents_impl::OdfTable> for SharedOdfTable {
    fn from(table: documents_impl::OdfTable) -> Self {
        Self {
            name: table.name.map(Arc::<str>::from),
            rows: table.rows,
            cols: table.cols,
            header_rows: table.header_rows,
            cells: shared_leaves(table.cells),
        }
    }
}

/// The HTML payload: [`documents_impl::HtmlStructure`] with its nodes shared
/// element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedHtmlStructure {
    pub(crate) nodes: Arc<[Arc<SharedHtmlNode>]>,
    pub(crate) entries_truncated: bool,
}

impl From<documents_impl::HtmlStructure> for SharedHtmlStructure {
    fn from(html: documents_impl::HtmlStructure) -> Self {
        Self {
            nodes: shared_leaves(html.nodes.into_iter().map(SharedHtmlNode::from)),
            entries_truncated: html.entries_truncated,
        }
    }
}

/// One HTML node: [`documents_impl::HtmlNode`] with its children, attribute
/// map, grid and annotations each independently shared.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedHtmlNode {
    pub(crate) id: Arc<str>,
    pub(crate) parent: Option<u32>,
    pub(crate) children: Arc<[u32]>,
    pub(crate) attributes: Option<Arc<HashMap<String, String>>>,
    pub(crate) kind: &'static str,
    pub(crate) text: Option<Arc<str>>,
    pub(crate) level: Option<u8>,
    pub(crate) ordered: Option<bool>,
    pub(crate) language: Option<Arc<str>>,
    pub(crate) label: Option<Arc<str>>,
    pub(crate) src: Option<Arc<str>>,
    pub(crate) alt: Option<Arc<str>>,
    pub(crate) grid: Option<Arc<SharedHtmlGrid>>,
    pub(crate) annotations: Arc<[Arc<documents_impl::HtmlAnnotation>]>,
}

impl From<documents_impl::HtmlNode> for SharedHtmlNode {
    fn from(node: documents_impl::HtmlNode) -> Self {
        Self {
            id: Arc::from(node.id),
            parent: node.parent,
            children: node.children.into(),
            attributes: node.attributes.map(Arc::new),
            kind: node.kind,
            text: node.text.map(Arc::<str>::from),
            level: node.level,
            ordered: node.ordered,
            language: node.language.map(Arc::<str>::from),
            label: node.label.map(Arc::<str>::from),
            src: node.src.map(Arc::<str>::from),
            alt: node.alt.map(Arc::<str>::from),
            grid: node.grid.map(|grid| Arc::new(SharedHtmlGrid::from(grid))),
            annotations: shared_leaves(node.annotations),
        }
    }
}

/// One HTML table grid: [`documents_impl::HtmlGrid`] with its cells shared
/// element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedHtmlGrid {
    pub(crate) rows: u32,
    pub(crate) cols: u32,
    pub(crate) cells: Arc<[Arc<documents_impl::HtmlGridCell>]>,
}

impl From<documents_impl::HtmlGrid> for SharedHtmlGrid {
    fn from(grid: documents_impl::HtmlGrid) -> Self {
        Self {
            rows: grid.rows,
            cols: grid.cols,
            cells: shared_leaves(grid.cells),
        }
    }
}

/// The MSG payload: [`msg_impl::MsgStructure`] with its sender, recipients,
/// attachments and text fields shared element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedMsgStructure {
    pub(crate) sender: Option<Arc<msg_impl::MsgPerson>>,
    pub(crate) to: Arc<[Arc<msg_impl::MsgPerson>]>,
    pub(crate) cc: Arc<[Arc<msg_impl::MsgPerson>]>,
    pub(crate) bcc: Arc<[Arc<msg_impl::MsgPerson>]>,
    pub(crate) subject: Option<Arc<str>>,
    pub(crate) message_class: Option<Arc<str>>,
    pub(crate) sent_at: Option<Arc<str>>,
    pub(crate) received_at: Option<Arc<str>>,
    pub(crate) message_id: Option<Arc<str>>,
    pub(crate) in_reply_to: Option<Arc<str>>,
    pub(crate) body_format: &'static str,
    pub(crate) body_text: Option<Arc<str>>,
    pub(crate) body_html: Option<Arc<str>>,
    pub(crate) has_rtf: bool,
    pub(crate) attachments: Arc<[Arc<msg_impl::MsgAttachment>]>,
    pub(crate) unreadable_parts: Arc<[Arc<str>]>,
    pub(crate) entries_truncated: bool,
}

impl From<msg_impl::MsgStructure> for SharedMsgStructure {
    fn from(message: msg_impl::MsgStructure) -> Self {
        Self {
            sender: message.sender.map(Arc::new),
            to: shared_leaves(message.to),
            cc: shared_leaves(message.cc),
            bcc: shared_leaves(message.bcc),
            subject: message.subject.map(Arc::<str>::from),
            message_class: message.message_class.map(Arc::<str>::from),
            sent_at: message.sent_at.map(Arc::<str>::from),
            received_at: message.received_at.map(Arc::<str>::from),
            message_id: message.message_id.map(Arc::<str>::from),
            in_reply_to: message.in_reply_to.map(Arc::<str>::from),
            body_format: message.body_format,
            body_text: message.body_text.map(Arc::<str>::from),
            body_html: message.body_html.map(Arc::<str>::from),
            has_rtf: message.has_rtf,
            attachments: shared_leaves(message.attachments),
            unreadable_parts: shared_strs(message.unreadable_parts),
            entries_truncated: message.entries_truncated,
        }
    }
}

/// One WebVTT/SRT cue: [`documents_impl::VttCue`] with its optional id,
/// speaker list, and text each independently shared, so a retained cue
/// never keeps its parent structure or sibling cues alive.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedVttCue {
    pub(crate) index: usize,
    pub(crate) cue_id: Option<Arc<str>>,
    pub(crate) start_ms: u64,
    pub(crate) end_ms: u64,
    pub(crate) speakers: Arc<[Arc<str>]>,
    pub(crate) text: Arc<str>,
}

impl From<documents_impl::VttCue> for SharedVttCue {
    fn from(cue: documents_impl::VttCue) -> Self {
        Self {
            index: cue.index,
            cue_id: cue.cue_id.map(Arc::<str>::from),
            start_ms: cue.start_ms,
            end_ms: cue.end_ms,
            speakers: shared_strs(cue.speakers),
            text: Arc::from(cue.text),
        }
    }
}

/// The unified WebVTT/SRT transcript payload: [`documents_impl::VttStructure`]
/// with its cue list, header, notes, and diagnostics shared element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedVttStructure {
    pub(crate) cues: Arc<[Arc<SharedVttCue>]>,
    pub(crate) header: Option<Arc<str>>,
    pub(crate) notes: Arc<[Arc<str>]>,
    pub(crate) unreadable_parts: Arc<[Arc<str>]>,
    pub(crate) entries_truncated: bool,
    pub(crate) text_truncated: bool,
}

impl From<documents_impl::VttStructure> for SharedVttStructure {
    fn from(vtt: documents_impl::VttStructure) -> Self {
        Self {
            cues: shared_leaves(vtt.cues.into_iter().map(SharedVttCue::from)),
            header: vtt.header.map(Arc::<str>::from),
            notes: shared_strs(vtt.notes),
            unreadable_parts: shared_strs(vtt.unreadable_parts),
            entries_truncated: vtt.entries_truncated,
            text_truncated: vtt.text_truncated,
        }
    }
}

/// One detected running furniture pattern: [`documents_impl::FurniturePattern`]
/// with its owned strings shared and its matched-page list a shared slice.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedFurniturePattern {
    pub(crate) band: documents_impl::FurnitureBand,
    pub(crate) slot: usize,
    pub(crate) fingerprint: documents_impl::FurnitureFingerprint,
    pub(crate) template: Arc<str>,
    pub(crate) sample: Arc<str>,
    pub(crate) pages: Arc<[usize]>,
    pub(crate) coverage: f64,
    pub(crate) parity: documents_impl::FurnitureParity,
    pub(crate) evidence: documents_impl::FurnitureEvidence,
}

impl From<documents_impl::FurniturePattern> for SharedFurniturePattern {
    fn from(pattern: documents_impl::FurniturePattern) -> Self {
        Self {
            band: pattern.band,
            slot: pattern.slot,
            fingerprint: pattern.fingerprint,
            template: Arc::from(pattern.template),
            sample: Arc::from(pattern.sample),
            pages: pattern.pages.into(),
            coverage: pattern.coverage,
            parity: pattern.parity,
            evidence: pattern.evidence,
        }
    }
}

/// One matched physical line: [`documents_impl::FurnitureLine`] itself held as
/// an independently shared leaf (the core line is `Copy` and needs no separate
/// mirroring).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SharedFurnitureLine {
    pub(crate) line: documents_impl::FurnitureLine,
}

/// The page-furniture payload: [`documents_impl::FurnitureReport`] with its
/// patterns and lines shared element-wise and its retained expected line text
/// stored as one `Arc<str>` leaf per line, so retaining one leaf never retains
/// the report or its siblings.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedPageFurniture {
    pub(crate) page_count: usize,
    pub(crate) non_empty_page_count: usize,
    pub(crate) patterns: Arc<[Arc<SharedFurniturePattern>]>,
    pub(crate) lines: Arc<[Arc<SharedFurnitureLine>]>,
    pub(crate) expected_lines: Arc<[Arc<str>]>,
    pub(crate) terminators: Arc<[documents_impl::FurnitureLineTerminator]>,
}

impl From<documents_impl::FurnitureReport> for SharedPageFurniture {
    fn from(report: documents_impl::FurnitureReport) -> Self {
        let page_count = report.page_count();
        let non_empty_page_count = report.non_empty_page_count();
        let line_expectations = report.line_expectations();
        let line_count = line_expectations.len();
        let mut lines = Vec::with_capacity(line_count);
        let mut expected_lines = Vec::with_capacity(line_count);
        let mut terminators = Vec::with_capacity(line_count);
        for (line, expected) in line_expectations {
            lines.push(Arc::new(SharedFurnitureLine { line }));
            expected_lines.push(Arc::<str>::from(expected.content));
            terminators.push(expected.terminator);
        }
        let patterns = shared_leaves(
            report
                .into_patterns()
                .into_iter()
                .map(SharedFurniturePattern::from),
        );
        Self {
            page_count,
            non_empty_page_count,
            patterns,
            lines: lines.into(),
            expected_lines: expected_lines.into(),
            terminators: terminators.into(),
        }
    }
}

impl SharedPageFurniture {
    pub(crate) fn strip(
        &self,
        pages: &[&str],
        band: documents_impl::FurnitureStripBand,
    ) -> Result<documents_impl::FurnitureStripResult, documents_impl::FurnitureError> {
        debug_assert_eq!(self.lines.len(), self.expected_lines.len());
        debug_assert_eq!(self.lines.len(), self.terminators.len());
        documents_impl::strip_with_expected(
            self.page_count,
            self.lines.iter().map(|line| line.line).zip(
                self.expected_lines.iter().zip(self.terminators.iter()).map(
                    |(content, &terminator)| documents_impl::FurnitureLineExpectation {
                        content: content.as_ref(),
                        terminator,
                    },
                ),
            ),
            pages,
            band,
        )
    }
}

/// One AcroForm field value with its owned strings shared.
#[derive(Debug, PartialEq)]
pub(crate) enum SharedFormFieldValue {
    None,
    Text(Arc<str>),
    Bool(bool),
    List(Arc<[Arc<str>]>),
}

/// One AcroForm terminal field: [`pdf_impl::PdfFormField`] with its strings,
/// option pairs, and widgets shared element-wise. Retaining one
/// `PdfFormWidget` never retains its parent field or sibling widgets.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedFormField {
    pub(crate) name: Option<Arc<str>>,
    pub(crate) field_type: pdf_impl::FormFieldType,
    pub(crate) value: SharedFormFieldValue,
    pub(crate) tooltip: Option<Arc<str>>,
    pub(crate) options: Arc<[(Arc<str>, Arc<str>)]>,
    pub(crate) flags: u32,
    pub(crate) widgets: Arc<[Arc<pdf_impl::PdfFormWidget>]>,
}

impl SharedFormField {
    pub(crate) fn read_only(&self) -> bool {
        self.flags & 1 != 0
    }

    pub(crate) fn required(&self) -> bool {
        self.flags & 2 != 0
    }

    pub(crate) fn page_index(&self) -> Option<usize> {
        self.widgets.first().and_then(|widget| widget.page_index)
    }

    pub(crate) fn bbox(&self) -> Option<(f32, f32, f32, f32)> {
        self.widgets.first().and_then(|widget| widget.bbox)
    }
}

impl From<pdf_impl::PdfFormField> for SharedFormField {
    fn from(field: pdf_impl::PdfFormField) -> Self {
        let value = match field.value {
            pdf_impl::FormFieldValue::None => SharedFormFieldValue::None,
            pdf_impl::FormFieldValue::Text(text) => {
                SharedFormFieldValue::Text(Arc::<str>::from(text))
            }
            pdf_impl::FormFieldValue::Bool(flag) => SharedFormFieldValue::Bool(flag),
            pdf_impl::FormFieldValue::List(values) => {
                SharedFormFieldValue::List(shared_strs(values))
            }
            _ => SharedFormFieldValue::None,
        };
        Self {
            name: field.name.map(Arc::<str>::from),
            field_type: field.field_type,
            value,
            tooltip: field.tooltip.map(Arc::<str>::from),
            options: field
                .options
                .into_iter()
                .map(|(export, display)| (Arc::<str>::from(export), Arc::<str>::from(display)))
                .collect(),
            flags: field.flags,
            widgets: shared_leaves(field.widgets),
        }
    }
}
/// The `document_structure` payload, one-of by construction like
/// [`documents_impl::StructurePayload`], with every variant a handle clone.
#[derive(Debug, PartialEq)]
pub(crate) enum SharedStructurePayload {
    Docx(Arc<SharedDocxStructure>),
    Xlsx(Arc<SharedXlsxStructure>),
    Pptx(Arc<SharedPptxStructure>),
    Odt(Arc<SharedOdtStructure>),
    Ods(Arc<SharedOdsStructure>),
    Odp(Arc<SharedOdpStructure>),
    Html(Arc<SharedHtmlStructure>),
    Msg(Arc<SharedMsgStructure>),
    Vtt(Arc<SharedVttStructure>),
    /// The core enum is `#[non_exhaustive]`, so a payload variant this
    /// binding does not project is representable; the `payload` getter
    /// refuses it loudly rather than inventing a shape for it.
    Unsupported,
}

impl From<documents_impl::StructurePayload> for SharedStructurePayload {
    fn from(payload: documents_impl::StructurePayload) -> Self {
        match payload {
            documents_impl::StructurePayload::Docx(docx) => {
                Self::Docx(Arc::new(SharedDocxStructure::from(docx)))
            }
            documents_impl::StructurePayload::Xlsx(xlsx) => {
                Self::Xlsx(Arc::new(SharedXlsxStructure::from(xlsx)))
            }
            documents_impl::StructurePayload::Pptx(pptx) => {
                Self::Pptx(Arc::new(SharedPptxStructure::from(pptx)))
            }
            documents_impl::StructurePayload::Odt(odt) => {
                Self::Odt(Arc::new(SharedOdtStructure::from(odt)))
            }
            documents_impl::StructurePayload::Ods(ods) => {
                Self::Ods(Arc::new(SharedOdsStructure::from(ods)))
            }
            documents_impl::StructurePayload::Odp(odp) => {
                Self::Odp(Arc::new(SharedOdpStructure::from(odp)))
            }
            documents_impl::StructurePayload::Html(html) => {
                Self::Html(Arc::new(SharedHtmlStructure::from(html)))
            }
            documents_impl::StructurePayload::Msg(message) => Self::Msg(Arc::new(
                SharedMsgStructure::from(Arc::unwrap_or_clone(message)),
            )),
            documents_impl::StructurePayload::Vtt(vtt) => {
                Self::Vtt(Arc::new(SharedVttStructure::from(vtt)))
            }
            _ => Self::Unsupported,
        }
    }
}

/// One `document_images` placement: [`documents_impl::DocumentImage`] with its
/// metadata strings shared and its bytes the core's own `Arc<[u8]>` handle, so
/// duplicate placements of one source share a single payload allocation while
/// every leaf stays independently droppable.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedDocumentImage {
    pub(crate) index: usize,
    pub(crate) media_type: Arc<str>,
    pub(crate) format: Option<&'static str>,
    pub(crate) width_px: Option<u32>,
    pub(crate) height_px: Option<u32>,
    pub(crate) dpi: Option<u32>,
    pub(crate) size_bytes: usize,
    pub(crate) sha256: Arc<str>,
    pub(crate) source_path: Option<Arc<str>>,
    pub(crate) location: Option<Arc<str>>,
    pub(crate) section: usize,
    pub(crate) section_label: Option<Arc<str>>,
    pub(crate) heading: Option<Arc<str>>,
    pub(crate) alt_text: Option<Arc<str>>,
    pub(crate) caption: Option<Arc<str>>,
    pub(crate) data: Option<Arc<[u8]>>,
}

impl From<documents_impl::DocumentImage> for SharedDocumentImage {
    fn from(image: documents_impl::DocumentImage) -> Self {
        Self {
            index: image.index,
            media_type: Arc::from(image.media_type),
            format: image.format,
            width_px: image.width_px,
            height_px: image.height_px,
            dpi: image.dpi,
            size_bytes: image.size_bytes,
            sha256: Arc::from(image.sha256),
            source_path: image.source_path.map(Arc::<str>::from),
            location: image.location.map(Arc::<str>::from),
            section: image.section,
            section_label: image.section_label.map(Arc::<str>::from),
            heading: image.heading.map(Arc::<str>::from),
            alt_text: image.alt_text.map(Arc::<str>::from),
            caption: image.caption.map(Arc::<str>::from),
            data: image.data,
        }
    }
}

/// The `document_images` report: [`documents_impl::DocumentImagesResult`] with
/// its placements and diagnostics shared element-wise.
#[derive(Debug, PartialEq)]
pub(crate) struct SharedDocumentImagesResult {
    pub(crate) format: &'static str,
    pub(crate) images: Arc<[Arc<SharedDocumentImage>]>,
    pub(crate) entries_truncated: bool,
    pub(crate) bytes_truncated: bool,
    pub(crate) text_truncated: bool,
    pub(crate) skipped_oversized: usize,
    pub(crate) unreadable_parts: Arc<[Arc<str>]>,
}

impl From<documents_impl::DocumentImagesResult> for SharedDocumentImagesResult {
    fn from(result: documents_impl::DocumentImagesResult) -> Self {
        Self {
            format: result.format,
            images: shared_leaves(result.images.into_iter().map(SharedDocumentImage::from)),
            entries_truncated: result.entries_truncated,
            bytes_truncated: result.bytes_truncated,
            text_truncated: result.text_truncated,
            skipped_oversized: result.skipped_oversized,
            unreadable_parts: shared_strs(result.unreadable_parts),
        }
    }
}

// Standalone `tors-documents` unit tests must remain GIL-free: this crate
// builds with `pyo3/extension-module` and does not link `libpython`.
#[cfg(test)]
mod tests {
    use std::sync::Weak;

    use super::*;
    use crate::{
        DocxStructure, HtmlStructure, MsgStructure, OdpStructure, OdsStructure, OdtStructure,
        PageImagesData, PptxStructure, VttStructure, XlsxStructure,
    };

    fn assert_dropped<T: ?Sized>(name: &str, weak: &Weak<T>) {
        assert!(weak.upgrade().is_none(), "{name} is still retained");
    }

    fn image_entry(pixel: u8) -> pdf_impl::PageImageEntry {
        pdf_impl::PageImageEntry {
            bbox: None,
            width_px: 1,
            height_px: 1,
            rotation_degrees: 0.0,
            paint_order: 0,
            color_space: "DeviceGray".to_string(),
            color_space_declared: true,
            indexed_base: None,
            bits_per_component: 8,
            byte_size_compressed: 1,
            filters: Vec::new(),
            is_inline: false,
            data: pdf_impl::ImageBytes::Raw {
                pixels: vec![pixel],
                width_px: 1,
                height_px: 1,
                components: 1,
                bits_per_component: 8,
                pixel_format: pdf_impl::PixelFormat::Grayscale,
                samples_are_raw: true,
                decode_folded_in: false,
                icc: false,
                ccitt: None,
            },
        }
    }

    #[test]
    fn image_getters_release_page_entry_and_siblings() {
        let shared = Arc::new(SharedPageImages::from(pdf_impl::PageImagesData {
            page_index: 0,
            format: "pdf".to_string(),
            geometry: None,
            images: vec![image_entry(7), image_entry(9)],
        }));
        let parent = Arc::downgrade(&shared);
        let sibling = Arc::downgrade(&shared.images[1]);
        let page = PageImagesData { inner: shared };
        let entry = page.images().remove(0);
        let entry_weak = Arc::downgrade(&entry.inner);
        let bytes = entry.data();

        drop(page);

        assert_dropped("the image page", &parent);
        assert_dropped("the sibling image", &sibling);
        assert_eq!(entry.width_px(), 1);
        drop(entry);
        assert_dropped("the image entry", &entry_weak);
        assert!(matches!(
            &*bytes.inner,
            pdf_impl::ImageBytes::Raw { pixels, .. } if pixels == &[7]
        ));
    }

    fn form_pdf() -> Vec<u8> {
        let objects: [&[u8]; 7] = [
            b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Fields [5 0 R] >>",
            b"<< /T (f) /FT /Tx /V (secret) /Kids [6 0 R 7 0 R] >>",
            b"<< /Rect [0 0 10 10] /P 3 0 R >>",
            b"<< /Rect [0 0 20 20] /P 3 0 R >>",
        ];
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n");
        let mut offsets = vec![0usize];
        for (number, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", number + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref_at = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for offset in &offsets[1..] {
            out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    #[test]
    fn form_widget_getter_releases_parent_field_and_sibling_widgets() {
        let mut fields = pdf_impl::form_fields(form_pdf(), None).expect("fixture parses");
        let shared = Arc::new(SharedFormField::from(fields.remove(0)));
        let parent = Arc::downgrade(&shared);
        let first_widget = Arc::downgrade(&shared.widgets[0]);
        let sibling_widget = Arc::downgrade(&shared.widgets[1]);
        let field = crate::PdfFormField { inner: shared };
        assert_eq!(field.name(), Some("f"));
        assert_eq!(field.field_type(), "text");
        let widget = field.widgets().remove(0);

        drop(field);

        assert_dropped("the parent form field", &parent);
        assert_dropped("the sibling form widget", &sibling_widget);
        assert_eq!(widget.page_index(), Some(0));
        assert_eq!(widget.bbox(), Some((0.0, 0.0, 10.0, 10.0)));
        drop(widget);
        assert_dropped("the retained form widget", &first_widget);
    }

    #[test]
    fn xlsx_cell_getter_releases_sheet_and_sibling_cells() {
        let mut kept = documents_impl::XlsxCell::default();
        kept.reference = "A1".to_string();
        kept.formula = Some("=1".to_string());
        let mut sibling = documents_impl::XlsxCell::default();
        sibling.reference = "A2".to_string();
        let mut sheet = documents_impl::XlsxSheet::default();
        sheet.cells = vec![kept, sibling];
        let mut workbook = documents_impl::XlsxStructure::default();
        workbook.sheets = vec![sheet];
        let shared = Arc::new(SharedXlsxStructure::from(workbook));
        let parent = Arc::downgrade(&shared);
        let sheet_weak = Arc::downgrade(&shared.sheets[0]);
        let sibling_weak = Arc::downgrade(&shared.sheets[0].cells[1]);
        let workbook = XlsxStructure { inner: shared };
        let sheet = workbook.sheets().remove(0);
        let cell = sheet.cells().remove(0);

        drop(sheet);
        drop(workbook);

        assert_dropped("the workbook", &parent);
        assert_dropped("the worksheet", &sheet_weak);
        assert_dropped("the sibling cell", &sibling_weak);
        assert_eq!(cell.cell_reference(), "A1");
        assert_eq!(cell.formula(), Some("=1"));
    }

    fn docx_link(text: &str) -> documents_impl::DocxLink {
        let mut link = documents_impl::DocxLink::default();
        link.text = text.to_string();
        link.href = Some("https://example.com".to_string());
        link
    }

    fn docx_image(relationship_id: &str) -> documents_impl::DocxImage {
        let mut image = documents_impl::DocxImage::default();
        image.relationship_id = relationship_id.to_string();
        image
    }

    #[test]
    fn docx_leaf_getters_release_blocks_tables_and_siblings() {
        let mut kept_cell = documents_impl::DocxCell::default();
        kept_cell.text = "kept cell".to_string();
        let mut sibling_cell = documents_impl::DocxCell::default();
        sibling_cell.text = "sibling cell".to_string();
        let mut table = documents_impl::DocxTable::default();
        table.cells = vec![kept_cell, sibling_cell];
        let mut table_block = documents_impl::DocxBlock::default();
        table_block.table = Some(table);
        let mut paragraph = documents_impl::DocxBlock::default();
        paragraph.links = vec![docx_link("kept link"), docx_link("sibling link")];
        paragraph.images = vec![docx_image("rId1"), docx_image("rId2")];
        let mut document = documents_impl::DocxStructure::default();
        document.blocks = vec![table_block, paragraph];
        let shared = Arc::new(SharedDocxStructure::from(document));
        let parent = Arc::downgrade(&shared);
        let table_block_weak = Arc::downgrade(&shared.blocks[0]);
        let paragraph_weak = Arc::downgrade(&shared.blocks[1]);
        let (table_weak, sibling_cell) = {
            let table = shared.blocks[0]
                .table
                .as_ref()
                .expect("the fixture has a table");
            (Arc::downgrade(table), Arc::downgrade(&table.cells[1]))
        };
        let sibling_link = Arc::downgrade(&shared.blocks[1].links[1]);
        let sibling_image = Arc::downgrade(&shared.blocks[1].images[1]);
        let document = DocxStructure { inner: shared };
        let blocks = document.blocks();
        let table = blocks[0].table().expect("the first block is a table");
        let cell = table.cells().remove(0);
        let link = blocks[1].links().remove(0);
        let image = blocks[1].images().remove(0);

        drop(table);
        drop(blocks);
        drop(document);

        assert_dropped("the DOCX document", &parent);
        assert_dropped("the table block", &table_block_weak);
        assert_dropped("the paragraph block", &paragraph_weak);
        assert_dropped("the table", &table_weak);
        assert_dropped("the sibling DOCX cell", &sibling_cell);
        assert_dropped("the sibling DOCX link", &sibling_link);
        assert_dropped("the sibling DOCX image", &sibling_image);
        assert_eq!(cell.text(), "kept cell");
        assert_eq!(link.text(), "kept link");
        assert_eq!(image.relationship_id(), "rId1");
    }

    #[test]
    fn pptx_leaf_getters_release_slides_shapes_and_siblings() {
        let mut kept_cell = documents_impl::PptxCell::default();
        kept_cell.text = "kept cell".to_string();
        let mut sibling_cell = documents_impl::PptxCell::default();
        sibling_cell.text = "sibling cell".to_string();
        let mut table = documents_impl::PptxTable::default();
        table.rows = 1;
        table.cols = 2;
        table.cells = vec![kept_cell, sibling_cell];
        let mut table_shape = documents_impl::PptxShape::default();
        table_shape.kind = "table";
        table_shape.table = Some(table);
        let mut paragraph = documents_impl::PptxParagraph::default();
        paragraph.text = "kept paragraph".to_string();
        let mut sibling_paragraph = documents_impl::PptxParagraph::default();
        sibling_paragraph.text = "sibling paragraph".to_string();
        let mut text_shape = documents_impl::PptxShape::default();
        text_shape.kind = "shape";
        text_shape.paragraphs = vec![paragraph, sibling_paragraph];
        let mut first = documents_impl::PptxSlide::default();
        first.shapes = vec![table_shape, text_shape];
        let mut second = documents_impl::PptxSlide::default();
        second.index = 1;
        let mut deck = documents_impl::PptxStructure::default();
        deck.slides = vec![first, second];
        let shared = Arc::new(SharedPptxStructure::from(deck));
        let parent = Arc::downgrade(&shared);
        let first_slide = Arc::downgrade(&shared.slides[0]);
        let second_slide = Arc::downgrade(&shared.slides[1]);
        let (table_shape_weak, table_weak, sibling_cell) = {
            let shape = &shared.slides[0].shapes[0];
            let table = shape.table.as_ref().expect("the fixture has a table");
            (
                Arc::downgrade(shape),
                Arc::downgrade(table),
                Arc::downgrade(&table.cells[1]),
            )
        };
        let (text_shape_weak, sibling_paragraph) = {
            let shape = &shared.slides[0].shapes[1];
            (Arc::downgrade(shape), Arc::downgrade(&shape.paragraphs[1]))
        };
        let deck = PptxStructure { inner: shared };
        let slides = deck.slides();
        let table = slides[0].shapes()[0]
            .table()
            .expect("the first shape is a table");
        let cell = table.cells().remove(0);
        let paragraph = slides[0].shapes()[1].paragraphs().remove(0);

        drop(table);
        drop(slides);
        drop(deck);

        assert_dropped("the PPTX deck", &parent);
        assert_dropped("the first slide", &first_slide);
        assert_dropped("the second slide", &second_slide);
        assert_dropped("the table shape", &table_shape_weak);
        assert_dropped("the text shape", &text_shape_weak);
        assert_dropped("the table", &table_weak);
        assert_dropped("the sibling cell", &sibling_cell);
        assert_dropped("the sibling paragraph", &sibling_paragraph);
        assert_eq!(cell.text(), "kept cell");
        assert_eq!(paragraph.text(), "kept paragraph");
    }

    #[test]
    fn pptx_nested_link_getters_share_link_leaves() {
        let mut paragraph = documents_impl::PptxParagraph::default();
        paragraph.links = vec![documents_impl::PptxLink::default()];
        let mut text_shape = documents_impl::PptxShape::default();
        text_shape.kind = "shape";
        text_shape.paragraphs = vec![paragraph];

        let mut cell = documents_impl::PptxCell::default();
        cell.links = vec![documents_impl::PptxLink::default()];
        let mut table = documents_impl::PptxTable::default();
        table.rows = 1;
        table.cols = 1;
        table.cells = vec![cell];
        let mut table_shape = documents_impl::PptxShape::default();
        table_shape.kind = "table";
        table_shape.table = Some(table);

        let mut slide = documents_impl::PptxSlide::default();
        slide.shapes = vec![text_shape, table_shape];
        let mut deck = documents_impl::PptxStructure::default();
        deck.slides = vec![slide];
        let deck = PptxStructure {
            inner: Arc::new(SharedPptxStructure::from(deck)),
        };
        let slides = deck.slides();
        let shapes = slides[0].shapes();

        let paragraph = shapes[0].paragraphs().remove(0);
        let first = paragraph.links();
        let second = paragraph.links();
        assert!(
            Arc::ptr_eq(&first[0].inner, &second[0].inner),
            "a paragraph link getter copied the link instead of cloning its Arc"
        );

        let cell = shapes[1]
            .table()
            .expect("the table shape")
            .cells()
            .remove(0);
        let first = cell.links();
        let second = cell.links();
        assert!(
            Arc::ptr_eq(&first[0].inner, &second[0].inner),
            "a cell link getter copied the link instead of cloning its Arc"
        );
    }

    #[test]
    fn pptx_views_project_every_field_for_equality() {
        let mut cell = documents_impl::PptxCell::default();
        cell.text = "a".to_string();
        cell.row_span = 1;
        cell.col_span = 1;
        cell.links = vec![documents_impl::PptxLink::default()];
        assert_field_mutations_break_equality::<_, SharedPptxCell>(
            "PptxCell",
            cell.clone(),
            vec![
                ("row", |c| c.row = 1),
                ("col", |c| c.col = 1),
                ("text", |c| c.text = "b".to_string()),
                ("row_span", |c| c.row_span = 2),
                ("col_span", |c| c.col_span = 2),
                ("h_merge", |c| c.h_merge = true),
                ("v_merge", |c| c.v_merge = true),
                ("links", |c| c.links.clear()),
            ],
        );
        let mut table = documents_impl::PptxTable::default();
        table.rows = 1;
        table.cols = 1;
        table.cells = vec![cell];
        assert_field_mutations_break_equality::<_, SharedPptxTable>(
            "PptxTable",
            table.clone(),
            vec![
                ("rows", |t| t.rows = 2),
                ("cols", |t| t.cols = 2),
                ("first_row_header", |t| t.first_row_header = true),
                ("last_row_header", |t| t.last_row_header = true),
                ("cells", |t| t.cells.clear()),
            ],
        );

        let mut paragraph = documents_impl::PptxParagraph::default();
        paragraph.text = "Title".to_string();
        paragraph.list_format = Some("char");
        paragraph.start_number = Some(1);
        paragraph.marker = Some("•".to_string());
        paragraph.links = vec![documents_impl::PptxLink::default()];
        assert_field_mutations_break_equality::<_, SharedPptxParagraph>(
            "PptxParagraph",
            paragraph.clone(),
            vec![
                ("kind", |p| p.kind = "list_item"),
                ("level", |p| p.level = 1),
                ("text", |p| p.text = "Other".to_string()),
                ("list_format", |p| p.list_format = None),
                ("start_number", |p| p.start_number = None),
                ("marker", |p| p.marker = None),
                ("links", |p| p.links.clear()),
            ],
        );
        let mut shape = documents_impl::PptxShape::default();
        shape.index = 0;
        shape.parent = Some(0);
        shape.id = 2;
        shape.kind = "shape";
        shape.name = Some("Title 1".to_string());
        shape.paragraphs = vec![paragraph];
        shape.alt_text = Some("alt".to_string());
        shape.placeholder = Some("title".to_string());
        shape.placeholder_index = Some(1);
        shape.table = Some(table);
        shape.image = Some(documents_impl::PptxImage::default());
        shape.link = Some(documents_impl::PptxLink::default());
        assert_field_mutations_break_equality::<_, SharedPptxShape>(
            "PptxShape",
            shape.clone(),
            vec![
                ("index", |s| s.index = 1),
                ("parent", |s| s.parent = None),
                ("id", |s| s.id = 3),
                ("kind", |s| s.kind = "picture"),
                ("name", |s| s.name = None),
                ("paragraphs", |s| s.paragraphs.clear()),
                ("alt_text", |s| s.alt_text = None),
                ("placeholder", |s| s.placeholder = None),
                ("placeholder_index", |s| s.placeholder_index = None),
                ("table", |s| s.table = None),
                ("image", |s| s.image = None),
                ("link", |s| s.link = None),
            ],
        );

        let mut slide = documents_impl::PptxSlide::default();
        slide.index = 0;
        slide.name = Some("Slide 1".to_string());
        slide.hidden = false;
        slide.shapes = vec![shape];
        slide.notes = vec![documents_impl::PptxParagraph::default()];
        slide.comments = vec![documents_impl::PptxComment::default()];
        slide.damage = Some("truncated".to_string());
        assert_field_mutations_break_equality::<_, SharedPptxSlide>(
            "PptxSlide",
            slide.clone(),
            vec![
                ("index", |s| s.index = 1),
                ("name", |s| s.name = None),
                ("hidden", |s| s.hidden = true),
                ("shapes", |s| s.shapes.clear()),
                ("notes", |s| s.notes.clear()),
                ("comments", |s| s.comments.clear()),
                ("damage", |s| s.damage = None),
            ],
        );

        let mut deck = documents_impl::PptxStructure::default();
        deck.slides = vec![slide];
        deck.has_macros = false;
        deck.unreadable_parts = vec!["ppt/slides/slide9.xml: unreadable".to_string()];
        deck.entries_truncated = false;
        deck.text_truncated = false;
        assert_field_mutations_break_equality::<_, SharedPptxStructure>(
            "PptxStructure",
            deck,
            vec![
                ("slides", |s| s.slides.clear()),
                ("has_macros", |s| s.has_macros = true),
                ("unreadable_parts", |s| s.unreadable_parts.clear()),
                ("entries_truncated", |s| s.entries_truncated = true),
                ("text_truncated", |s| s.text_truncated = true),
            ],
        );
    }

    fn html_annotation(url: &str) -> documents_impl::HtmlAnnotation {
        let mut annotation = documents_impl::HtmlAnnotation::default();
        annotation.url = Some(url.to_string());
        annotation
    }

    #[test]
    fn html_leaf_getters_release_nodes_grids_and_siblings() {
        let mut kept_cell = documents_impl::HtmlGridCell::default();
        kept_cell.content = "kept cell".to_string();
        let mut sibling_cell = documents_impl::HtmlGridCell::default();
        sibling_cell.content = "sibling cell".to_string();
        let mut grid = documents_impl::HtmlGrid::default();
        grid.cells = vec![kept_cell, sibling_cell];
        let mut table = documents_impl::HtmlNode::default();
        table.grid = Some(grid);
        let mut paragraph = documents_impl::HtmlNode::default();
        paragraph.annotations = vec![
            html_annotation("https://example.com/kept"),
            html_annotation("https://example.com/sibling"),
        ];
        let mut document = documents_impl::HtmlStructure::default();
        document.nodes = vec![table, paragraph];
        let shared = Arc::new(SharedHtmlStructure::from(document));
        let parent = Arc::downgrade(&shared);
        let table_weak = Arc::downgrade(&shared.nodes[0]);
        let paragraph_weak = Arc::downgrade(&shared.nodes[1]);
        let (grid_weak, sibling_cell) = {
            let grid = shared.nodes[0]
                .grid
                .as_ref()
                .expect("the fixture has a grid");
            (Arc::downgrade(grid), Arc::downgrade(&grid.cells[1]))
        };
        let sibling_annotation = Arc::downgrade(&shared.nodes[1].annotations[1]);
        let document = HtmlStructure { inner: shared };
        let nodes = document.nodes();
        let grid = nodes[0].grid().expect("the first node is a table");
        let cell = grid.cells().remove(0);
        let annotation = nodes[1].annotations().remove(0);

        drop(grid);
        drop(nodes);
        drop(document);

        assert_dropped("the HTML document", &parent);
        assert_dropped("the table node", &table_weak);
        assert_dropped("the paragraph node", &paragraph_weak);
        assert_dropped("the HTML grid", &grid_weak);
        assert_dropped("the sibling HTML cell", &sibling_cell);
        assert_dropped("the sibling HTML annotation", &sibling_annotation);
        assert_eq!(cell.content(), "kept cell");
        assert_eq!(annotation.url(), Some("https://example.com/kept"));
    }

    type FieldMutation<Core> = (&'static str, fn(&mut Core));

    fn assert_field_mutations_break_equality<Core, View>(
        label: &str,
        base: Core,
        mutations: Vec<FieldMutation<Core>>,
    ) where
        Core: Clone,
        View: From<Core> + PartialEq + std::fmt::Debug,
    {
        let baseline = View::from(base.clone());
        assert_eq!(
            baseline,
            View::from(base.clone()),
            "{label}: identical cores must build value-equal views"
        );
        for (field, mutate) in mutations {
            let mut changed = base.clone();
            mutate(&mut changed);
            assert_ne!(
                baseline,
                View::from(changed),
                "{label}.{field} was not projected into shared-view equality"
            );
        }
    }

    #[test]
    fn docx_views_project_every_field_for_equality() {
        let mut cell = documents_impl::DocxCell::default();
        cell.text = "a".to_string();
        let mut table = documents_impl::DocxTable::default();
        table.rows = 1;
        table.cols = 1;
        table.col_widths_twips = vec![2400];
        table.cells = vec![cell];
        table.caption = Some("cap".to_string());
        assert_field_mutations_break_equality::<_, SharedDocxTable>(
            "DocxTable",
            table.clone(),
            vec![
                ("rows", |t| t.rows = 2),
                ("cols", |t| t.cols = 2),
                ("col_widths_twips", |t| t.col_widths_twips.push(1200)),
                ("cells", |t| t.cells.clear()),
                ("caption", |t| t.caption = Some("other".to_string())),
            ],
        );

        let mut block = documents_impl::DocxBlock::default();
        block.index = 0;
        block.section = 0;
        block.kind = "heading";
        block.text = "Title".to_string();
        block.level = Some(1);
        block.outline_level = Some(0);
        block.style_id = Some("Heading1".to_string());
        block.num_id = Some(1);
        block.ilvl = Some(0);
        block.list_format = Some("decimal".to_string());
        block.start_number = Some(1);
        block.table = Some(table);
        block.links = vec![docx_link("link")];
        block.images = vec![docx_image("rId1")];
        assert_field_mutations_break_equality::<_, SharedDocxBlock>(
            "DocxBlock",
            block.clone(),
            vec![
                ("index", |b| b.index = 1),
                ("section", |b| b.section = 1),
                ("kind", |b| b.kind = "paragraph"),
                ("text", |b| b.text = "Other".to_string()),
                ("level", |b| b.level = Some(2)),
                ("outline_level", |b| b.outline_level = Some(1)),
                ("style_id", |b| b.style_id = None),
                ("num_id", |b| b.num_id = Some(2)),
                ("ilvl", |b| b.ilvl = Some(1)),
                ("list_format", |b| {
                    b.list_format = Some("bullet".to_string())
                }),
                ("start_number", |b| b.start_number = Some(2)),
                ("table", |b| b.table = None),
                ("links", |b| b.links.clear()),
                ("images", |b| b.images.clear()),
            ],
        );

        let mut structure = documents_impl::DocxStructure::default();
        structure.blocks = vec![block];
        structure.sections = 1;
        structure.section_breaks = vec![1];
        structure.footnotes = 1;
        structure.endnotes = 1;
        structure.comments = 1;
        structure.unreadable_parts = vec!["word/header1.xml".to_string()];
        structure.entries_truncated = false;
        structure.text_truncated = false;
        structure.has_macros = false;
        assert_field_mutations_break_equality::<_, SharedDocxStructure>(
            "DocxStructure",
            structure,
            vec![
                ("blocks", |s| s.blocks.clear()),
                ("sections", |s| s.sections = 2),
                ("section_breaks", |s| s.section_breaks.push(2)),
                ("footnotes", |s| s.footnotes = 2),
                ("endnotes", |s| s.endnotes = 2),
                ("comments", |s| s.comments = 2),
                ("unreadable_parts", |s| s.unreadable_parts.clear()),
                ("entries_truncated", |s| s.entries_truncated = true),
                ("text_truncated", |s| s.text_truncated = true),
                ("has_macros", |s| s.has_macros = true),
            ],
        );
    }

    #[test]
    fn xlsx_views_project_every_field_for_equality() {
        let mut cell = documents_impl::XlsxCell::default();
        cell.reference = "A1".to_string();
        let mut hyperlink = documents_impl::XlsxHyperlink::default();
        hyperlink.cell_ref = "A1".to_string();
        let mut comment = documents_impl::XlsxComment::default();
        comment.cell_ref = "A1".to_string();
        let mut sheet = documents_impl::XlsxSheet::default();
        sheet.name = "Sheet1".to_string();
        sheet.state = "visible";
        sheet.used_range = Some("A1:A1".to_string());
        sheet.declared_dimension = Some("A1:A1".to_string());
        sheet.max_row = Some(0);
        sheet.max_col = Some(0);
        sheet.cells = vec![cell];
        sheet.merged_cells = vec!["A1:B1".to_string()];
        sheet.hyperlinks = vec![hyperlink];
        sheet.comments = vec![comment];
        sheet.formulas_dropped = 1;
        sheet.comments_truncated = false;
        sheet.damage = Some("truncated".to_string());
        assert_field_mutations_break_equality::<_, SharedXlsxSheet>(
            "XlsxSheet",
            sheet.clone(),
            vec![
                ("name", |s| s.name = "Sheet2".to_string()),
                ("state", |s| s.state = "hidden"),
                ("used_range", |s| s.used_range = None),
                ("declared_dimension", |s| s.declared_dimension = None),
                ("max_row", |s| s.max_row = Some(1)),
                ("max_col", |s| s.max_col = Some(1)),
                ("cells", |s| s.cells.clear()),
                ("merged_cells", |s| s.merged_cells.clear()),
                ("hyperlinks", |s| s.hyperlinks.clear()),
                ("comments", |s| s.comments.clear()),
                ("formulas_dropped", |s| s.formulas_dropped = 2),
                ("comments_truncated", |s| s.comments_truncated = true),
                ("damage", |s| s.damage = None),
            ],
        );

        let mut defined = documents_impl::XlsxDefinedName::default();
        defined.name = "Rate".to_string();
        let mut structure = documents_impl::XlsxStructure::default();
        structure.sheets = vec![sheet];
        structure.chartsheets = vec!["Chart1".to_string()];
        structure.defined_names = vec![defined];
        structure.date1904 = false;
        structure.unreadable_sheets = vec!["Broken".to_string()];
        structure.unreadable_parts = vec!["xl/styles.xml".to_string()];
        structure.entries_truncated = false;
        structure.text_truncated = false;
        structure.number_format_omitted = false;
        assert_field_mutations_break_equality::<_, SharedXlsxStructure>(
            "XlsxStructure",
            structure,
            vec![
                ("sheets", |s| s.sheets.clear()),
                ("chartsheets", |s| s.chartsheets.clear()),
                ("defined_names", |s| s.defined_names.clear()),
                ("date1904", |s| s.date1904 = true),
                ("unreadable_sheets", |s| s.unreadable_sheets.clear()),
                ("unreadable_parts", |s| s.unreadable_parts.clear()),
                ("entries_truncated", |s| s.entries_truncated = true),
                ("text_truncated", |s| s.text_truncated = true),
                ("number_format_omitted", |s| s.number_format_omitted = true),
            ],
        );
    }

    #[test]
    fn html_views_project_every_field_for_equality() {
        let mut cell = documents_impl::HtmlGridCell::default();
        cell.content = "x".to_string();
        let mut grid = documents_impl::HtmlGrid::default();
        grid.rows = 1;
        grid.cols = 1;
        grid.cells = vec![cell];
        assert_field_mutations_break_equality::<_, SharedHtmlGrid>(
            "HtmlGrid",
            grid.clone(),
            vec![
                ("rows", |g| g.rows = 2),
                ("cols", |g| g.cols = 2),
                ("cells", |g| g.cells.clear()),
            ],
        );

        let mut attrs = HashMap::new();
        attrs.insert("id".to_string(), "top".to_string());
        let mut node = documents_impl::HtmlNode::default();
        node.id = "n0".to_string();
        node.parent = Some(0);
        node.children = vec![1];
        node.attributes = Some(attrs);
        node.kind = "heading";
        node.text = Some("Hello".to_string());
        node.level = Some(1);
        node.ordered = Some(false);
        node.language = Some("rust".to_string());
        node.label = Some("Section".to_string());
        node.src = Some("img.png".to_string());
        node.alt = Some("alt".to_string());
        node.grid = Some(grid);
        node.annotations = vec![html_annotation("https://example.com")];
        assert_field_mutations_break_equality::<_, SharedHtmlNode>(
            "HtmlNode",
            node.clone(),
            vec![
                ("id", |n| n.id = "n1".to_string()),
                ("parent", |n| n.parent = None),
                ("children", |n| n.children.clear()),
                ("attributes", |n| n.attributes = None),
                ("kind", |n| n.kind = "paragraph"),
                ("text", |n| n.text = None),
                ("level", |n| n.level = Some(2)),
                ("ordered", |n| n.ordered = Some(true)),
                ("language", |n| n.language = None),
                ("label", |n| n.label = None),
                ("src", |n| n.src = None),
                ("alt", |n| n.alt = None),
                ("grid", |n| n.grid = None),
                ("annotations", |n| n.annotations.clear()),
            ],
        );

        let mut structure = documents_impl::HtmlStructure::default();
        structure.nodes = vec![node];
        structure.entries_truncated = false;
        assert_field_mutations_break_equality::<_, SharedHtmlStructure>(
            "HtmlStructure",
            structure,
            vec![
                ("nodes", |s| s.nodes.clear()),
                ("entries_truncated", |s| s.entries_truncated = true),
            ],
        );
    }

    fn msg_person(name: &str, address: &str) -> msg_impl::MsgPerson {
        let mut person = msg_impl::MsgPerson::default();
        person.name = Some(name.to_string());
        person.address = Some(address.to_string());
        person.address_type = Some("SMTP".to_string());
        person
    }

    fn msg_attachment(index: u32, filename: &str) -> msg_impl::MsgAttachment {
        let mut attachment = msg_impl::MsgAttachment::default();
        attachment.index = index;
        attachment.filename = Some(filename.to_string());
        attachment.mime_type = Some("application/pdf".to_string());
        attachment.content_id = Some(format!("cid-{index}"));
        attachment.size_bytes = Some(1024);
        attachment.method = "by_value";
        attachment.is_inline = true;
        attachment
    }

    #[test]
    fn msg_leaf_getters_release_message_and_siblings() {
        let mut message = msg_impl::MsgStructure::default();
        message.sender = Some(msg_person("Alice", "alice@example.com"));
        message.to = vec![
            msg_person("Bob", "bob@example.com"),
            msg_person("Carol", "carol@example.com"),
        ];
        message.cc = vec![msg_person("Dave", "dave@example.com")];
        message.bcc = vec![msg_person("Eve", "eve@example.com")];
        message.attachments = vec![
            msg_attachment(0, "kept.pdf"),
            msg_attachment(1, "sibling.pdf"),
        ];
        message.body_format = "plain";
        let shared = Arc::new(SharedMsgStructure::from(message));
        let parent = Arc::downgrade(&shared);
        let sender_weak = Arc::downgrade(shared.sender.as_ref().expect("the fixture has a sender"));
        let sibling_to = Arc::downgrade(&shared.to[1]);
        let sibling_cc = Arc::downgrade(&shared.cc[0]);
        let sibling_bcc = Arc::downgrade(&shared.bcc[0]);
        let sibling_attachment = Arc::downgrade(&shared.attachments[1]);

        let view = MsgStructure { inner: shared };
        let kept_person = view.to().remove(0);
        let kept_attachment = view.attachments().remove(0);

        drop(view);

        assert_dropped("the MSG message", &parent);
        assert_dropped("the MSG sender", &sender_weak);
        assert_dropped("the sibling To recipient", &sibling_to);
        assert_dropped("the sibling Cc recipient", &sibling_cc);
        assert_dropped("the sibling Bcc recipient", &sibling_bcc);
        assert_dropped("the sibling attachment", &sibling_attachment);
        assert_eq!(kept_person.name(), Some("Bob"));
        assert_eq!(kept_person.address(), Some("bob@example.com"));
        assert_eq!(kept_attachment.filename(), Some("kept.pdf"));
    }

    #[test]
    fn msg_views_project_every_field_for_equality() {
        let mut message = msg_impl::MsgStructure::default();
        message.sender = Some(msg_person("Alice", "alice@example.com"));
        message.to = vec![msg_person("Bob", "bob@example.com")];
        message.cc = vec![msg_person("Carol", "carol@example.com")];
        message.bcc = vec![msg_person("Dave", "dave@example.com")];
        message.subject = Some("Quarterly report".to_string());
        message.message_class = Some("IPM.Note".to_string());
        message.sent_at = Some("2026-12-07T16:26:35Z".to_string());
        message.received_at = Some("2026-12-07T16:26:40Z".to_string());
        message.message_id = Some("<msg-1@example.com>".to_string());
        message.in_reply_to = Some("<msg-0@example.com>".to_string());
        message.body_format = "html";
        message.body_text = Some("Plain text".to_string());
        message.body_html = Some("<p>HTML</p>".to_string());
        message.has_rtf = false;
        message.attachments = vec![msg_attachment(0, "report.pdf")];
        message.unreadable_parts = vec!["recipient 1 has no usable recipient type".to_string()];
        message.entries_truncated = false;
        assert_field_mutations_break_equality::<_, SharedMsgStructure>(
            "MsgStructure",
            message,
            vec![
                ("sender", |m| m.sender = None),
                ("to", |m| m.to.clear()),
                ("cc", |m| m.cc.clear()),
                ("bcc", |m| m.bcc.clear()),
                ("subject", |m| m.subject = Some("Other".to_string())),
                ("message_class", |m| m.message_class = None),
                ("sent_at", |m| m.sent_at = None),
                ("received_at", |m| m.received_at = None),
                ("message_id", |m| m.message_id = None),
                ("in_reply_to", |m| m.in_reply_to = None),
                ("body_format", |m| m.body_format = "plain"),
                ("body_text", |m| m.body_text = None),
                ("body_html", |m| m.body_html = None),
                ("has_rtf", |m| m.has_rtf = true),
                ("attachments", |m| m.attachments.clear()),
                ("unreadable_parts", |m| m.unreadable_parts.clear()),
                ("entries_truncated", |m| m.entries_truncated = true),
            ],
        );
    }

    #[test]
    fn page_image_views_project_every_field_for_equality() {
        let mut entry = image_entry(7);
        entry.bbox = Some((1.0, 2.0, 3.0, 4.0));
        entry.width_px = 10;
        entry.height_px = 20;
        entry.rotation_degrees = 90.0;
        entry.paint_order = 1;
        entry.color_space = "Indexed".to_string();
        entry.color_space_declared = true;
        entry.indexed_base = Some("DeviceRGB".to_string());
        entry.bits_per_component = 8;
        entry.byte_size_compressed = 128;
        entry.filters = vec!["FlateDecode".to_string()];
        entry.is_inline = false;
        assert_field_mutations_break_equality::<_, SharedImageEntry>(
            "PageImageEntry",
            entry.clone(),
            vec![
                ("bbox", |e| e.bbox = None),
                ("width_px", |e| e.width_px = 11),
                ("height_px", |e| e.height_px = 21),
                ("rotation_degrees", |e| e.rotation_degrees = 180.0),
                ("paint_order", |e| e.paint_order = 2),
                ("color_space", |e| e.color_space = "DeviceRGB".to_string()),
                ("color_space_declared", |e| e.color_space_declared = false),
                ("indexed_base", |e| e.indexed_base = None),
                ("bits_per_component", |e| e.bits_per_component = 4),
                ("byte_size_compressed", |e| e.byte_size_compressed = 256),
                ("filters", |e| e.filters.clear()),
                ("is_inline", |e| e.is_inline = true),
                ("data", |e| e.data = image_entry(9).data),
            ],
        );

        let page = pdf_impl::PageImagesData {
            page_index: 0,
            format: "pdf".to_string(),
            geometry: Some(pdf_impl::PageBox {
                width_pt: 612.0,
                height_pt: 792.0,
                rotation: 0,
                crop: None,
            }),
            images: vec![entry],
        };
        assert_field_mutations_break_equality::<_, SharedPageImages>(
            "PageImagesData",
            page,
            vec![
                ("page_index", |p| p.page_index = 1),
                ("format", |p| p.format = "pdf_v2".to_string()),
                ("geometry", |p| p.geometry = None),
                ("images", |p| p.images.clear()),
            ],
        );
    }

    fn odf_link(text: &str) -> documents_impl::OdfLink {
        let mut link = documents_impl::OdfLink::default();
        link.text = text.to_string();
        link.href = Some("https://example.com".to_string());
        link
    }

    fn odf_image(href: &str) -> documents_impl::OdfImage {
        let mut image = documents_impl::OdfImage::default();
        image.href = Some(href.to_string());
        image
    }

    #[test]
    fn odt_leaf_getters_release_blocks_tables_and_siblings() {
        let mut kept_cell = documents_impl::OdfCell::default();
        kept_cell.text = "kept cell".to_string();
        let mut sibling_cell = documents_impl::OdfCell::default();
        sibling_cell.text = "sibling cell".to_string();
        let mut table = documents_impl::OdfTable::default();
        table.cells = vec![kept_cell, sibling_cell];
        let mut table_block = documents_impl::OdfBlock::default();
        table_block.kind = "table";
        table_block.table = Some(table);
        let mut paragraph = documents_impl::OdfBlock::default();
        paragraph.kind = "paragraph";
        paragraph.links = vec![odf_link("kept link"), odf_link("sibling link")];
        paragraph.images = vec![odf_image("kept.png"), odf_image("sibling.png")];
        let mut document = documents_impl::OdtStructure::default();
        document.blocks = vec![table_block, paragraph];
        let shared = Arc::new(SharedOdtStructure::from(document));
        let parent = Arc::downgrade(&shared);
        let table_block_weak = Arc::downgrade(&shared.blocks[0]);
        let paragraph_weak = Arc::downgrade(&shared.blocks[1]);
        let (table_weak, sibling_cell) = {
            let table = shared.blocks[0]
                .table
                .as_ref()
                .expect("the fixture has a table");
            (Arc::downgrade(table), Arc::downgrade(&table.cells[1]))
        };
        let sibling_link = Arc::downgrade(&shared.blocks[1].links[1]);
        let sibling_image = Arc::downgrade(&shared.blocks[1].images[1]);
        let document = OdtStructure { inner: shared };
        let blocks = document.blocks();
        let table = blocks[0].table().expect("the first block is a table");
        let cell = table.cells().remove(0);
        let link = blocks[1].links().remove(0);
        let image = blocks[1].images().remove(0);

        drop(table);
        drop(blocks);
        drop(document);

        assert_dropped("the ODT document", &parent);
        assert_dropped("the table block", &table_block_weak);
        assert_dropped("the paragraph block", &paragraph_weak);
        assert_dropped("the table", &table_weak);
        assert_dropped("the sibling ODF cell", &sibling_cell);
        assert_dropped("the sibling ODF link", &sibling_link);
        assert_dropped("the sibling ODF image", &sibling_image);
        assert_eq!(cell.text(), "kept cell");
        assert_eq!(link.text(), "kept link");
        assert_eq!(image.href(), Some("kept.png"));
    }

    #[test]
    fn ods_leaf_getters_release_sheets_and_sibling_cells() {
        let mut kept = documents_impl::OdfCell::default();
        kept.text = "kept".to_string();
        let mut sibling = documents_impl::OdfCell::default();
        sibling.text = "sibling".to_string();
        let mut sheet = documents_impl::OdfTable::default();
        sheet.name = Some("units".to_string());
        sheet.cells = vec![kept, sibling];
        let mut workbook = documents_impl::OdsStructure::default();
        workbook.sheets = vec![sheet];
        let shared = Arc::new(SharedOdsStructure::from(workbook));
        let parent = Arc::downgrade(&shared);
        let sheet_weak = Arc::downgrade(&shared.sheets[0]);
        let sibling_weak = Arc::downgrade(&shared.sheets[0].cells[1]);
        let workbook = OdsStructure { inner: shared };
        let sheet = workbook.sheets().remove(0);
        let cell = sheet.cells().remove(0);

        drop(sheet);
        drop(workbook);

        assert_dropped("the ODS workbook", &parent);
        assert_dropped("the ODF sheet", &sheet_weak);
        assert_dropped("the sibling ODF cell", &sibling_weak);
        assert_eq!(cell.text(), "kept");
    }

    #[test]
    fn odp_leaf_getters_release_slides_and_siblings() {
        let mut block = documents_impl::OdfBlock::default();
        block.kind = "frame";
        block.text = "kept frame".to_string();
        let mut sibling_block = documents_impl::OdfBlock::default();
        sibling_block.kind = "paragraph";
        sibling_block.text = "sibling".to_string();
        let mut first = documents_impl::OdpSlide::default();
        first.name = Some("Intro".to_string());
        first.blocks = vec![block, sibling_block];
        first.notes = vec![documents_impl::OdfBlock::default()];
        first.comments = vec![documents_impl::OdfBlock::default()];
        let mut deck = documents_impl::OdpStructure::default();
        deck.slides = vec![first];
        let shared = Arc::new(SharedOdpStructure::from(deck));
        let parent = Arc::downgrade(&shared);
        let slide_weak = Arc::downgrade(&shared.slides[0]);
        let (kept_block, sibling_weak) = {
            let slide = &shared.slides[0];
            (
                Arc::downgrade(&slide.blocks[0]),
                Arc::downgrade(&slide.blocks[1]),
            )
        };
        let deck = OdpStructure { inner: shared };
        let slides = deck.slides();
        let mut blocks = slides[0].blocks();
        let block = blocks.remove(0);

        drop(blocks);
        drop(slides);
        drop(deck);

        assert_dropped("the ODP deck", &parent);
        assert_dropped("the ODF slide", &slide_weak);
        assert_dropped("the sibling ODF block", &sibling_weak);
        assert_eq!(block.text(), "kept frame");
        drop(block);
        assert_dropped("the kept ODF block", &kept_block);
    }

    #[test]
    fn odf_views_project_every_field_for_equality() {
        let mut cell = documents_impl::OdfCell::default();
        cell.text = "a".to_string();
        let mut table = documents_impl::OdfTable::default();
        table.name = Some("units".to_string());
        table.rows = 1;
        table.cols = 1;
        table.header_rows = 1;
        table.cells = vec![cell];
        assert_field_mutations_break_equality::<_, SharedOdfTable>(
            "OdfTable",
            table.clone(),
            vec![
                ("name", |t| t.name = None),
                ("rows", |t| t.rows = 2),
                ("cols", |t| t.cols = 2),
                ("header_rows", |t| t.header_rows = 0),
                ("cells", |t| t.cells.clear()),
            ],
        );

        let mut block = documents_impl::OdfBlock::default();
        block.kind = "heading";
        block.text = "Title".to_string();
        block.level = Some(1);
        block.style_name = Some("Heading_20_1".to_string());
        block.table = Some(table.clone());
        block.links = vec![odf_link("link")];
        block.images = vec![odf_image("chart.png")];
        assert_field_mutations_break_equality::<_, SharedOdfBlock>(
            "OdfBlock",
            block.clone(),
            vec![
                ("kind", |b| b.kind = "paragraph"),
                ("text", |b| b.text = "Other".to_string()),
                ("level", |b| b.level = Some(2)),
                ("style_name", |b| b.style_name = None),
                ("table", |b| b.table = None),
                ("links", |b| b.links.clear()),
                ("images", |b| b.images.clear()),
            ],
        );

        let mut slide = documents_impl::OdpSlide::default();
        slide.index = 0;
        slide.name = Some("Intro".to_string());
        slide.blocks = vec![block.clone()];
        slide.notes = vec![documents_impl::OdfBlock::default()];
        slide.comments = vec![documents_impl::OdfBlock::default()];
        assert_field_mutations_break_equality::<_, SharedOdpSlide>(
            "OdpSlide",
            slide.clone(),
            vec![
                ("index", |s| s.index = 1),
                ("name", |s| s.name = None),
                ("blocks", |s| s.blocks.clear()),
                ("notes", |s| s.notes.clear()),
                ("comments", |s| s.comments.clear()),
            ],
        );

        let mut odt = documents_impl::OdtStructure::default();
        odt.blocks = vec![block.clone()];
        odt.footnotes = vec![documents_impl::OdfBlock::default()];
        odt.endnotes = vec![documents_impl::OdfBlock::default()];
        odt.comments = vec![documents_impl::OdfBlock::default()];
        odt.unreadable_parts = vec!["META-INF/manifest.xml: corrupt".to_string()];
        odt.entries_truncated = false;
        odt.text_truncated = false;
        assert_field_mutations_break_equality::<_, SharedOdtStructure>(
            "OdtStructure",
            odt,
            vec![
                ("blocks", |s| s.blocks.clear()),
                ("footnotes", |s| s.footnotes.clear()),
                ("endnotes", |s| s.endnotes.clear()),
                ("comments", |s| s.comments.clear()),
                ("unreadable_parts", |s| s.unreadable_parts.clear()),
                ("entries_truncated", |s| s.entries_truncated = true),
                ("text_truncated", |s| s.text_truncated = true),
            ],
        );

        let mut ods = documents_impl::OdsStructure::default();
        ods.sheets = vec![table];
        ods.unreadable_parts = Vec::new();
        ods.entries_truncated = false;
        ods.text_truncated = false;
        assert_field_mutations_break_equality::<_, SharedOdsStructure>(
            "OdsStructure",
            ods,
            vec![
                ("sheets", |s| s.sheets.clear()),
                ("unreadable_parts", |s| {
                    s.unreadable_parts.push("x".to_string())
                }),
                ("entries_truncated", |s| s.entries_truncated = true),
                ("text_truncated", |s| s.text_truncated = true),
            ],
        );

        let mut odp = documents_impl::OdpStructure::default();
        odp.slides = vec![slide];
        odp.unreadable_parts = Vec::new();
        odp.entries_truncated = false;
        odp.text_truncated = false;
        assert_field_mutations_break_equality::<_, SharedOdpStructure>(
            "OdpStructure",
            odp,
            vec![
                ("slides", |s| s.slides.clear()),
                ("unreadable_parts", |s| {
                    s.unreadable_parts.push("x".to_string())
                }),
                ("entries_truncated", |s| s.entries_truncated = true),
                ("text_truncated", |s| s.text_truncated = true),
            ],
        );
    }

    fn furniture_report() -> documents_impl::FurnitureReport {
        let bodies = ["alpha", "bravo", "charlie", "delta"];
        let owned: Vec<String> = bodies
            .iter()
            .enumerate()
            .map(|(index, body)| format!("Running Header\nBody {body}\nPage {}\n", index + 1))
            .collect();
        let pages: Vec<&str> = owned.iter().map(String::as_str).collect();
        documents_impl::detect_page_furniture(&pages, documents_impl::FurnitureOptions::default())
    }

    #[test]
    fn furniture_pattern_leaf_releases_parent_and_siblings() {
        let shared = Arc::new(SharedPageFurniture::from(furniture_report()));
        assert_eq!(shared.patterns.len(), 2);
        assert_eq!(shared.lines.len(), 8);
        let parent = Arc::downgrade(&shared);
        let kept_pattern = Arc::downgrade(&shared.patterns[0]);
        let sibling_pattern = Arc::downgrade(&shared.patterns[1]);
        let first_line = Arc::downgrade(&shared.lines[0]);
        let last_line = Arc::downgrade(&shared.lines[7]);
        let first_expected = Arc::downgrade(&shared.expected_lines[0]);
        let last_expected = Arc::downgrade(&shared.expected_lines[7]);

        let page = crate::furniture::PageFurniture {
            inner: Arc::clone(&shared),
        };
        drop(shared);
        let pattern = crate::furniture::FurniturePattern {
            inner: Arc::clone(&page.inner.patterns[0]),
        };
        drop(page);

        assert_dropped("the page furniture report", &parent);
        assert_dropped("the sibling furniture pattern", &sibling_pattern);
        assert_dropped("the first furniture line", &first_line);
        assert_dropped("the last furniture line", &last_line);
        assert_dropped("the first expected line text", &first_expected);
        assert_dropped("the last expected line text", &last_expected);
        assert!(kept_pattern.upgrade().is_some());
        assert_eq!(pattern.inner.slot, 0);
        assert_eq!(pattern.inner.template.as_ref(), "running header");
    }

    #[test]
    fn furniture_line_leaf_releases_parent_and_siblings() {
        let shared = Arc::new(SharedPageFurniture::from(furniture_report()));
        let parent = Arc::downgrade(&shared);
        let kept_line = Arc::downgrade(&shared.lines[0]);
        let sibling_line = Arc::downgrade(&shared.lines[1]);
        let first_pattern = Arc::downgrade(&shared.patterns[0]);
        let last_pattern = Arc::downgrade(&shared.patterns[1]);
        let sibling_expected = Arc::downgrade(&shared.expected_lines[1]);

        let page = crate::furniture::PageFurniture {
            inner: Arc::clone(&shared),
        };
        drop(shared);
        let line = crate::furniture::FurnitureLine {
            inner: Arc::clone(&page.inner.lines[0]),
        };
        drop(page);

        assert_dropped("the page furniture report", &parent);
        assert_dropped("the sibling furniture line", &sibling_line);
        assert_dropped("the first furniture pattern", &first_pattern);
        assert_dropped("the last furniture pattern", &last_pattern);
        assert_dropped("the sibling expected line text", &sibling_expected);
        assert!(kept_line.upgrade().is_some());
        assert_eq!(line.inner.line.page_index, 0);
        assert_eq!(line.inner.line.pattern_index, 0);
    }

    #[test]
    fn expected_text_leaf_releases_its_siblings_and_parent() {
        let shared = Arc::new(SharedPageFurniture::from(furniture_report()));
        let parent = Arc::downgrade(&shared);
        let sibling_expected = Arc::downgrade(&shared.expected_lines[1]);
        let kept_expected = Arc::clone(&shared.expected_lines[0]);

        drop(shared);

        assert_dropped("the page furniture report", &parent);
        assert_dropped("the sibling expected line text", &sibling_expected);
        assert_eq!(kept_expected.as_ref(), "Running Header");
    }

    #[test]
    fn furniture_views_project_every_field_for_equality() {
        let report = furniture_report();
        assert_field_mutations_break_equality::<_, SharedFurniturePattern>(
            "FurniturePattern",
            report.patterns()[0].clone(),
            vec![
                ("band", |p| p.band = documents_impl::FurnitureBand::Footer),
                ("slot", |p| p.slot = 1),
                ("fingerprint", |p| {
                    p.fingerprint = documents_impl::FurnitureFingerprint::NumericTemplate
                }),
                ("template", |p| p.template = "other".to_string()),
                ("sample", |p| p.sample = "Other".to_string()),
                ("pages", |p| p.pages.clear()),
                ("coverage", |p| p.coverage = 0.25),
                ("parity", |p| {
                    p.parity = documents_impl::FurnitureParity::Odd
                }),
                ("evidence", |p| {
                    p.evidence = documents_impl::FurnitureEvidence::Run
                }),
            ],
        );

        assert_field_mutations_break_equality::<_, SharedFurnitureLine>(
            "FurnitureLine",
            SharedFurnitureLine {
                line: report.lines()[0],
            },
            vec![
                ("page_index", |l| l.line.page_index = 1),
                ("line_index", |l| l.line.line_index = 1),
                ("band", |l| {
                    l.line.band = documents_impl::FurnitureBand::Footer
                }),
                ("start", |l| l.line.start = 1),
                ("end", |l| l.line.end = 2),
                ("byte_start", |l| l.line.byte_start = 1),
                ("byte_end", |l| l.line.byte_end = 2),
                ("pattern_index", |l| l.line.pattern_index = 1),
            ],
        );

        let baseline = SharedPageFurniture::from(furniture_report());
        let mut changed = SharedPageFurniture::from(furniture_report());
        changed.page_count = baseline.page_count + 1;
        assert_ne!(baseline, changed);
        let mut changed = SharedPageFurniture::from(furniture_report());
        changed.non_empty_page_count = baseline.non_empty_page_count - 1;
        assert_ne!(baseline, changed);
        let mut changed = SharedPageFurniture::from(furniture_report());
        changed.patterns = Arc::from([]);
        assert_ne!(baseline, changed);
        let mut changed = SharedPageFurniture::from(furniture_report());
        changed.lines = Arc::from([]);
        assert_ne!(baseline, changed);
        let mut changed = SharedPageFurniture::from(furniture_report());
        let mut expected: Vec<Arc<str>> = changed.expected_lines.to_vec();
        expected[0] = Arc::from("Other Header");
        changed.expected_lines = expected.into();
        assert_ne!(baseline, changed);
        let mut changed = SharedPageFurniture::from(furniture_report());
        let mut terminators = changed.terminators.to_vec();
        terminators[0] = documents_impl::FurnitureLineTerminator::CrLf;
        changed.terminators = terminators.into();
        assert_ne!(baseline, changed);
    }

    fn vtt_cue(index: usize, text: &str) -> documents_impl::VttCue {
        let mut cue = documents_impl::VttCue::default();
        cue.index = index;
        cue.cue_id = Some(format!("cue-{index}"));
        cue.start_ms = 1_000 + index as u64;
        cue.end_ms = 2_000 + index as u64;
        cue.speakers = vec!["Alice".to_string()];
        cue.text = text.to_string();
        cue
    }

    #[test]
    fn vtt_leaf_getters_release_structure_and_siblings() {
        let mut transcript = documents_impl::VttStructure::default();
        transcript.cues = vec![vtt_cue(0, "kept cue"), vtt_cue(1, "sibling cue")];
        transcript.header = Some("Kind: captions".to_string());
        transcript.notes = vec!["note".to_string()];
        transcript.unreadable_parts = vec!["line 1: skipped".to_string()];
        let shared = Arc::new(SharedVttStructure::from(transcript));
        let parent = Arc::downgrade(&shared);
        let kept_cue = Arc::downgrade(&shared.cues[0]);
        let sibling_cue = Arc::downgrade(&shared.cues[1]);
        let note = Arc::downgrade(&shared.notes[0]);
        let transcript = VttStructure { inner: shared };
        let cues = transcript.cues();
        let cue = cues.into_iter().next().expect("the fixture has a cue");

        drop(transcript);

        assert_dropped("the VTT structure", &parent);
        assert_dropped("the sibling VTT cue", &sibling_cue);
        assert_dropped("the VTT note", &note);
        assert_eq!(cue.text(), "kept cue");
        assert_eq!(cue.speaker(), Some("Alice"));
        drop(cue);
        assert_dropped("the retained VTT cue", &kept_cue);
    }

    fn document_images_result() -> documents_impl::DocumentImagesResult {
        let data_url = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
        let html = format!(
            "<h1>Intro</h1><img src=\"{data_url}\" alt=\"logo\"><img src=\"{data_url}\" alt=\"again\">"
        );
        documents_impl::document_images(
            html.as_bytes(),
            None,
            Some("html"),
            &documents_impl::DocumentImagesOptions::default(),
        )
        .expect("the embedded-PNG fixture parses")
    }

    #[test]
    fn document_image_leaf_releases_parent_and_siblings() {
        let shared = Arc::new(SharedDocumentImagesResult::from(document_images_result()));
        assert_eq!(shared.images.len(), 2);
        let parent = Arc::downgrade(&shared);
        let sibling = Arc::downgrade(&shared.images[1]);
        let result = crate::DocumentImagesResult { inner: shared };
        let leaf = crate::DocumentImage {
            inner: Arc::clone(&result.inner.images[0]),
        };

        drop(result);

        assert_dropped("the document_images report", &parent);
        assert_dropped("the sibling document image", &sibling);
        assert_eq!(leaf.inner.media_type.as_ref(), "image/png");
        assert_eq!(leaf.inner.format, Some("png"));
        assert_eq!(leaf.inner.alt_text.as_deref(), Some("logo"));
    }

    #[test]
    fn document_image_duplicate_placements_share_one_payload() {
        let core = document_images_result();
        let first = core.images[0]
            .data
            .as_ref()
            .expect("include_bytes defaults true");
        let second = core.images[1]
            .data
            .as_ref()
            .expect("include_bytes defaults true");
        assert!(Arc::ptr_eq(first, second));

        let shared = SharedDocumentImagesResult::from(core);
        let first = shared.images[0]
            .data
            .as_ref()
            .expect("include_bytes defaults true");
        let second = shared.images[1]
            .data
            .as_ref()
            .expect("include_bytes defaults true");
        assert!(
            Arc::ptr_eq(first, second),
            "duplicate placements must keep sharing one Arc<[u8]> payload"
        );
    }

    #[test]
    fn document_images_views_project_every_field_for_equality() {
        let result = document_images_result();
        assert_field_mutations_break_equality::<_, SharedDocumentImage>(
            "DocumentImage",
            result.images[0].clone(),
            vec![
                ("index", |i| i.index = 7),
                ("media_type", |i| i.media_type = "image/gif".to_string()),
                ("format", |i| i.format = None),
                ("width_px", |i| i.width_px = Some(9)),
                ("height_px", |i| i.height_px = Some(9)),
                ("dpi", |i| i.dpi = Some(300)),
                ("size_bytes", |i| i.size_bytes += 1),
                ("sha256", |i| i.sha256 = "0".repeat(64)),
                ("source_path", |i| {
                    i.source_path = Some("word/media/image1.png".to_string())
                }),
                ("location", |i| {
                    i.location = Some("word/document.xml#rId9".to_string())
                }),
                ("section", |i| i.section += 1),
                ("section_label", |i| {
                    i.section_label = Some("Slide 1".to_string())
                }),
                ("heading", |i| i.heading = Some("Other heading".to_string())),
                ("alt_text", |i| i.alt_text = Some("other".to_string())),
                ("caption", |i| i.caption = Some("cap".to_string())),
                ("data", |i| i.data = Some(Arc::from(&b"changed"[..]))),
            ],
        );
        assert_field_mutations_break_equality::<_, SharedDocumentImagesResult>(
            "DocumentImagesResult",
            result,
            vec![
                ("format", |r| r.format = "docx"),
                ("images", |r| r.images.clear()),
                ("entries_truncated", |r| r.entries_truncated = true),
                ("bytes_truncated", |r| r.bytes_truncated = true),
                ("text_truncated", |r| r.text_truncated = true),
                ("skipped_oversized", |r| r.skipped_oversized += 1),
                ("unreadable_parts", |r| {
                    r.unreadable_parts.push("part: unreadable".to_string())
                }),
            ],
        );
    }

    #[test]
    fn vtt_views_project_every_field_for_equality() {
        let cue = vtt_cue(0, "Hello");
        assert_field_mutations_break_equality::<_, SharedVttCue>(
            "VttCue",
            cue.clone(),
            vec![
                ("index", |c| c.index = 1),
                ("cue_id", |c| c.cue_id = None),
                ("start_ms", |c| c.start_ms = 2_000),
                ("end_ms", |c| c.end_ms = 3_000),
                ("speakers", |c| c.speakers.clear()),
                ("text", |c| c.text = "Other".to_string()),
            ],
        );

        let mut transcript = documents_impl::VttStructure::default();
        transcript.cues = vec![cue];
        transcript.header = Some("Kind: captions".to_string());
        transcript.notes = vec!["note".to_string()];
        transcript.unreadable_parts = vec!["line 1: skipped".to_string()];
        transcript.entries_truncated = false;
        transcript.text_truncated = false;
        assert_field_mutations_break_equality::<_, SharedVttStructure>(
            "VttStructure",
            transcript,
            vec![
                ("cues", |s| s.cues.clear()),
                ("header", |s| s.header = None),
                ("notes", |s| s.notes.clear()),
                ("unreadable_parts", |s| s.unreadable_parts.clear()),
                ("entries_truncated", |s| s.entries_truncated = true),
                ("text_truncated", |s| s.text_truncated = true),
            ],
        );
    }
}
