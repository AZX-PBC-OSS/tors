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
//! paid once here instead of a payload copy per attribute access; the entries
//! themselves are MOVED into their `Arc`, never duplicated.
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

/// The `document_structure` payload, one-of by construction like
/// [`documents_impl::StructurePayload`], with every variant a handle clone.
#[derive(Debug, PartialEq)]
pub(crate) enum SharedStructurePayload {
    Docx(Arc<SharedDocxStructure>),
    Xlsx(Arc<SharedXlsxStructure>),
    Html(Arc<SharedHtmlStructure>),
    Msg(Arc<msg_impl::MsgStructure>),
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
            documents_impl::StructurePayload::Html(html) => {
                Self::Html(Arc::new(SharedHtmlStructure::from(html)))
            }
            documents_impl::StructurePayload::Msg(message) => Self::Msg(message),
            _ => Self::Unsupported,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Weak;

    use super::*;
    use crate::{DocxStructure, HtmlStructure, PageImagesData, XlsxStructure};

    fn assert_dropped<T>(name: &str, weak: &Weak<T>) {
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
}
