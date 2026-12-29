//! The documents surface's unit tests, split by domain: the routing and
//! conversion spine, HTML (title scan, markdown, decoding), content sniffing,
//! the message lane, the page surfaces, read metering, page furniture
//! detection and stripping, the office container audit, the end-of-directory
//! resolver, the structure surfaces, the ODF streaming reader, and the
//! borrowing entry points.
//!
//! Every module drives the real entry points. The deterministic in-memory
//! builders (ZIP, OLE, PDF, OOXML) shared by more than one domain live in
//! [`fixtures`]; a builder only one domain uses stays in that domain's module.

mod fixtures;

mod borrowing;
mod conversion;
mod docx;
mod eocd;
mod errors;
mod furniture;
mod geometry;
mod html;
mod html_images;
mod html_links;
mod html_main_content;
mod images;
mod macros;
mod metering;
mod msg;
mod odf;
mod retained_allocation;
mod sniffing;
mod structure;
mod vtt;
mod xlsx;
mod zip;
use super::*;
use crate::html_encoding::{HTML_META_PRESCAN_BYTES, html_text};
use crate::zip_audit::*;

use self::fixtures::*;
// Fixtures a second domain drives: they stay beside the domain that owns the
// bytes they build and are imported here so every test module sees one prelude.
use self::msg::message_with_plain_body;
use self::structure::{structure_of, structure_xlsx_fixture};
use self::zip::zip_container;

use super::budget::StructureBudget;
use super::docx::docx_prose;
use super::html::*;
use super::pages::*;
use super::structure::*;
use super::types::*;
use super::xlsx::*;
use super::zip::*;
