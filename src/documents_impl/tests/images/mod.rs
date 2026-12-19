//! Behavioural coverage for `document_images`, split by owning mechanism:
//! header-only image classification ([`classifier`]), fail-closed format
//! routing ([`routing`]), the unique-source budget/cache state machine
//! ([`budget`]), and OOXML package extraction ([`docx`], [`pptx`], [`xlsx`]).
//!
//! Shared byte builders, package helpers, and seam helpers live in
//! [`fixtures`]; each package builder stays with the tests that own its
//! contract.

mod budget;
mod classifier;
mod docx;
pub(super) mod fixtures;
mod pptx;
mod routing;
mod xlsx;

use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::super::docx_images::extract_docx_package;
use super::super::images::*;
use super::super::opc::{MemoryPartSource, PackageReader};
use super::zip::{Entry, assemble};
use super::*;
