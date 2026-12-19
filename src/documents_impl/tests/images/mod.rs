//! Behavioural coverage for `document_images`, split by owning mechanism:
//! header-only image classification ([`classifier`]), fail-closed format
//! routing ([`routing`]), the unique-source budget/cache state machine
//! ([`budget`]), and DOCX OOXML package extraction ([`docx`]).
//!
//! Shared byte builders and seam helpers live in [`fixtures`]; the DOCX
//! package builder stays with the DOCX tests that own its contract.

mod budget;
mod classifier;
mod docx;
mod fixtures;
mod routing;

use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::super::docx_images::extract_docx_package;
use super::super::images::*;
use super::super::opc::{MemoryPartSource, PackageReader};
use super::zip::{Entry, assemble};
use super::*;
