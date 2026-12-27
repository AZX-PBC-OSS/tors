//! The Python-facing cross-page running furniture surface: the native
//! functions and frozen classes over `tors::documents_impl`'s detector and
//! fail-closed stripper.
//!
//! Argument validation and page-text borrowing happen under the GIL; the
//! detector and the stripping pass run under `py.detach` over borrowed
//! `&[&str]` slices, never copying page text into intermediate `String`s.
//! Report construction after detection wraps the shared view in one `Arc`, so
//! the GIL-held construction is O(1), and untouched pages in `strip` return
//! the caller's original Python `str` objects by identity.

use std::sync::Arc;

use pyo3::exceptions::{
    PyAttributeError, PyIndexError, PyOverflowError, PyTypeError, PyValueError,
};
use pyo3::prelude::*;
use pyo3::types::{
    PyAny, PyBool, PyByteArray, PyBytes, PyInt, PyList, PySequence, PyString, PyTuple,
};
use tors::documents_impl::{self, FurnitureOptions, FurnitureStripBand};

use crate::shared_views::{SharedFurniturePattern, SharedPageFurniture};
use crate::{py_repr, structure_list_repr, text_preview_repr, type_name};

/// The maximum number of pages a boundary call accepts.
const MAX_PAGES: usize = 200_000;

/// The inclusive maximum for `header_lines` and `footer_lines`.
const MAX_LINE_SLOTS: i64 = 16;

const PAGES_CAP_ERROR: &str = "pages holds at most 200,000 entries";

fn pages_too_many() -> PyErr {
    PyValueError::new_err(PAGES_CAP_ERROR)
}

/// A strict Python index argument: `__index__` must be present, callable,
/// must not be a bool, and must return an int (never a bool). Missing,
/// non-callable, or non-int results are `TypeError`s naming the argument;
/// caller-raised protocol errors propagate.
fn extract_index<'py>(value: &Bound<'py, PyAny>, parameter: &str) -> PyResult<Bound<'py, PyInt>> {
    if value.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(format!(
            "{parameter} must be an int, not bool"
        )));
    }
    if value.is_exact_instance_of::<PyInt>() {
        return value.clone().cast_into::<PyInt>().map_err(|_| {
            PyTypeError::new_err(format!(
                "{parameter} must be an int, not {}",
                type_name(value)
            ))
        });
    }
    let method = value.getattr("__index__").map_err(|error| {
        if error.is_instance_of::<PyAttributeError>(value.py()) {
            PyTypeError::new_err(format!(
                "{parameter} must be an int, not {}",
                type_name(value)
            ))
        } else {
            error
        }
    })?;
    if !method.is_callable() {
        return Err(PyTypeError::new_err(format!(
            "{parameter} must be an int, not {}",
            type_name(value)
        )));
    }
    let index = method.call0()?;
    if index.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(format!(
            "{parameter} must be an int, not {}",
            type_name(value)
        )));
    }
    index.cast_into::<PyInt>().map_err(|_| {
        PyTypeError::new_err(format!(
            "{parameter} must be an int, not {}",
            type_name(value)
        ))
    })
}

/// `header_lines` and `footer_lines`: an int in `0..=16`.
fn parse_line_slots(value: &Bound<'_, PyAny>, parameter: &str) -> PyResult<usize> {
    let index = extract_index(value, parameter)?;
    if index.lt(0)? || index.gt(MAX_LINE_SLOTS)? {
        return Err(PyValueError::new_err(format!(
            "{parameter} must be between 0 and {MAX_LINE_SLOTS}, got {}",
            py_repr(value)
        )));
    }
    index.extract::<usize>().map_err(|_| {
        PyValueError::new_err(format!(
            "{parameter} must be between 0 and {MAX_LINE_SLOTS}, got {}",
            py_repr(value)
        ))
    })
}

/// `min_pages`: an int at least 2. An arbitrarily large positive int is valid
/// and simply cannot be met by any real page count, so it clamps to `usize`.
fn parse_min_pages(value: &Bound<'_, PyAny>) -> PyResult<usize> {
    let index = extract_index(value, "min_pages")?;
    if index.lt(2)? {
        return Err(PyValueError::new_err(format!(
            "min_pages must be at least 2, got {}",
            py_repr(value)
        )));
    }
    Ok(index.extract::<usize>().unwrap_or(usize::MAX))
}

/// `min_ratio`: a finite number in `(0.0, 1.0]`.
fn parse_min_ratio(value: &Bound<'_, PyAny>) -> PyResult<f64> {
    if value.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(
            "min_ratio must be a finite float in (0.0, 1.0], not bool",
        ));
    }
    let ratio = match value.extract::<f64>() {
        Ok(ratio) => ratio,
        Err(error) if error.is_instance_of::<PyOverflowError>(value.py()) => {
            return Err(PyValueError::new_err(format!(
                "min_ratio must be finite and in (0.0, 1.0], got {}",
                py_repr(value)
            )));
        }
        Err(error) if error.is_instance_of::<PyTypeError>(value.py()) => {
            return Err(PyTypeError::new_err(format!(
                "min_ratio must be a finite float in (0.0, 1.0], not {}",
                type_name(value)
            )));
        }
        Err(error) => return Err(error),
    };
    if !ratio.is_finite() || ratio <= 0.0 || ratio > 1.0 {
        return Err(PyValueError::new_err(format!(
            "min_ratio must be finite and in (0.0, 1.0], got {ratio}"
        )));
    }
    Ok(ratio)
}

/// `band`: omitted defaults to `"both"`; every other value must name one of
/// the three supported bands, otherwise `ValueError`.
fn parse_strip_band(value: Option<&Bound<'_, PyAny>>) -> PyResult<FurnitureStripBand> {
    let Some(value) = value else {
        return Ok(FurnitureStripBand::Both);
    };
    let Some(name) = value
        .cast::<PyString>()
        .ok()
        .and_then(|text| text.to_str().ok())
    else {
        return Err(PyValueError::new_err(format!(
            "band must be one of ('both', 'header', 'footer'), not {}",
            py_repr(value)
        )));
    };
    match name {
        "both" => Ok(FurnitureStripBand::Both),
        "header" => Ok(FurnitureStripBand::Header),
        "footer" => Ok(FurnitureStripBand::Footer),
        other => Err(PyValueError::new_err(format!(
            "band must be one of ('both', 'header', 'footer'), not {other:?}"
        ))),
    }
}

fn validate_page_item<'py>(
    item: Bound<'py, PyAny>,
    index: usize,
) -> PyResult<Bound<'py, PyString>> {
    let item_type = type_name(&item);
    let text = item.cast_into::<PyString>().map_err(|_| {
        PyTypeError::new_err(format!("pages[{index}] must be a str, not {item_type}"))
    })?;
    // Validate UTF-8 here while the GIL is held: a lone surrogate raises
    // UnicodeEncodeError before any detached work begins.
    let _ = text.to_str()?;
    Ok(text)
}

/// Collect and validate the `pages` sequence under the GIL. Exact `list` and
/// `tuple` inputs take a direct-slot walk; every other accepted sequence walks
/// through `PySequence::try_iter()` without reading `__len__`, capped at
/// [`MAX_PAGES`]. Bare `str`, `bytes`, and `bytearray` are refused as type
/// errors rather than walked item by item.
fn collect_page_handles<'py>(pages: &Bound<'py, PyAny>) -> PyResult<Vec<Bound<'py, PyString>>> {
    if pages.is_instance_of::<PyString>()
        || pages.is_instance_of::<PyBytes>()
        || pages.is_instance_of::<PyByteArray>()
    {
        return Err(PyTypeError::new_err(format!(
            "pages must be a sequence of str, not a bare {}",
            type_name(pages)
        )));
    }
    let mut handles: Vec<Bound<'py, PyString>> = Vec::new();
    if pages.is_exact_instance_of::<PyList>() {
        let list = pages.cast::<PyList>().expect("exact PyList checked above");
        for (index, item) in list.iter().enumerate() {
            if index == MAX_PAGES {
                return Err(pages_too_many());
            }
            handles.push(validate_page_item(item, index)?);
        }
        return Ok(handles);
    }
    if pages.is_exact_instance_of::<PyTuple>() {
        let tuple = pages
            .cast::<PyTuple>()
            .expect("exact PyTuple checked above");
        for (index, item) in tuple.iter().enumerate() {
            if index == MAX_PAGES {
                return Err(pages_too_many());
            }
            handles.push(validate_page_item(item, index)?);
        }
        return Ok(handles);
    }
    let sequence = pages.cast::<PySequence>().map_err(|_| {
        PyTypeError::new_err(format!(
            "pages must be a sequence of str, not {}",
            type_name(pages)
        ))
    })?;
    for (index, item) in sequence.try_iter()?.enumerate() {
        if index == MAX_PAGES {
            return Err(pages_too_many());
        }
        handles.push(validate_page_item(item?, index)?);
    }
    Ok(handles)
}

/// Borrow each validated `PyString`'s UTF-8 for the lifetime of the handle
/// vector, which keeps the backing Python objects alive across `py.detach`.
fn borrow_page_handles<'a>(handles: &'a [Bound<'_, PyString>]) -> PyResult<Vec<&'a str>> {
    let mut borrowed = Vec::with_capacity(handles.len());
    for handle in handles {
        borrowed.push(handle.to_str()?);
    }
    Ok(borrowed)
}

fn furniture_error(error: documents_impl::FurnitureError) -> PyErr {
    PyValueError::new_err(error.to_string())
}

struct FurniturePatternView<'a> {
    band: documents_impl::FurnitureBand,
    slot: usize,
    fingerprint: documents_impl::FurnitureFingerprint,
    template: &'a str,
    sample: &'a str,
    pages: &'a [usize],
    coverage: f64,
    parity: documents_impl::FurnitureParity,
    evidence: documents_impl::FurnitureEvidence,
}

impl<'a> From<&'a SharedFurniturePattern> for FurniturePatternView<'a> {
    fn from(pattern: &'a SharedFurniturePattern) -> Self {
        Self {
            band: pattern.band,
            slot: pattern.slot,
            fingerprint: pattern.fingerprint,
            template: pattern.template.as_ref(),
            sample: pattern.sample.as_ref(),
            pages: pattern.pages.as_ref(),
            coverage: pattern.coverage,
            parity: pattern.parity,
            evidence: pattern.evidence,
        }
    }
}

impl<'a> From<&'a documents_impl::FurniturePattern> for FurniturePatternView<'a> {
    fn from(pattern: &'a documents_impl::FurniturePattern) -> Self {
        Self {
            band: pattern.band,
            slot: pattern.slot,
            fingerprint: pattern.fingerprint,
            template: pattern.template.as_str(),
            sample: pattern.sample.as_str(),
            pages: pattern.pages.as_slice(),
            coverage: pattern.coverage,
            parity: pattern.parity,
            evidence: pattern.evidence,
        }
    }
}

fn furniture_pattern_repr(pattern: FurniturePatternView<'_>) -> String {
    format!(
        "FurniturePattern(band={:?}, slot={}, fingerprint={:?}, template={}, sample={}, pages={}, coverage={:?}, parity={:?}, evidence={:?})",
        pattern.band.as_str(),
        pattern.slot,
        pattern.fingerprint.as_str(),
        text_preview_repr(pattern.template),
        text_preview_repr(pattern.sample),
        structure_list_repr(pattern.pages, |page| page.to_string()),
        pattern.coverage,
        pattern.parity.as_str(),
        pattern.evidence.as_str(),
    )
}

fn furniture_line_repr(line: &documents_impl::FurnitureLine) -> String {
    format!(
        "FurnitureLine(page_index={}, line_index={}, band={:?}, start={}, end={}, pattern_index={})",
        line.page_index,
        line.line_index,
        line.band.as_str(),
        line.start,
        line.end,
        line.pattern_index,
    )
}

/// One detected running furniture pattern. Frozen: every field is read-only,
/// `==` is structural, and `repr` bounds its matched-page preview to the
/// module's shared preview size.
#[pyclass(frozen, module = "_tors_documents")]
pub struct FurniturePattern {
    pub(crate) inner: Arc<SharedFurniturePattern>,
}

#[pymethods]
impl FurniturePattern {
    #[getter]
    fn band(&self) -> &'static str {
        self.inner.band.as_str()
    }

    #[getter]
    fn slot(&self) -> usize {
        self.inner.slot
    }

    #[getter]
    fn fingerprint(&self) -> &'static str {
        self.inner.fingerprint.as_str()
    }

    #[getter]
    fn template(&self) -> &str {
        self.inner.template.as_ref()
    }

    #[getter]
    fn sample(&self) -> &str {
        self.inner.sample.as_ref()
    }

    #[getter]
    fn pages(&self) -> Vec<usize> {
        self.inner.pages.to_vec()
    }

    #[getter]
    fn coverage(&self) -> f64 {
        self.inner.coverage
    }

    #[getter]
    fn parity(&self) -> &'static str {
        self.inner.parity.as_str()
    }

    #[getter]
    fn evidence(&self) -> &'static str {
        self.inner.evidence.as_str()
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        furniture_pattern_repr(self.inner.as_ref().into())
    }
}

/// One matched physical line. `start` and `end` are half-open Python codepoint
/// offsets into the page string; `repr` is structural and bounded. The core
/// line is `Copy`, so it is stored by value and retaining a line never keeps
/// the report alive.
#[pyclass(frozen, module = "_tors_documents")]
pub struct FurnitureLine {
    pub(crate) line: documents_impl::FurnitureLine,
}

#[pymethods]
impl FurnitureLine {
    #[getter]
    fn page_index(&self) -> usize {
        self.line.page_index
    }

    #[getter]
    fn line_index(&self) -> usize {
        self.line.line_index
    }

    #[getter]
    fn band(&self) -> &'static str {
        self.line.band.as_str()
    }

    #[getter]
    fn start(&self) -> usize {
        self.line.start
    }

    #[getter]
    fn end(&self) -> usize {
        self.line.end
    }

    #[getter]
    fn pattern_index(&self) -> usize {
        self.line.pattern_index
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.line == other.line
    }

    fn __repr__(&self) -> String {
        furniture_line_repr(&self.line)
    }
}

/// The complete page-furniture report: frozen, structurally comparable, and
/// backed by the packed core report; pattern leaves are built on access.
#[pyclass(frozen, module = "_tors_documents")]
pub struct PageFurniture {
    pub(crate) inner: Arc<SharedPageFurniture>,
}

#[pymethods]
impl PageFurniture {
    #[getter]
    fn page_count(&self) -> usize {
        self.inner.report.page_count()
    }

    #[getter]
    fn non_empty_page_count(&self) -> usize {
        self.inner.report.non_empty_page_count()
    }

    #[getter]
    fn patterns(&self) -> Vec<FurniturePattern> {
        self.inner
            .patterns()
            .into_iter()
            .map(|pattern| FurniturePattern { inner: pattern })
            .collect()
    }

    #[getter]
    fn lines(&self) -> Vec<FurnitureLine> {
        self.inner
            .report
            .lines()
            .iter()
            .copied()
            .map(|line| FurnitureLine { line })
            .collect()
    }

    fn page_lines(&self, page_index: &Bound<'_, PyAny>) -> PyResult<Vec<FurnitureLine>> {
        let index = extract_index(page_index, "page_index")?;
        let page_count = self.inner.report.page_count();
        let range_error = || {
            PyIndexError::new_err(format!(
                "page_index must be in 0..{page_count}, got {}",
                py_repr(page_index)
            ))
        };
        if index.lt(0)? {
            return Err(range_error());
        }
        let page_index = index.extract::<usize>().map_err(|_| range_error())?;
        if page_index >= page_count {
            return Err(range_error());
        }
        let lines = self.inner.report.lines();
        let start = lines.partition_point(|line| line.page_index < page_index);
        let end = lines.partition_point(|line| line.page_index <= page_index);
        Ok(lines[start..end]
            .iter()
            .copied()
            .map(|line| FurnitureLine { line })
            .collect())
    }

    #[pyo3(signature = (pages, *, band = None), text_signature = "(self, pages, *, band='both')")]
    fn strip<'py>(
        &self,
        py: Python<'py>,
        pages: &Bound<'py, PyAny>,
        #[pyo3(from_py_with = crate::preserve_explicit_none)] band: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyList>> {
        let handles = collect_page_handles(pages)?;
        let band = parse_strip_band(band)?;
        let page_count = self.inner.report.page_count();
        if handles.len() != page_count {
            return Err(PyValueError::new_err(format!(
                "page count mismatch: report has {page_count} pages, received {}",
                handles.len()
            )));
        }
        let shared = Arc::clone(&self.inner);
        let stripped = {
            let borrowed = borrow_page_handles(&handles)?;
            py.detach(move || shared.strip(&borrowed, band))
                .map_err(furniture_error)?
        };
        let mut items: Vec<Bound<'py, PyString>> = Vec::with_capacity(handles.len());
        for (handle, page) in handles.into_iter().zip(stripped.pages) {
            match page {
                None => items.push(handle),
                Some(text) => items.push(PyString::new(py, &text)),
            }
        }
        PyList::new(py, items)
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "PageFurniture(page_count={}, non_empty_page_count={}, patterns={}, lines={})",
            self.inner.report.page_count(),
            self.inner.report.non_empty_page_count(),
            structure_list_repr(self.inner.report.patterns(), |pattern| {
                furniture_pattern_repr(pattern.into())
            }),
            structure_list_repr(self.inner.report.lines(), |line| {
                furniture_line_repr(line)
            }),
        )
    }
}

/// Detect running headers and footers across pages, returning a frozen
/// `PageFurniture` report. The whole analysis runs GIL-free over borrowed page
/// slices; validation happens first under the GIL.
#[pyfunction]
pub fn detect_page_furniture(
    py: Python<'_>,
    pages: &Bound<'_, PyAny>,
    header_lines: &Bound<'_, PyAny>,
    footer_lines: &Bound<'_, PyAny>,
    min_pages: &Bound<'_, PyAny>,
    min_ratio: &Bound<'_, PyAny>,
) -> PyResult<PageFurniture> {
    let handles = collect_page_handles(pages)?;
    let header_lines = parse_line_slots(header_lines, "header_lines")?;
    let footer_lines = parse_line_slots(footer_lines, "footer_lines")?;
    let min_pages = parse_min_pages(min_pages)?;
    let min_ratio = parse_min_ratio(min_ratio)?;
    let options = FurnitureOptions::default()
        .with_header_lines(header_lines)
        .with_footer_lines(footer_lines)
        .with_min_pages(min_pages)
        .with_min_ratio(min_ratio);
    let shared = {
        let borrowed = borrow_page_handles(&handles)?;
        py.detach(move || {
            Arc::new(SharedPageFurniture::from(
                documents_impl::detect_page_furniture(&borrowed, options),
            ))
        })
    };
    Ok(PageFurniture { inner: shared })
}
