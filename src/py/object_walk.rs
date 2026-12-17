//! The resource bounds and interpreter hooks the canonicalizing object walks
//! share: `content_hash` (the Python `json.dumps` canonical form, in
//! [`super::canon`]) and `canonical_json_jcs` with `content_hash(spec="jcs")`
//! (the RFC 8785 form, in [`super::jcs`]).
//!
//! Both walks materialize an owned tree from an arbitrary Python object
//! graph under the GIL, so both need the same safety envelope: a ceiling on
//! open container frames, a ceiling on visited objects, a per-container cap
//! on what a subclass hook may yield, the interpreter's recursion budget for
//! subclass nesting (the lane json's C encoder also bounds), and
//! active-ancestor markers for cycles. Keeping them in one module means a
//! caller tuning the envelope for its untrusted-input posture changes both
//! surfaces at once instead of leaving one walk's ceiling behind.
//!
//! The walks themselves stay per-surface: they build different trees with
//! different key and value contracts, so the frame machines are separate and
//! only the policy above is shared.

use std::collections::HashSet;

use pyo3::exceptions::{PyRecursionError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyIterator;

/// Untrusted-input ceiling: total OPEN frames (exact + protocol) an
/// iterative walk will hold. 100k-deep exact trees (the pinned superset lane)
/// pass with headroom; 200k-deep adversarial nesting raises
/// `RecursionError` instead of materializing 200k owned nodes plus the
/// marker and work stacks GIL-held. Tune down for stricter postures.
///
/// THREAT-FITTED ENVELOPE: the caps here are test-fitted to the pinned
/// superset lane, not to an adversarial wall/RSS budget -- a 149k-deep exact
/// tree still materializes tens of MiB of owned nodes plus the frame/marker
/// stacks GIL-held before the ceiling fires. Treat both walks as
/// trusted-input-only for depth/breadth beyond a modest envelope (depth on
/// the order of 10-20k frames, visited objects on the order of 200-500k
/// nodes); size the caps for the caller's threat model before walking
/// adversarial input.
pub(crate) const MAX_TOTAL_DEPTH: usize = 150_000;

/// Untrusted-input ceiling: total visited objects (leaves + containers).
/// The 12 MiB records corpus walks ~1M nodes; the cap sits at 2x that, so
/// legitimate corpora pass while breadth-DoS (a multi-million-element list)
/// raises `ValueError` instead of growing the owned tree unbounded. Same
/// envelope caveat as [`MAX_TOTAL_DEPTH`]: untrusted input belongs under
/// ~200-500k nodes; beyond that the GIL-held owned tree is tens of MiB and
/// the caller must treat the input as trusted.
pub(crate) const MAX_WALK_NODES: usize = 2_000_000;

/// Per-container protocol materialization cap: a subclass `__iter__` /
/// `.items()` result is pulled to completion under the GIL, so an unbounded
/// hook (an infinite iterator) would spin forever. Past this many pulled
/// items the walk aborts with `ValueError`. Legitimate containers (10k-key
/// dicts, 1 MiB corpora) sit orders of magnitude below it. The message is
/// deliberately generic (no cap value): the bound is a DoS backstop, not a
/// contract to advertise to hook authors.
pub(crate) const MAX_PROTOCOL_ITEMS: usize = 1_000_000;

/// The interpreter's recursion budget, read once per call under the GIL: the
/// cap on PROTOCOL (subclass) nesting, matching json's own failure boundary
/// on interpreters where json's C budget is the recursion limit.
pub(crate) fn recursion_limit(py: Python<'_>) -> PyResult<usize> {
    PyModule::import(py, "sys")?
        .call_method0("getrecursionlimit")?
        .extract()
}

/// Enters the active-ancestor marker for a container: a repeat pointer is a
/// cycle and raises `ValueError`, `surface` naming the Python entry point the
/// caller reached (the message reads as that function's own refusal). The
/// marker is removed when the container's frame completes
/// ([`exit_marker`]), so a shared sibling is fine and only a true cycle
/// raises. `container` stays referenced by the open frame for the marker's
/// whole lifetime, which is what makes the set sound: a marker's pointer is
/// an alive object, so no freed-and-recycled address can false-positive.
pub(crate) fn enter_marker(
    markers: &mut HashSet<usize>,
    container: &Bound<'_, PyAny>,
    surface: &str,
) -> PyResult<()> {
    let ptr = container.as_ptr() as usize;
    if !markers.insert(ptr) {
        return Err(PyValueError::new_err(format!(
            "circular reference detected in the {surface} argument"
        )));
    }
    Ok(())
}

/// Leaves a container's marker on frame completion.
pub(crate) fn exit_marker(markers: &mut HashSet<usize>, ptr: usize) {
    markers.remove(&ptr);
}

/// Checks a subclass hook's running item count against
/// [`MAX_PROTOCOL_ITEMS`], the per-container cap a walk enforces while it
/// pulls a hook's result to completion under the GIL. Every protocol lane
/// (a list/tuple subclass's `__iter__`, a dict subclass's `.items()`) goes
/// through here, so an unbounded hook aborts with one generic `ValueError`
/// (no cap value leaked) instead of spinning GIL-held forever.
pub(crate) fn check_pulled(pulled: usize, surface: &str) -> PyResult<()> {
    if pulled > MAX_PROTOCOL_ITEMS {
        return Err(PyValueError::new_err(format!(
            "{surface} subclass hook yielded too many items: refusing an unbounded hook result"
        )));
    }
    Ok(())
}

/// Pulls a subclass container's hook result to completion under the GIL,
/// bounded by [`check_pulled`].
pub(crate) fn pull_bounded<'py>(
    iterator: Bound<'py, PyIterator>,
    surface: &str,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    let mut pulled: Vec<Bound<'py, PyAny>> = Vec::new();
    for item in iterator {
        pulled.push(item?);
        check_pulled(pulled.len(), surface)?;
    }
    Ok(pulled)
}

/// The runaway guard for PROTOCOL (subclass) nesting: json's C encoder enters
/// a recursive call at every container, so protocol-mediated nesting -- hooks
/// that yield ever-fresh subclasses, which no circular marker can catch --
/// dies by `RecursionError` when the interpreter's recursion budget runs out.
/// An iterative walk would otherwise descend forever, so it counts its
/// protocol frames against the same budget (`>` boundary, same error class).
/// EXACT containers are uncapped by the interpreter budget but bounded by
/// [`MAX_TOTAL_DEPTH`] and [`MAX_WALK_NODES`] instead.
pub(crate) fn check_protocol_depth(protocol_depth: usize, recursion_cap: usize) -> PyResult<()> {
    if protocol_depth >= recursion_cap {
        return Err(PyRecursionError::new_err(
            "maximum recursion depth exceeded while walking a subclass container",
        ));
    }
    Ok(())
}

/// The offending object's type name, for a walk's own-worded `TypeError`s
/// (`bytes`, `complex`, a user class): the name callers would recognise from
/// the message.
pub(crate) fn type_name(obj: &Bound<'_, PyAny>) -> String {
    obj.get_type()
        .name()
        .and_then(|name| name.to_str().map(str::to_owned))
        .unwrap_or_else(|_| "unknown".to_owned())
}
