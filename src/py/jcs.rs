//! `tors.canonical_json_jcs` and `tors.content_hash(..., spec="jcs")`: the
//! pyo3 bindings whose GIL-held walk materializes an owned [`JcsValue`]
//! tree, and whose one `py.detach` emits the RFC 8785 canonical form or
//! streams it into SHA-256.
//!
//! # The walk (GIL-held, iterative, the standard arg-walk class)
//!
//! The walk visits every node of the object tree under the GIL, building an
//! owned [`JcsValue`] tree: one `String` copy per str and per object key (the
//! standard str-in borrow, `to_str`, plus the copy an owned tree needs), one
//! i64 read per int, one `f64` read per float. That is the call's GIL-held
//! residue: O(tree), the same class [`super::canon`] pays, and
//! `tests/test_gil_release.py` pins both surfaces' bands at 12 MiB. The
//! alternative -- walking under the detach -- is impossible by construction:
//! every step is a CPython API call, and the emitter plus the SHA-256 (the
//! byte-heavy half of the call) already run detached.
//!
//! SUBCLASS HOOKS RUN TO COMPLETION UNDER THE GIL: a dict subclass's
//! `.items()` and a list/tuple subclass's `__iter__` are interpreter calls
//! the walk must drive to completion before the child walk begins. A hook
//! yielding an unbounded stream therefore holds the GIL until the
//! per-container cap (`MAX_PROTOCOL_ITEMS`) aborts it with `ValueError` --
//! bounded, never silent, never infinite. Treat these bindings as
//! trusted-input-only for subclass instances with attacker-controlled hooks,
//! the same posture `json.dumps` itself has (it materializes unboundedly and
//! would spin forever).
//!
//! UNTRUSTED-INPUT CEILING: exact containers nest without consulting the
//! interpreter's recursion budget, so the walk enforces the shared
//! object-walk ceilings (`MAX_TOTAL_DEPTH` open frames and `MAX_WALK_NODES`
//! visited objects, in `src/py/object_walk.rs`). Past either cap the walk
//! raises `RecursionError` (depth) or `ValueError` (node count) instead of
//! growing the owned tree without bound. The walk is ITERATIVE (an explicit
//! frame stack), so any tree the interpreter can hold walks without touching
//! the call stack.
//!
//! # Subclass containers: content, not storage
//!
//! A non-exact `dict` is read through its OVERRIDABLE `.items()` --
//! UNCONDITIONALLY, even when its concrete storage is empty: JCS is about the
//! content a mapping yields, so a subclass that hides, fakes, reorders, or
//! synthesizes entries canonicalizes what it yields (and a subclass that
//! repeats a key name is refused by the emitter's duplicate-key rule, which a
//! real dict cannot trigger). A non-exact `list`/`tuple` is read through its
//! `__iter__`, materialized before any child is visited. EXACT instances read
//! their concrete storage. `list` and `tuple` serialize identically as
//! `[...]`, so equal-value containers of either kind canonicalize the same.
//!
//! # Leaves and keys: the boundary rules
//!
//! - `None`, `bool`, `int`, `float`, `str`, `list`, `tuple`, `dict` (and
//!   subclasses) are accepted; anything else raises `TypeError` naming the
//!   type.
//! - `bool` is checked before `int` (`bool` IS an `int` in Python) and emits
//!   `true`/`false`.
//! - An `int` must be an I-JSON safe integer,
//!   [`JCS_MIN_SAFE_INT`]..=[`JCS_MAX_SAFE_INT`]; anything outside raises
//!   `ValueError`, including `±2^53` and arbitrary-precision integers.
//! - A non-finite `float` raises `ValueError` (JSON has no spelling for it).
//! - A `str` key is required: a non-`str` key raises `TypeError`, the walk's
//!   boundary (RFC 8785 objects have string names, so there is no key
//!   coercion to spell).
//! - A lone surrogate anywhere (value or key) raises `UnicodeEncodeError`
//!   from the standard `to_str` borrow: RFC 8785 has no escape for one, so
//!   failing closed is the crate-wide str boundary, not a divergence lane.
//! - A circular reference raises `ValueError`; the shared active-ancestor
//!   markers enter at container entry and leave at completion, so a shared
//!   sibling is fine and only a true cycle raises.
//!
//! # Where each rule is enforced
//!
//! The Python-visible refusals above happen in the walk, so the error a
//! caller sees is the first bad leaf in traversal order. The RFC 8785 rules
//! that belong to the wire format -- duplicate key names, and the emitter's
//! own re-check of finite floats and safe integers -- live in
//! [`crate::jcs_impl`] and surface from the detached emission; every
//! [`JcsError`] maps to a `ValueError` carrying its message, so no refusal
//! masquerades as a successful canonical form.

use std::collections::HashSet;

use pyo3::exceptions::{PyRecursionError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBool, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};

use crate::jcs_impl::{JCS_MAX_SAFE_INT, JCS_MIN_SAFE_INT, JcsError, JcsValue};
use crate::py::object_walk::{
    MAX_TOTAL_DEPTH, MAX_WALK_NODES, check_protocol_depth, enter_marker, exit_marker, pull_bounded,
    recursion_limit, type_name,
};

/// The Python entry point a walk error names, so a message reads as the
/// function the caller invoked (both surfaces share the walk).
const CANONICAL_SURFACE: &str = "canonical_json_jcs()";
/// The `content_hash(..., spec="jcs")` spelling of the same surface name.
const HASH_SURFACE: &str = "content_hash()";

/// The `ValueError` an integer outside the I-JSON safe range raises.
///
/// An `i64` echoes its value (bounded decimal spelling). An
/// arbitrary-precision integer is named by width instead: spelling it can
/// itself fail on the interpreter's int-to-str digit limit, which would
/// replace the real refusal with an unrelated conversion error.
fn unsafe_integer_error(value: Option<i64>) -> PyErr {
    PyValueError::new_err(match value {
        Some(value) => JcsError::UnsafeInteger(value).to_string(),
        None => format!(
            "JCS integers must be within the I-JSON safe range \
             {JCS_MIN_SAFE_INT}..={JCS_MAX_SAFE_INT}, not an integer needing more than 64 bits"
        ),
    })
}

fn value_type_error(obj: &Bound<'_, PyAny>, surface: &str) -> PyErr {
    PyTypeError::new_err(format!(
        "{surface} values must be str, int, float, bool, None, list, tuple, or dict, not {}",
        type_name(obj)
    ))
}

/// One leaf's [`JcsValue`], or `None` for the containers the frame machine
/// handles. The classification order puts the `None`/`True`/`False`
/// singletons first, then the scalar types (`bool` before `int`, because
/// `bool` IS an `int`), then the containers.
fn walk_leaf(obj: &Bound<'_, PyAny>, surface: &str) -> PyResult<Option<JcsValue>> {
    if obj.is_none() {
        return Ok(Some(JcsValue::Null));
    }
    if let Ok(flag) = obj.cast::<PyBool>() {
        return Ok(Some(JcsValue::Bool(flag.is_true())));
    }
    if let Ok(long) = obj.cast::<PyInt>() {
        let Ok(value) = long.extract::<i64>() else {
            return Err(unsafe_integer_error(None));
        };
        if !(JCS_MIN_SAFE_INT..=JCS_MAX_SAFE_INT).contains(&value) {
            return Err(unsafe_integer_error(Some(value)));
        }
        return Ok(Some(JcsValue::Int(value)));
    }
    if let Ok(float) = obj.cast::<PyFloat>() {
        // Same `?` discipline as the key borrow below: never silently
        // coerce an extraction failure into a NaN.
        let value = float.extract::<f64>()?;
        if !value.is_finite() {
            return Err(PyValueError::new_err(JcsError::NonFiniteFloat.to_string()));
        }
        return Ok(Some(JcsValue::Float(value)));
    }
    if let Ok(text) = obj.cast::<PyString>() {
        // A lone surrogate fails here with UnicodeEncodeError, the
        // crate-wide str-borrow boundary.
        return Ok(Some(JcsValue::Str(text.to_str()?.to_owned())));
    }
    if obj.cast::<PyDict>().is_ok() || obj.cast::<PyList>().is_ok() || obj.cast::<PyTuple>().is_ok()
    {
        return Ok(None); // a container: the frame machine's job
    }
    Err(value_type_error(obj, surface))
}

/// One object key's content: RFC 8785 objects have `str` keys only, so a
/// non-`str` key is a `TypeError` and a lone surrogate in a `str` key raises
/// `UnicodeEncodeError` from the borrow (`str` subclasses are read through
/// the same borrow, so an overridden `__str__` cannot rewrite a key).
fn key_string(key: &Bound<'_, PyAny>, surface: &str) -> PyResult<String> {
    match key.cast::<PyString>() {
        Ok(text) => Ok(text.to_str()?.to_owned()),
        Err(_) => Err(PyTypeError::new_err(format!(
            "{surface} keys must be str, not {}",
            type_name(key)
        ))),
    }
}

/// A dict's `(key, value)` pairs in producer order. An EXACT dict reads its
/// concrete storage; a SUBCLASS calls the overridable `.items()`
/// unconditionally (see the module docs: JCS reads what a mapping yields,
/// empty concrete storage included). Protocol pair shapes are validated
/// here; keys are borrowed lazily at frame-pull time so a bad value raises
/// before any later pair's bad key, depth-first in producer order.
fn dict_pairs<'py>(
    obj: &Bound<'py, PyAny>,
    dict: &Bound<'py, PyDict>,
    protocol: bool,
    surface: &str,
) -> PyResult<Vec<(Bound<'py, PyAny>, Bound<'py, PyAny>)>> {
    if !protocol {
        return Ok(dict.iter().collect());
    }
    let items = pull_bounded(obj.call_method0("items")?.try_iter()?, surface)?;
    let mut pairs: Vec<(Bound<'py, PyAny>, Bound<'py, PyAny>)> = Vec::with_capacity(items.len());
    for item in items {
        // A 2-tuple read from concrete storage (`PyTuple_GET_ITEM`
        // semantics), the same gate `content_hash` applies to `.items()`
        // yields, so an overriding `__getitem__` cannot fake a pair.
        let pair = match item.cast::<PyTuple>() {
            Ok(pair) if pair.len() == 2 => pair,
            _ => return Err(PyValueError::new_err("items must return 2-tuples")),
        };
        pairs.push((pair.get_item(0)?, pair.get_item(1)?));
    }
    Ok(pairs)
}

/// A list/tuple's children: exact instances read their concrete storage, a
/// subclass is pulled through its `__iter__` under the shared per-container
/// cap. Both serialize identically, so the two lanes differ only in where
/// the children come from.
fn sequence_children<'py>(
    obj: &Bound<'py, PyAny>,
    protocol: bool,
    surface: &str,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    if protocol {
        return pull_bounded(obj.try_iter()?, surface);
    }
    if let Ok(list) = obj.cast::<PyList>() {
        Ok(list.iter().collect())
    } else {
        Ok(obj
            .cast::<PyTuple>()
            .expect("walk_leaf guarded the tuple arm")
            .iter()
            .collect())
    }
}

/// One open container on the walk's explicit stack. `container` is held for
/// its lifetime (never read after construction): every OPEN container stays
/// referenced for the whole walk, which is also what makes the circular
/// marker set sound -- a marker's pointer is an alive object, so no
/// freed-and-recycled address can false-positive as a cycle. `protocol`
/// marks the subclass lane (the only lane the runaway guard counts).
enum Frame<'py> {
    Seq {
        container: Bound<'py, PyAny>,
        built: Vec<JcsValue>,
        pending: std::vec::IntoIter<Bound<'py, PyAny>>,
        protocol: bool,
    },
    Map {
        container: Bound<'py, PyAny>,
        built: Vec<(String, JcsValue)>,
        open_key: Option<String>,
        pending: std::vec::IntoIter<(Bound<'py, PyAny>, Bound<'py, PyAny>)>,
        protocol: bool,
    },
}

impl Frame<'_> {
    fn container_ptr(&self) -> usize {
        match self {
            Frame::Seq { container, .. } | Frame::Map { container, .. } => {
                container.as_ptr() as usize
            }
        }
    }

    fn is_protocol(&self) -> bool {
        matches!(
            self,
            Frame::Seq { protocol: true, .. } | Frame::Map { protocol: true, .. }
        )
    }

    /// The finished container this frame was building.
    fn into_value(self) -> JcsValue {
        match self {
            Frame::Seq { built, .. } => JcsValue::Array(built),
            Frame::Map { built, .. } => JcsValue::Object(built),
        }
    }
}

/// The whole GIL-held walk: `root` (and every object reachable from it) into
/// one owned [`JcsValue`] tree, iteratively, with active-ancestor cycle
/// markers (entered at container entry, left at completion, so a shared
/// sibling is fine and only a true cycle raises).
///
/// `surface` names the Python entry point in the error messages; both
/// `canonical_json_jcs` and `content_hash(spec="jcs")` call this walk.
fn walk(py: Python<'_>, root: Bound<'_, PyAny>, surface: &str) -> PyResult<JcsValue> {
    let recursion_cap = recursion_limit(py)?;
    let mut protocol_depth: usize = 0;
    let mut nodes: usize = 0;
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut markers: HashSet<usize> = HashSet::new();
    let mut finished: Option<JcsValue> = None;
    let mut to_walk: Option<Bound<'_, PyAny>> = Some(root);

    loop {
        // 1. Deliver finished subtrees upward, cascading through frames that
        //    just completed (their last child arrived).
        while let Some(done) = finished.take() {
            let Some(frame) = stack.last_mut() else {
                return Ok(done); // the root itself completed
            };
            let exhausted = match frame {
                Frame::Seq { built, pending, .. } => {
                    built.push(done);
                    pending.as_slice().is_empty()
                }
                Frame::Map {
                    built,
                    open_key,
                    pending,
                    ..
                } => {
                    let key = open_key
                        .take()
                        .expect("a map value completed with no open key");
                    built.push((key, done));
                    pending.as_slice().is_empty()
                }
            };
            if !exhausted {
                break;
            }
            let frame = stack.pop().expect("just checked non-empty");
            exit_marker(&mut markers, frame.container_ptr());
            if frame.is_protocol() {
                protocol_depth -= 1;
            }
            finished = Some(frame.into_value());
        }

        // 2. Pick the next object to walk: the unwalked root (the first
        //    iteration), or the top frame's next child. A frame with no
        //    children left here was pushed empty (exhausted frames are
        //    popped in step 1): finalize it and loop.
        let next: Option<Bound<'_, PyAny>> = match to_walk.take() {
            Some(obj) => Some(obj),
            None => match stack.last_mut() {
                None => unreachable!("no work, no frames: step 1 returned"),
                Some(Frame::Seq { pending, .. }) => pending.next(),
                Some(Frame::Map {
                    pending, open_key, ..
                }) => match pending.next() {
                    Some((key, value)) => {
                        *open_key = Some(key_string(&key, surface)?);
                        Some(value)
                    }
                    None => None,
                },
            },
        };
        let Some(obj) = next else {
            let frame = stack
                .pop()
                .expect("step 2 with an empty stack is unreachable");
            exit_marker(&mut markers, frame.container_ptr());
            if frame.is_protocol() {
                protocol_depth -= 1;
            }
            finished = Some(frame.into_value());
            continue;
        };

        // 3. Walk it: a leaf completes immediately; a container opens its
        //    frame under the shared ceilings and the runaway guard.
        nodes += 1;
        if nodes > MAX_WALK_NODES {
            return Err(PyValueError::new_err(format!(
                "{surface} argument visits too many objects: refusing an unbounded tree"
            )));
        }
        if let Some(leaf) = walk_leaf(&obj, surface)? {
            finished = Some(leaf);
            continue;
        }
        let protocol = !(obj.is_exact_instance_of::<PyDict>()
            || obj.is_exact_instance_of::<PyList>()
            || obj.is_exact_instance_of::<PyTuple>());
        if protocol {
            check_protocol_depth(protocol_depth, recursion_cap)?;
        }
        // The shared total-depth ceiling (exact + protocol): `stack.len()` is
        // the count of currently open frames, so pushing past it raises
        // instead of materializing an unbounded owned tree GIL-held.
        if stack.len() >= MAX_TOTAL_DEPTH {
            return Err(PyRecursionError::new_err(format!(
                "{surface} nesting exceeds the untrusted-input ceiling"
            )));
        }
        enter_marker(&mut markers, &obj, surface)?;
        let remaining = MAX_WALK_NODES.saturating_sub(nodes);
        if let Ok(dict) = obj.cast::<PyDict>() {
            let pairs = dict_pairs(&obj, dict, protocol, surface)?;
            if protocol {
                protocol_depth += 1;
            }
            stack.push(Frame::Map {
                container: obj,
                built: Vec::with_capacity(pairs.len().min(remaining)),
                open_key: None,
                pending: pairs.into_iter(),
                protocol,
            });
        } else {
            let children = sequence_children(&obj, protocol, surface)?;
            if protocol {
                protocol_depth += 1;
            }
            stack.push(Frame::Seq {
                container: obj,
                built: Vec::with_capacity(children.len().min(remaining)),
                pending: children.into_iter(),
                protocol,
            });
        }
    }
}

/// Emits `tree` off the GIL and tears it down there too: the emitted bytes
/// (a canonical string, or the digest) are the only thing that comes back,
/// so a deep tree's iterative `Drop` never holds the GIL after the emitter
/// has finished. Every RFC 8785 refusal is a `ValueError` carrying the
/// [`JcsError`] message.
fn emit_off_gil<T: Send>(
    py: Python<'_>,
    tree: JcsValue,
    emit: fn(&JcsValue) -> Result<T, JcsError>,
) -> PyResult<T> {
    py.detach(move || {
        let result = emit(&tree).map_err(|err| err.to_string());
        drop(tree);
        result
    })
    .map_err(PyValueError::new_err)
}

/// `tors.canonical_json_jcs(obj)`: the RFC 8785 (JSON Canonicalization
/// Scheme) canonical JSON text of `obj`, as UTF-8 `str`.
///
/// The canonical form is the byte string a signing or content-addressing
/// peer must reproduce exactly: strings as raw UTF-8 with only the JSON-forced
/// escapes (no `ensure_ascii`, no Unicode normalization, `/` and `U+007F`
/// verbatim, valid noncharacters verbatim), numbers as ECMA-262
/// `Number::toString` spells a finite double (so `-0.0` is `0`, `1e20` is
/// `100000000000000000000`, and `1e-7` is `1e-7`), integers only inside the
/// I-JSON safe range `-(2**53 - 1)..=2**53 - 1`, and object keys sorted by
/// UTF-16 code unit (a supplementary character sorts before a high-BMP one:
/// `U+1F600` before `U+E000`), with compact separators and no whitespace.
///
/// Accepted leaves are `str`, `int`, `float`, `bool`, and `None`;
/// containers are `list`, `tuple` (both serialize as `[...]`), and `dict`
/// (and their subclasses, read through the overridable hooks: `.items()` for
/// a dict subclass, `__iter__` for a list/tuple subclass). Everything else
/// raises `TypeError` naming the type. `NaN`/`±Infinity`, integers outside
/// the safe range, duplicate key names, and circular references raise
/// `ValueError`; a lone surrogate (value or key) raises
/// `UnicodeEncodeError`.
///
/// Bounds (generic messages, no cap values leaked): subclass hooks run to
/// completion under the GIL and abort past the per-container cap; nesting
/// aborts past the shared untrusted-input ceiling. Treat the call as
/// trusted-input-only for subclass hooks and for depth beyond ~10-20k frames
/// or breadth beyond ~200-500k visited objects, the same posture
/// `json.dumps` itself has.
///
/// GIL model: the object walk runs under the GIL (the standard arg-walk
/// class, O(tree)); canonical-form emission, including number spelling, and
/// the owned tree's teardown run under one `py.detach`.
#[pyfunction]
pub fn canonical_json_jcs(py: Python<'_>, obj: Bound<'_, PyAny>) -> PyResult<String> {
    let tree = walk(py, obj, CANONICAL_SURFACE)?;
    emit_off_gil(py, tree, crate::jcs_impl::canonical_string)
}

/// The `spec="jcs"` half of `tors.content_hash`: the RFC 8785 canonical
/// bytes streamed straight into SHA-256, with no intermediate canonical
/// buffer (see [`canonical_json_jcs`] for the accepted shapes and refusals,
/// and `tests/test_jcs.py` for the digest contract, which is
/// `sha256(canonical_json_jcs(obj).encode("utf-8"))` for every accepted
/// tree).
pub(crate) fn content_hash_jcs(py: Python<'_>, obj: Bound<'_, PyAny>) -> PyResult<String> {
    let tree = walk(py, obj, HASH_SURFACE)?;
    emit_off_gil(py, tree, crate::jcs_impl::digest_hex)
}
