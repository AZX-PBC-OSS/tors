"""Collected before every test module (pytest loads this conftest first): the
stale-shadow guard and the project's Hypothesis profile.

The Hypothesis profile: Hypothesis's default per-example deadline (200 ms) is
a wall-clock contract on *example execution*, but the first example of a
property test in a fresh process also pays one-time costs that no example's
own work should be charged for (the first crypto/extension call, cold code
and data caches). That is the shape observed in
``tests/test_hash.py::TestDifferentialParity``: 301 ms on the first call, then
0.02 ms on the identical re-run, which Hypothesis reports as ``FlakyFailure``
because it cannot tell a slow example from a slow process. Registering one
``deadline=None`` profile here fixes that class once, at the root, so new
modules need not repeat ``deadline=None``, while existing per-test
``deadline=None`` clauses remain harmless protective overrides if an operator
selects another ``HYPOTHESIS_PROFILE``; a test that genuinely asserts
a wall-clock contract states it in the body under the ``timing`` marker, whose
lane the default suite excludes. An operator-supplied ``HYPOTHESIS_PROFILE``
still wins, and a per-test ``@settings(deadline=...)`` still overrides the
profile.

The stale-shadow guard: an early non-abi3 ``maturin develop``
leaves ``python/tors/_tors.cpython-*.so`` (or
``tors-documents/python/tors_documents/_tors_documents.cpython-*.so``) sitting
next to the fresh ``.abi3.so`` artifact, and CPython's extension-suffix order
binds the version-specific binary first, so a plain ``pytest`` silently tests
an old extension while collection looks healthy. This guard fails collection
loudly instead for ``tors._tors`` and, when installed,
``tors_documents._tors_documents``: under the canonical import the module's
``__file__`` is the abi3 artifact; a version-specific shadow makes it end in
something else, which is exactly what is asserted.

The fix, named in the failure message: remove the stale ``*.cpython-*.so``
shadow (or run ``make dev``, which removes such shadows before reinstalling,
leaving only fresh abi3 extensions).

The guard's design note: a harness that preloads the abi3 extension under the
``tors._tors`` name (importlib straight from ``_tors.abi3.so``, before any
``import tors``) passes this guard by construction: preloading is binding
the abi3 build, and the guard's job is to make every other invocation
resolve the abi3 artifact too.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import ModuleType

from hypothesis import settings

import tors._tors as _tors

settings.register_profile("tors", deadline=None)
settings.load_profile(os.getenv("HYPOTHESIS_PROFILE", "tors"))

try:
    import tors_documents._tors_documents as _tors_documents
except ModuleNotFoundError as exc:
    if exc.name != "tors_documents":
        raise
    _tors_documents = None


def _check_abi3_extension(
    module: ModuleType,
    module_name: str,
    stem: str,
    expected_path: str,
    shadow_glob: str,
) -> None:
    file_path = getattr(module, "__file__", None)
    path_str = str(file_path or "")
    if sys.platform == "win32":
        is_abi3 = Path(path_str).name == f"{stem}.pyd"
    else:
        is_abi3 = path_str.endswith(".abi3.so")
    if not is_abi3:
        raise AssertionError(
            f"{module_name} resolved to {file_path!r}: a "
            "version-specific (non-abi3) extension, i.e. a STALE SHADOW outranking "
            f"the fresh {expected_path} (CPython's extension-suffix order "
            f"binds {stem}.cpython-*.so first, so tests in this run would "
            f"execute against an old extension). Fix: rm {shadow_glob} "
            "(or `make dev`, which removes such shadows before reinstalling), "
            "then re-run."
        )


_check_abi3_extension(
    _tors,
    "tors._tors",
    "_tors",
    "python/tors/_tors.abi3.so",
    "python/tors/_tors.cpython-*.so",
)
if _tors_documents is not None:
    _check_abi3_extension(
        _tors_documents,
        "tors_documents._tors_documents",
        "_tors_documents",
        "tors-documents/python/tors_documents/_tors_documents.abi3.so",
        "tors-documents/python/tors_documents/_tors_documents.cpython-*.so",
    )
