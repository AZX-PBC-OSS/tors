"""The peak-RSS policy shared by the disposable-child memory probes.

The memory ceilings (tests/test_documents_read_bounds.py,
test_documents_resource_bounds.py, test_memory_spike_guards.py,
test_minhash.py, test_near_dup.py, test_lsh.py, test_ground_sentences.py,
test_chunk_to_budget.py) are pinned by running the call
in a disposable child and bounding the child's peak RSS. The only peak
source those bounds can judge is the Linux procfs ``VmHWM`` line: kB-scaled,
peak-RSS-since-start, and the child's own. The documented fallback,
``resource.getrusage(...).ru_maxrss``, is a fork-inherited watermark — it
reports the pytest parent's peak as readily as the child's, and in bytes on
Darwin rather than kB — so a bound read from it judges a measurement the
host cannot make.

On a procfs-less host the children therefore report the ``ru_maxrss``
reading WITH its source, and the parent skips the bound — never the
behavioural assertions in the same child — with ``skip_unmeasurable_peak``.
The Linux leg gates every bound. The documents probes apply the same policy
inline (tests/test_documents_resource_bounds.py ``_hwm_kb``).
"""

from __future__ import annotations

from pathlib import Path

import pytest

#: True exactly where the procfs ``VmHWM`` line exists — the hosts whose
#: peak-RSS bounds are judgeable at all.
PROCFS_HWM = Path("/proc/self/status").exists()

#: The child-side peak reader, spliced into the probe templates. Returns
#: ``(peak_kib, source)``; ``source`` is ``"VmHWM"`` exactly where the bound
#: is judgeable, ``"ru_maxrss"`` elsewhere (the value is unit-ambiguous off
#: Linux and the parent skips instead of judging it).
CHILD_PEAK_KIB = """\
def _peak_kib():
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]), "VmHWM"
    except OSError:
        pass
    try:
        import resource
    except ImportError:
        return 0, "unavailable"
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, "ru_maxrss"
"""


def skip_unmeasurable_peak(source: str) -> None:
    """Skip the peak-RSS bound when the child's source is not procfs VmHWM.

    Call after the child's behavioural assertions have been checked: the
    bound is the only half this skips.
    """
    if source != "VmHWM":
        pytest.skip(
            "peak RSS is only measurable where /proc/self/status exists: this "
            "host's child fell back to ru_maxrss (a fork-inherited watermark "
            "that reports the parent's peak, in bytes on Darwin): the Linux "
            "leg gates the bound"
        )
