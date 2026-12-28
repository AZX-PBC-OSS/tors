"""The oxide zip-audit hostility pins: the audit that gates
``backend="oxide"`` decides a container's fate from its central
directory, and every field of those end-of-directory records is
attacker-controlled. This file pins the divergence families the audit
was rewritten to close, each red-first where the pre-fix behavior was
measured on this tree (VmHWM read inside the probe children, quiet box,
2026-09-16), plus the refusal shapes the audit must keep refusing and
the benign shapes it must keep converting.

The three measured pre-fix bypasses (each a ~600 KiB docx that CONVERTED
on ``backend="oxide"`` at ~2.13 GiB peak RSS in ~1.3 s, 600 MiB inflated
across two 300 MiB parts, both far under office_oxide's own 512 MiB
per-part cap; post-fix each refuses in ~0.02-0.05 s at the ~18 MiB child
baseline):

- **the count fields**: the engine's zip reader counts central-directory
  records from the EOCD's *on-this-disk* field (zip 9.9's
  CentralDirectoryInfo reads that field, not the total-entries field),
  while the audit counted from the total. An EOCD declaring 1 total
  entry against 5 on-this-disk passed the audit on the one small record
  while the engine walked all five, two of them bombs. The reverse, a
  total of 0 against 5 on-this-disk, passed the audit as an *empty*
  archive while the engine's early-accept walked the five records.
- **the trailing directory**: a total of 0 makes the engine accept the
  EOCD with no first-record search, its directory start clamped to the
  declared offset (saturating arithmetic), so records planted AFTER the
  end record are walked by the engine and were never walked by an audit
  that returned an empty pass at the sight of a zero count.
- **the zip64 locator fallback**: a parseable EOCD64 locator puts the
  engine's candidate on a HARD zip64 branch: it searches forward from
  the locator's declared record offset and rejects the whole end record
  when no EOCD64 record is found, falling back to an EARLIER end-record
  signature. The audit treated zip64 as optional enrichment (zip32
  values stand when the record does not resolve), so a last end record
  with a sentinel cd-size, a parseable locator pointing at no record,
  and honest small zip32 values passed the audit while the engine fell
  back to the earlier, honest, two-bomb end record.

The rewrite mirrors the reader's resolution field for field (count from
on-this-disk unioned with the total, the empty-archive early accept, the
first-signature search and its prepend delta, the hard zip64 branch and
its arithmetic) and UNIONS the records of every end-record candidate
that resolves, not just the one the reader would pick: a reader that
rejects a candidate for any reason this mirror does not reproduce (a
known extra field whose content parser errors is the residual family)
falls back to an earlier signature whose records are already in the
union, already bounded. Two more functional bugs the rewrite closed are
pinned here as conversions: the prepend search anchored on the
signature's last byte and then matched AT it (a match no real signature
can satisfy), so every prepended container died unauditable, and a
record walk bounded by the end record's position instead of the end of
file rejected the trailing-directory shape the engine accepts.

The remaining pins are the audit's standing refusals (encrypted parts,
unsupported compression methods, unreadable local headers, degenerate
directories, a local header disagreeing with its directory record), its
standing conversions (a legitimate zip64 archive,
a prepended container, an embedded zip stored as a part), and the signature
floods: decoy end records
planted over a dense run of central-directory or zip64-end signatures
must resolve exactly as they do on a clean archive, so the flood neither
hides a bomb nor changes the directory the audit and the reader agree
on. The shapes a real writer can produce must keep converting while the
hostile ones stay refused.

Two assembled pins complete the file. The varying-delta failure flood now
dies at the bounded directory-state memo cap instead of growing the memo
with walked records: refused identically by the conversion and macro
inspection surfaces on both ``data=`` and ``path=`` entries, answered
``None`` by sniffing on both entries, and measured bounded in disposable
children. And a stored part whose declared compressed span runs past the
end of the container is refused identically by the conversion, macro
inspection, and image extraction surfaces on both input entries, while
bounded sniffing still classifies the readable metadata it can see.
"""

from __future__ import annotations

import struct
import subprocess
import sys
import zlib
from functools import cache, lru_cache
from pathlib import Path

import pytest
from tors_documents import Format, document_images, has_macros, sniff, to_text

# The RSS ceiling these pins encode, the same number the resource-bounds
# file carries: ~20x above the ~19-20 MiB refusal/conversion baseline of
# a probe child, ~5x below the measured pre-fix red (~2.1e6 kB).
_BOMB_RSS_CAP_KB = 400_000

_META = (
    (
        b"[Content_Types].xml",
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        b'<Default Extension="rels" ContentType='
        b'"application/vnd.openxmlformats-package.relationships+xml"/>'
        b'<Default Extension="xml" ContentType="application/xml"/>'
        b'<Override PartName="/word/document.xml" ContentType='
        b'"application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        b'.main+xml"/>'
        b'<Override PartName="/word/header1.xml" ContentType='
        b'"application/vnd.openxmlformats-officedocument.wordprocessingml.header'
        b'+xml"/></Types>\n',
    ),
    (
        b"_rels/.rels",
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" Type='
        b'"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"'
        b' Target="word/document.xml"/></Relationships>\n',
    ),
    (
        b"word/_rels/document.xml.rels",
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" Type='
        b'"http://schemas.openxmlformats.org/officeDocument/2006/relationships/header"'
        b' Target="header1.xml"/></Relationships>\n',
    ),
)
_WRAPS = {
    b"word/document.xml": (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b"<w:body><w:p><w:r><w:t>",
        b"</w:t></w:r></w:p></w:body></w:document>",
    ),
    b"word/header1.xml": (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        b'<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b"<w:p><w:r><w:t>",
        b"</w:t></w:r></w:p></w:hdr>",
    ),
}


class _Entry:
    """One hand-rolled zip entry: the bytes and the lies are the test's
    to choose (declared sizes, compression method, flags, extra fields,
    header offsets), because the audit's job is exactly to not trust
    them."""

    def __init__(
        self,
        name: bytes,
        body: bytes,
        *,
        method: int = 8,
        declare: int | None = None,
        cd_extra: bytes = b"",
        header_override: int | None = None,
        flags: int = 0,
        comp_override: bytes | None = None,
    ) -> None:
        if comp_override is not None:
            comp = comp_override
        elif method == 8:
            co = zlib.compressobj(9, zlib.DEFLATED, -15)
            comp = co.compress(body) + co.flush()
        else:
            comp = body
        self.name = name
        self.comp = comp
        self.crc = zlib.crc32(body) & 0xFFFFFFFF
        self.usize = declare if declare is not None else len(body)
        self.csize = len(comp)
        self.method = method
        self.cd_extra = cd_extra
        self.header_override = header_override
        self.flags = flags


def _meta_entries() -> list[_Entry]:
    return [_Entry(n, m, method=0) for n, m in _META]


def _small_document() -> _Entry:
    prefix, suffix = _WRAPS[b"word/document.xml"]
    return _Entry(b"word/document.xml", prefix + b"hello" + suffix, method=0)


_MIB = 1024 * 1024

@cache
def _deflated_zeros(name: bytes, size: int, declare: int, level: int = 1) -> _Entry:
    """One part whose stream inflates to `size` zero bytes while declaring
    `declare`: the shape that makes the audit's actual pass do the work. The
    payload is streamed through `zlib` in megabyte blocks, so neither
    building the fixture nor auditing it ever holds `size` bytes of
    content. `level` 1 compresses at a few hundred times (the repetitive-XML
    shape under the ratio heuristic); level 9 reaches zeros' ~1,032x, the
    shape the ratio heuristic exists to stop."""
    compressor = zlib.compressobj(level, zlib.DEFLATED, -15)
    compressed = bytearray()
    remaining = size
    block = bytes(_MIB)
    while remaining:
        chunk = min(remaining, len(block))
        compressed += compressor.compress(block[:chunk])
        remaining -= chunk
    compressed += compressor.flush()
    return _Entry(name, b"", method=8, declare=declare, comp_override=bytes(compressed))


@lru_cache(maxsize=1)
def _bomb_entries() -> list[_Entry]:
    """Two 300 MiB parts declaring 1,000 uncompressed bytes each (600 MiB
    total), built once and shared by every bomb pin. Entry size
    declarations are attacker-controlled; office_oxide 0.1.17 enforces
    per-part/ratio caps and a 2 GiB package-wide account, while tors's
    second audit pass independently enforces a stricter 512 MiB total
    ceiling before parsing."""
    out = []
    for name in (b"word/document.xml", b"word/header1.xml"):
        prefix, suffix = _WRAPS[name]
        payload = prefix + b"x" * (300 * 1024 * 1024 - len(prefix) - len(suffix)) + suffix
        out.append(_Entry(name, payload, declare=1000))
    return out


def _assemble(
    entries: list[_Entry],
    *,
    on_disk: int | None = None,
    total: int | None = None,
    cd_offset_override: int | None = None,
    cd_size_override: int | None = None,
    trailing_central: bool = False,
    comment: bytes = b"",
) -> bytes:
    """Locals, then the central directory, then the end record: every
    count/offset/size the audit consumes is a keyword away from a lie."""
    out = bytearray()
    offsets = []
    for e in entries:
        offsets.append(len(out))
        out += (
            b"PK\x03\x04"
            + struct.pack("<HHHHH", 20, e.flags, e.method, 0, 0)
            + struct.pack("<III", e.crc, e.csize, e.usize)
            + struct.pack("<HH", len(e.name), 0)
            + e.name
            + e.comp
        )
    central = bytearray()
    for e, off in zip(entries, offsets, strict=True):
        header = e.header_override if e.header_override is not None else off
        central += (
            b"PK\x01\x02"
            + struct.pack("<HHHHHH", 20, 20, e.flags, e.method, 0, 0)
            + struct.pack("<III", e.crc, e.csize, e.usize)
            + struct.pack("<HHHHHII", len(e.name), len(e.cd_extra), 0, 0, 0, 0, header)
            + e.name
            + e.cd_extra
        )
    n = len(entries)
    on_disk = n if on_disk is None else on_disk
    total = n if total is None else total
    cd_size = len(central) if cd_size_override is None else cd_size_override
    if trailing_central:
        # the end record FIRST, the directory after it: the engine's
        # total-is-zero early accept clamps its directory start to the
        # declared offset, so the trailing records are the ones it walks
        cd_offset = cd_offset_override if cd_offset_override is not None else len(out) + 22
        return bytes(out + (
            b"PK\x05\x06"
            + struct.pack("<HHHHIIH", 0, 0, on_disk, total, cd_size, cd_offset, 0)
        ) + central)
    cd_offset = len(out) if cd_offset_override is None else cd_offset_override
    return bytes(out + central + (
        b"PK\x05\x06"
        + struct.pack("<HHHHIIH", 0, 0, on_disk, total, cd_size, cd_offset, len(comment))
        + comment
    ))


def _zip64_wrap(entries: list[_Entry], *, lying_cd_offset: int | None = None) -> bytes:
    """A full zip64 footer over honest locals and directory: the EOCD64
    record, its locator, then an all-sentinel zip32 end record. Offsets
    are zip-relative (no prepend), the record's size field is the
    spec-honest 44, and the locator names the record's own position."""
    out = bytearray()
    offsets = []
    for e in entries:
        offsets.append(len(out))
        out += (
            b"PK\x03\x04"
            + struct.pack("<HHHHH", 20, e.flags, e.method, 0, 0)
            + struct.pack("<III", e.crc, e.csize, e.usize)
            + struct.pack("<HH", len(e.name), 0)
            + e.name
            + e.comp
        )
    central = bytearray()
    for e, off in zip(entries, offsets, strict=True):
        header = e.header_override if e.header_override is not None else off
        central += (
            b"PK\x01\x02"
            + struct.pack("<HHHHHH", 20, 20, e.flags, e.method, 0, 0)
            + struct.pack("<III", e.crc, e.csize, e.usize)
            + struct.pack("<HHHHHII", len(e.name), len(e.cd_extra), 0, 0, 0, 0, header)
            + e.name
            + e.cd_extra
        )
    n = len(entries)
    cd_offset = len(out)
    eocd64_pos = cd_offset + len(central)
    record = b"PK\x06\x06" + struct.pack(
        "<QHHIIQQQQ",
        44,
        45,
        45,
        0,
        0,
        n,
        n,
        len(central),
        lying_cd_offset if lying_cd_offset is not None else cd_offset,
    )
    locator = b"PK\x06\x07" + struct.pack("<IQI", 0, eocd64_pos, 1)
    eocd32 = b"PK\x05\x06" + struct.pack(
        "<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0
    )
    return bytes(out + central + record + locator + eocd32)


def _two_eocd_bomb(*, locator_sig: bool = True, sentinel: bool = True) -> bytes:
    """The locator-fallback shape: an honest two-bomb archive's locals and
    directory, its honest end record, then a small directory, a locator,
    and a LAST end record the engine must hard-reject (its locator
    parses, its sentinel cd-size forces the zip64 branch, and no EOCD64
    record is findable) so it falls back to the earlier bomb record."""
    ents = _meta_entries() + _bomb_entries()
    honest = _assemble(ents)
    eocd_pos = honest.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", honest, eocd_pos + 16)[0]
    cd_size = struct.unpack_from("<I", honest, eocd_pos + 12)[0]
    bomb_core = honest[:eocd_pos]
    small = _assemble(_meta_entries())
    seocd = small.rfind(b"PK\x05\x06")
    small_central = small[struct.unpack_from("<I", small, seocd + 16)[0] : seocd]
    eocd1 = b"PK\x05\x06" + struct.pack(
        "<HHHHIIH", 0, 0, len(ents), len(ents), cd_size, cd_offset, 0
    )
    small_cd_offset = len(bomb_core) + 22
    locator = (
        (b"PK\x06\x07" if locator_sig else b"\x00\x00\x00\x00")
        + struct.pack("<IQI", 0, 0, 1)
    )
    cd_size2 = 0xFFFFFFFF if sentinel else len(small_central)
    eocd2 = b"PK\x05\x06" + struct.pack(
        "<HHHHIIH",
        0,
        0,
        len(_META),
        len(_META),
        cd_size2,
        small_cd_offset,
        0,
    )
    return bytes(bomb_core + eocd1 + small_central + locator + eocd2)


def _signature_pollution(entries: list[_Entry], pollution: bytes) -> bytes:
    """The archive with a stored part carrying `pollution` (a run of
    zip64-end or central-directory signatures), so the part's payload
    becomes the densest signature region a decoy can point at without
    disturbing the real directory."""
    return _assemble([*entries, _Entry(b"junk/pollution.bin", pollution, method=0)])


def _zip64_signature_flood(entries: list[_Entry]) -> bytes:
    """A zip64 flotilla appended after the honest end record: every decoy
    is a locator naming a record offset inside a `PK\\x06\\x06` run
    planted in a stored part, plus the all-sentinel end record that puts
    the reader on the zip64 ladder. No record ever matches a locator, so
    each decoy is the reader's hard rejection and it falls back to the
    honest end record."""
    record = b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, 1, 1, 0, 0)
    blob = bytearray(_signature_pollution(entries, record * 64))
    flood_at = blob.find(b"PK\x06\x06")
    assert flood_at > 0
    for _ in range(200):
        blob += b"PK\x06\x07" + struct.pack("<IQI", 0, flood_at, 1)
        blob += b"PK\x05\x06" + struct.pack(
            "<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0
        )
    return bytes(blob)


def _zip32_signature_flood(entries: list[_Entry]) -> bytes:
    """A zip32 flotilla appended after the honest end record: every decoy
    declares a directory offset four bytes before a `PK\\x01\\x02` run in
    a stored part, so the direct check misses and the prepend search runs
    over the run and stops on its first signature, whose record body no
    walk can parse."""
    pollution = (b"PK\x01\x02" + b"\xff" * 42) * 2
    blob = bytearray(_signature_pollution(entries, pollution))
    flood_at = blob.find(b"PK\x01\x02")
    assert flood_at > 4
    for _ in range(200):
        blob += b"PK\x05\x06" + struct.pack(
            "<HHHHIIH", 0, 0, 1, 1, 0, flood_at - 4, 0
        )
    return bytes(blob)


@lru_cache(maxsize=1)
def _truncated_span_package() -> bytes:
    """A small docx whose ``[Content_Types].xml`` is stored with a declared
    ``compressed_size`` far past every part-read cap and past the end of the
    file: the bytes the reader would inflate are not all there. Built once
    and shared by the truncation-parity pins; the bytes are read-only."""
    huge = 0x7FFFFF00
    ents = _meta_entries()
    ents[0].csize = huge
    ents.append(_small_document())
    return _assemble(ents)


@lru_cache(maxsize=1)
def _failure_flood_package() -> bytes:
    """An archive trailing 5,000 distinct-delta end records, each declaring
    60 records against a real directory of 5 (meta parts, one small document,
    one 1 MiB stored pad): every candidate's record walk dies at the first
    missing record and leaves one distinct ``(base, delta)`` failure entry in
    the directory-state memo, so the memo cap is crossed long before the
    cumulative walked-record budget (which the 1 MiB pad keeps above 45,000
    records). Built once and shared; the bytes are read-only."""
    ents = (
        _meta_entries()
        + [_small_document()]
        + [_Entry(b"junk/pad.bin", b"P" * _MIB, method=0)]
    )
    base = _assemble(ents)
    cd_offset = base.find(b"PK\x01\x02")
    assert cd_offset > _MIB, "the pad must sit before the directory"
    declared = 60
    assert declared > len(ents), "every candidate's walk must fail on a missing record"
    tail = b"".join(
        b"PK\x05\x06"
        + struct.pack("<HHHHIIH", 0, 0, declared, declared, 0, cd_offset - delta, 0)
        for delta in range(5_000, 0, -1)
    )
    return base + tail


_PROBE_CHILD = r"""
import resource, sys, time
from tors_documents import to_text

lane, target = sys.argv[1], sys.argv[2]
t0 = time.perf_counter()
try:
    if lane == "path":
        fmt, text = to_text(path=target, format="docx", backend="oxide")
    else:
        fmt, text = to_text(data=open(target, "rb").read(), format="docx", backend="oxide")
    outcome = f"CONVERTED outlen={len(text)}"
except BaseException as exc:
    outcome = f"{type(exc).__name__}: {str(exc)[:400]}"
elapsed = time.perf_counter() - t0
# VmHWM, not getrusage: a forked child inherits its parent's ru_maxrss
# watermark across execve, so procfs is the only clean peak-RSS signal in
# a probe child; ru_maxrss is the fallback where procfs does not exist.
try:
    hwm = next(l for l in open("/proc/self/status") if l.startswith("VmHWM"))
    hwm_kb, source = int(hwm.split()[1]), "VmHWM"
except OSError:
    hwm_kb, source = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, "ru_maxrss"
print(f"{outcome} elapsed={elapsed:.3f}s hwm={hwm_kb} kB source={source}")
"""


def _probe(
    path: Path, *, lane: str = "data", timeout: float = 60.0
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", _PROBE_CHILD, lane, str(path)],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _assert_refused_or_bounded(done: subprocess.CompletedProcess[str], detail: str) -> None:
    """The audit's contract on a bomb shape: no signal death, and either
    a typed refusal naming the ceiling or a bounded conversion."""
    report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
    assert done.returncode not in (-6, -9, 134, 137), (
        f"the oxide lane died by signal on the hostile zip ({detail}):\n{report}"
    )
    if done.returncode == 0 and "CONVERTED" in done.stdout:
        hwm_line = next(line for line in done.stdout.splitlines() if "hwm=" in line)
        # The ceiling is only measurable where procfs exists: the child's
        # documented `ru_maxrss` fallback reports a fork-inherited watermark
        # (the pytest parent's peak, in bytes on Darwin), so this host skips
        # the measurement with its reason instead of judging a bound it
        # cannot see; the refusal/no-crash contract above still ran, and the
        # Linux leg gates the ceiling.
        if "source=VmHWM" not in hwm_line:
            pytest.skip(
                "peak RSS is only measurable where /proc/self/status exists: this "
                "host's child fell back to ru_maxrss (a fork-inherited watermark "
                "that reports the parent's peak, in bytes): the Linux leg gates "
                "the bound"
            )
        peak = int(hwm_line.split("hwm=")[1].split()[0])
        assert peak < _BOMB_RSS_CAP_KB, (
            f"the hostile zip CONVERTED ({detail}) at {peak} kB peak RSS (pre-fix red: "
            f"~2.13e6 kB); the audit must refuse it or bound the conversion:\n{report}"
        )
    else:
        assert "ValueError" in done.stdout, (
            f"the hostile zip neither converted bounded nor refused with the documented "
            f"ValueError ({detail}):\n{report}"
        )


class TestTheCountFields:
    """The engine counts directory records from the EOCD's on-this-disk
    field; the audit once counted from the total. Both directions of the
    divergence were measured pre-fix as full bypasses (CONVERTED,
    ~2.13 GiB peak RSS, ~1.3 s, from a ~600 KiB input); post-fix both are
    refused at the ~18 MiB child baseline in hundredths of a second, the
    refusal naming the breached ceiling (the 128 MiB per-part ceiling for
    these two 300 MiB parts)."""

    def test_records_beyond_the_total_are_audited(self, tmp_path: Path) -> None:
        """On-this-disk 5, total 1: the engine walked five records (two of
        them 300 MiB bombs) while the audit walked one small one."""
        path = tmp_path / "counts_disagree.docx"
        path.write_bytes(
            _assemble(_meta_entries() + _bomb_entries(), on_disk=5, total=1)
        )
        _assert_refused_or_bounded(
            _probe(path), "on-this-disk 5 against a total of 1, two 300 MiB parts"
        )

    def test_a_zero_total_is_not_an_empty_archive(self, tmp_path: Path) -> None:
        """On-this-disk 5, total 0, the directory planted after the end
        record: the engine's early accept walked the trailing five (the
        audit returned an empty pass at the sight of the zero)."""
        path = tmp_path / "total_zero_trailing.docx"
        path.write_bytes(
            _assemble(
                _meta_entries() + _bomb_entries(),
                on_disk=5,
                total=0,
                trailing_central=True,
            )
        )
        _assert_refused_or_bounded(
            _probe(path), "total 0 against on-this-disk 5, the directory after the end record"
        )


class TestTheLocatorFallback:
    """A parseable EOCD64 locator is a hard branch for the engine: no
    EOCD64 record findable means the whole end record is rejected and an
    EARLIER one wins. The audit once fell back to the zip32 values
    instead, so the last record's small directory passed it while the
    engine fell back to the earlier two-bomb record: measured pre-fix as
    CONVERTED at ~2.13 GiB peak RSS. The union closes the whole family:
    every candidate that resolves is audited, whichever one the reader
    picks."""

    @pytest.mark.parametrize(
        ("locator_sig", "sentinel"),
        [(True, True), (False, True), (True, False)],
        ids=["locator_and_sentinel", "sentinel_only", "locator_only"],
    )
    def test_the_earlier_end_record_is_audited_whichever_wins(
        self, tmp_path: Path, locator_sig: bool, sentinel: bool
    ) -> None:
        """The last end record is engine-rejected in the first cell (the
        locator parses, the sentinel forces zip64, no record is
        findable) and engine-ACCEPTED in the other two (its zip32 values
        walk the small directory): in every cell the audit refuses,
        because the earlier two-bomb record resolves too and its parts
        are in the union."""
        path = tmp_path / "two_end_records.docx"
        path.write_bytes(_two_eocd_bomb(locator_sig=locator_sig, sentinel=sentinel))
        _assert_refused_or_bounded(
            _probe(path), "two end records, the earlier one a two-bomb archive"
        )

    def test_a_zip64_extra_field_size_lie_is_not_trusted(self, tmp_path: Path) -> None:
        """Two 300 MiB parts whose central records carry a full (24-byte)
        zip64 extended-information field declaring 1,000 uncompressed
        bytes, compressed size and header offset honest: the declared lie
        must not bound what a part inflates to. Already refused before
        the rewrite (the extra field's sizes fed the declared pass and
        the re-inflate caught the lie, 2026-09-16, measured ~18.5 MiB):
        pinned here so the zip64 path cannot regress into trusting it."""
        ents = _meta_entries()
        first = _assemble(_meta_entries() + _bomb_entries())
        offsets: dict[bytes, int] = {}
        at = 0
        while True:
            idx = first.find(b"PK\x03\x04", at)
            if idx < 0:
                break
            nlen = struct.unpack_from("<H", first, idx + 26)[0]
            name = bytes(first[idx + 30 : idx + 30 + nlen])
            offsets[name] = idx
            at = idx + 4
        for name in (b"word/document.xml", b"word/header1.xml"):
            prefix, suffix = _WRAPS[name]
            payload = prefix + b"x" * (300 * 1024 * 1024 - len(prefix) - len(suffix)) + suffix
            co = zlib.compressobj(9, zlib.DEFLATED, -15)
            comp = co.compress(payload) + co.flush()
            extra = struct.pack("<HH", 0x0001, 24) + struct.pack(
                "<QQQ", 1000, len(comp), offsets[name]
            )
            ents.append(
                _Entry(
                    name,
                    payload,
                    declare=0xFFFFFFFF,
                    cd_extra=extra,
                    comp_override=comp,
                )
            )
        path = tmp_path / "zip64_extra_lies.docx"
        path.write_bytes(_assemble(ents))
        _assert_refused_or_bounded(_probe(path), "zip64 extra fields declaring 1,000 bytes")


class TestSignatureFloods:
    """A container can carry any number of end-record candidates, and each
    one is resolved the reader's way before it is rejected. Decoys that
    point into a region dense with central-directory or zip64-end
    signatures must therefore resolve exactly as they would on a clean
    archive: the audited union stays the real directory and the reader's
    own fallback still reaches the honest end record (the per-candidate
    equivalence with the pre-index resolver is pinned differentially in
    ``documents_impl``; these are the end-to-end shapes)."""

    def test_a_zip64_signature_flood_still_resolves_the_real_directory(self) -> None:
        """Two hundred locators naming a record offset inside a
        `PK\\x06\\x06` run, each paired with the sentinel end record that
        puts the reader on the zip64 ladder: every decoy is rejected for
        the same reason a clean archive would reject it, the reader falls
        back to the honest end record, and the document still converts."""
        blob = _zip64_signature_flood(_meta_entries() + [_small_document()])
        fmt, text = to_text(data=blob, format="docx", backend="oxide")
        assert fmt == "docx"
        assert "hello" in text

    def test_a_zip32_signature_flood_does_not_hide_a_declared_size_bomb(self) -> None:
        """Two hundred end records whose declared directory offset makes
        the prepend search stop on an unparsable `PK\\x01\\x02` run in a
        stored part: the decoys contribute no records, the real directory
        still resolves, and its two 300 MiB declarations are refused."""
        ents = _meta_entries() + [
            _Entry(b"word/document.xml", b"x" * 64, method=0, declare=300 * 1024 * 1024),
            _Entry(b"word/header1.xml", b"x" * 64, method=0, declare=300 * 1024 * 1024),
        ]
        blob = _zip32_signature_flood(ents)
        with pytest.raises(ValueError, match="decompression limit exceeded"):
            to_text(data=blob, format="docx", backend="oxide")


class TestTheStandingRefusals:
    """The shapes the audit must keep refusing, each in-process (they are
    refusals, not bombs: the audit refuses before the engine runs)."""

    @pytest.mark.parametrize("method", [9, 12, 93], ids=["deflate64", "bzip2", "zstd"])
    def test_unsupported_compression_methods_are_refused_naming_the_method(
        self, method: int
    ) -> None:
        """Deflate64, bzip2 and zstd parts: the audit cannot re-inflate
        them, so the container is refused before the engine can."""
        blob = _assemble(
            _meta_entries() + [_Entry(b"word/document.xml", b"junk", method=method)]
        )
        with pytest.raises(ValueError, match=f"compression method {method}"):
            to_text(data=blob, format="docx", backend="oxide")

    def test_an_encrypted_part_is_refused(self) -> None:
        """The encryption flag: the audit audits the bytes it inflates
        and cannot bound encrypted ones."""
        blob = _assemble(
            _meta_entries() + [_Entry(b"word/document.xml", b"junk", method=0, flags=1)]
        )
        with pytest.raises(ValueError, match="is encrypted"):
            to_text(data=blob, format="docx", backend="oxide")

    def test_a_local_header_inside_another_payload_is_refused(self) -> None:
        """A header offset pointing into another entry's data: the audit
        cannot locate the bytes the reader would inflate there."""
        blob = _assemble(
            _meta_entries()
            + [_Entry(b"word/document.xml", b"junk", method=0, header_override=700)]
        )
        with pytest.raises(ValueError, match="unreadable local header"):
            to_text(data=blob, format="docx", backend="oxide")

    def test_a_directory_offset_past_the_end_of_file_refuses(self) -> None:
        """A declared directory start beyond the file: unauditable, a
        catchable refusal, never a panic on the offset arithmetic."""
        blob = _assemble(
            _meta_entries() + [_small_document()], cd_offset_override=0xFFFFFFF0
        )
        with pytest.raises(ValueError, match="did not parse under this lane"):
            to_text(data=blob, format="docx", backend="oxide")

    def test_a_count_the_directory_cannot_hold_refuses(self) -> None:
        """Both count fields claiming 65,535 records over a three-record
        directory: forged, refused typed."""
        blob = _assemble(_meta_entries() + [_small_document()], on_disk=65535, total=65535)
        with pytest.raises(ValueError):
            to_text(data=blob, format="docx", backend="oxide")

    def test_an_empty_directory_is_the_engine_missing_part_error(self) -> None:
        """A zero-entry archive audits to nothing and converts nowhere:
        the engine's own missing-part refusal is the answer."""
        blob = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 0, 0, 0, 0, 0)
        with pytest.raises(ValueError, match=r"\[Content_Types\]\.xml"):
            to_text(data=blob, format="docx", backend="oxide")

    def test_a_lying_zip64_directory_offset_refuses(self) -> None:
        """An honest zip64 footer whose EOCD64 record declares a
        directory offset of 5: the rebased start lands inside the first
        local header, and the refusal is catchable on either side of the
        seam (the audit's unauditable voice or the engine's own)."""
        blob = _zip64_wrap(_meta_entries() + [_small_document()], lying_cd_offset=5)
        with pytest.raises(ValueError):
            to_text(data=blob, format="docx", backend="oxide")

    def test_method_eight_claimed_over_stored_bytes_fails_typed(self) -> None:
        """A part claiming deflate over raw stored bytes: the audit's
        re-inflate dies on the first block and the engine's own inflate
        dies the same way; either way a typed refusal, never a hang."""
        prefix, suffix = _WRAPS[b"word/document.xml"]
        body = prefix + b"hello" + suffix
        blob = _assemble(
            _meta_entries()
            + [_Entry(b"word/document.xml", body, method=8, comp_override=body)]
        )
        with pytest.raises(ValueError):
            to_text(data=blob, format="docx", backend="oxide")

    def test_data_descriptor_zeroed_sizes_read_nothing(self) -> None:
        """The descriptor flag with zeroed central sizes: the engine takes
        a zero-length compressed stream, so nothing inflates and the
        conversion fails typed on the empty part (or converts that
        emptiness), never on unbounded bytes."""
        ents = _meta_entries() + [_Entry(b"word/document.xml", b"junk", method=0, flags=8)]
        for e in ents:
            e.csize = 0
            e.usize = 0
        blob = _assemble(ents)
        try:
            fmt, text = to_text(data=blob, format="docx", backend="oxide")
            assert len(text) <= len(blob)
        except ValueError:
            pass

    def test_an_eocd_signature_inside_the_comment_is_refused_or_skipped(
        self, tmp_path: Path
    ) -> None:
        """A decoy end-record signature planted in the trailing comment of
        a real zip: its garbage fields must not win the backward scan (the
        engine's own duplicate-count or directory checks refuse it), and
        the real archive must never inflate because of it."""
        real = _assemble(_meta_entries() + [_small_document()])
        blob = real[:-2] + struct.pack("<H", 44) + (
            b"junkjunk" + b"PK\x05\x06" + b"\x11\x22\x33\x44" + b"z" * 34
        )
        path = tmp_path / "decoy_in_comment.docx"
        path.write_bytes(blob)
        done = _probe(path, timeout=30.0)
        _assert_refused_or_bounded(done, "a decoy end-record signature inside the comment")


class TestTheStandingConversions:
    """The shapes a real writer can produce: each must keep CONVERTING
    (the audit's mirror must never be stricter than the reader on a
    legitimate container)."""

    def test_a_legitimate_zip64_archive_converts(self) -> None:
        """The full zip64 footer, honest everywhere: sentinel zip32 end
        record, EOCD64 record of size 44, locator naming the record."""
        blob = _zip64_wrap(_meta_entries() + [_small_document()])
        fmt, text = to_text(data=blob, format="docx", backend="oxide")
        assert "hello" in text

    def test_a_prepended_container_converts(self) -> None:
        """Junk before the zip (the self-extracting shape): the directory
        is found by the first-signature search and every local offset is
        rebased by the same prepend delta. The search once anchored on
        the signature's last byte and matched AT it, a shape no real
        signature satisfies, so every prepended container died
        unauditable (fail-closed, but a conversion the engine could make
        and the audit's own docstring claimed); pinned as the conversion
        it must be."""
        blob = b"#!/bin/sh\nexec java -jar sfx.jar\n" + _assemble(
            _meta_entries() + [_small_document()]
        )
        fmt, text = to_text(data=blob, format="docx", backend="oxide")
        assert "hello" in text

    def test_an_embedded_zip_stored_as_a_part_converts(self) -> None:
        """A whole inner zip stored as one outer part: the inner's
        end-record signature is an earlier candidate the union audits
        too (its records are real, its parts small), and the outer
        archive converts on the candidate the reader picks."""
        inner = _assemble(_meta_entries() + [_small_document()])
        blob = _assemble(
            _meta_entries()
            + [_small_document()]
            + [_Entry(b"word/embedded.docx", inner, method=0)]
        )
        fmt, text = to_text(data=blob, format="docx", backend="oxide")
        assert "hello" in text

    def test_two_entries_sharing_one_local_header_are_refused_by_the_engine(self) -> None:
        """Two directory entries pointing at the same local header (the
        overlapping-span shape) under the SAME name: the local/central
        agreement holds, and the engine refuses the duplicate part name
        itself. Neither side reads an entry twice as some other entry."""
        ents = _meta_entries() + [_small_document(), _Entry(b"word/header1.xml", b"junk", method=0)]
        first = _assemble(ents)
        header_off = None
        at = 0
        while True:
            idx = first.find(b"PK\x03\x04", at)
            if idx < 0:
                break
            nlen = struct.unpack_from("<H", first, idx + 26)[0]
            name = bytes(first[idx + 30 : idx + 30 + nlen])
            if name == b"word/header1.xml":
                header_off = idx
                break
            at = idx + 4
        assert header_off is not None
        blob = _assemble(
            ents
            + [
                _Entry(
                    b"word/header1.xml",
                    b"junk",
                    method=0,
                    header_override=header_off,
                )
            ]
        )
        with pytest.raises(ValueError, match="duplicate part name"):
            to_text(data=blob, format="docx", backend="oxide")

    def test_a_local_header_under_another_name_is_refused(self) -> None:
        """The smuggling shape the local/central agreement exists to stop: a
        directory record naming one part over a local header that names
        another. The reader and the audit could otherwise take different
        bytes for the entry, so the container is refused rather than
        converted."""
        ents = _meta_entries() + [_small_document()]
        first = _assemble(ents)
        doc_off = None
        at = 0
        while True:
            idx = first.find(b"PK\x03\x04", at)
            if idx < 0:
                break
            nlen = struct.unpack_from("<H", first, idx + 26)[0]
            name = bytes(first[idx + 30 : idx + 30 + nlen])
            if name == b"word/document.xml":
                doc_off = idx
                break
            at = idx + 4
        assert doc_off is not None
        blob = _assemble(
            ents + [_Entry(b"word/header1.xml", b"junk", method=0, header_override=doc_off)]
        )
        with pytest.raises(ValueError, match="file name"):
            to_text(data=blob, format="docx", backend="oxide")

    def test_duplicate_end_records_are_deduplicated_without_memory_amplification(
        self, tmp_path: Path
    ) -> None:
        """Appending many valid EOCD records pointing at the same central
        directory must not materialize or re-inflate records once per
        candidate: the archive converts with bounded memory."""
        ents = (
            _meta_entries()
            + [_small_document()]
            + [_Entry(f"junk/{i}.bin".encode(), b"x", method=0) for i in range(1_000)]
        )
        base = _assemble(ents)
        cd_offset = base.find(b"PK\x01\x02")
        assert cd_offset > 0
        count = len(ents)
        tail = b""
        for _ in range(400):
            tail = (
                b"PK\x05\x06"
                + struct.pack("<HHHHIIH", 0, 0, count, count, 0, cd_offset, len(tail))
                + tail
            )
        blob = base + tail
        fmt, text = to_text(data=blob, format="docx", backend="oxide")
        assert fmt == "docx"
        assert "hello" in text

        path = tmp_path / "duplicate_eocds.docx"
        path.write_bytes(blob)
        _assert_refused_or_bounded(_probe(path), "400 duplicate EOCD candidates")

    def test_varying_delta_end_records_exceeding_audit_budget_refuse_closed(self) -> None:
        """Many distinct-delta EOCD candidates targeting the same directory
        exceed the cumulative central-directory audit budget and fail closed."""
        ents = (
            _meta_entries()
            + [_small_document()]
            + [_Entry(f"junk/{i}.bin".encode(), b"x", method=0) for i in range(60)]
        )
        base = _assemble(ents)
        cd_offset = base.find(b"PK\x01\x02")
        assert cd_offset > 120
        count = len(ents)
        tail = b""
        for delta in range(1, 121):
            tail = (
                b"PK\x05\x06"
                + struct.pack("<HHHHIIH", 0, 0, count, count, 0, cd_offset - delta, len(tail))
                + tail
            )
        with pytest.raises(ValueError, match="central-directory audit budget"):
            to_text(data=base + tail, format="docx", backend="oxide")


class TestTheFailureMemoBound:
    """The directory-state memo is bounded independently of the walked-record
    budget: a flood of distinct-delta end records whose walks all fail leaves
    one memo entry per candidate, so a flood sized past the memo cap but under
    the budget fails closed without hanging or growing memory with walked
    records. Typed union and seekable refusals name the memo cap: conversion
    ``to_text`` on both ``data=`` and ``path=``, and ``has_macros`` on both
    entries, while ``sniff`` answers ``None`` on both entries. Conversion
    ``to_text(path=...)`` reads the file into memory and reaches the in-memory
    ZIP audit, so its assertions pin input-entry parity; seekable-reader
    coverage comes from the ``path=`` calls on ``has_macros``, ``sniff``, and
    ``document_images``. Image extraction fails closed on both entries: its
    ``data=`` auto-detection surfaces the unrecognized-content refusal because
    the first-resolving sniff collapses the memo refusal to ``None``, while
    its ``path=`` lane names the memo cap."""

    def test_the_memo_cap_refuses_conversion_and_macro_inspection_on_both_lanes(
        self, tmp_path: Path
    ) -> None:
        """Conversion and macro inspection fail closed naming the memo cap,
        identically across ``data=`` and ``path=``; sniffing answers ``None``
        (the documented over-cap answer) on both entries. Conversion
        ``to_text(path=...)`` reads the file into memory and reaches the
        in-memory ZIP audit, so its conversion assertions pin input-entry
        parity; seekable-reader coverage comes from the ``path=`` calls on
        ``has_macros``, ``sniff``, and ``document_images``. Image extraction
        fails closed on both entries: its ``data=`` auto-detection reports
        ``unrecognized content and no name to consult`` (the first-resolving
        sniff collapses the memo refusal to ``None``), while its ``path=`` lane
        names the memo cap."""
        blob = _failure_flood_package()
        path = tmp_path / "memo_flood.docx"
        path.write_bytes(blob)

        with pytest.raises(ValueError, match="directory-state memo cap") as from_data:
            to_text(data=blob, format="docx", backend="oxide")
        with pytest.raises(ValueError, match="directory-state memo cap") as from_path:
            to_text(path=str(path), format="docx", backend="oxide")
        assert str(from_data.value) == str(from_path.value)

        with pytest.raises(ValueError, match="directory-state memo cap") as from_data:
            has_macros(data=blob)
        with pytest.raises(ValueError, match="directory-state memo cap") as from_path:
            has_macros(path=str(path))
        assert str(from_data.value) == str(from_path.value)

        assert sniff(data=blob) is None
        assert sniff(path=str(path)) is None

        with pytest.raises(ValueError, match="unrecognized content and no name to consult"):
            document_images(data=blob)
        with pytest.raises(ValueError, match="directory-state memo cap"):
            document_images(path=str(path))

    def test_the_flood_stays_within_the_process_memory_bound_on_both_lanes(
        self, tmp_path: Path
    ) -> None:
        """Each input entry run in a disposable child dies neither by signal nor
        by hang, refuses naming the memo cap, and peaks under the bomb RSS
        ceiling where procfs makes that measurement honest. Both entries reach
        the in-memory ZIP audit: the ``path=`` lane reads the file into memory
        first."""
        path = tmp_path / "memo_flood.docx"
        path.write_bytes(_failure_flood_package())
        measured = False
        for lane in ("data", "path"):
            done = _probe(path, lane=lane)
            detail = f"the {lane} lane on the memo-cap flood"
            report = f"rc={done.returncode}\n{done.stdout}\n{done.stderr}"
            assert "directory-state memo cap" in done.stdout, (
                f"the flood did not refuse at the memo cap on {detail}:\n{report}"
            )
            _assert_refused_or_bounded(done, detail)
            hwm_line = next(line for line in done.stdout.splitlines() if "hwm=" in line)
            if "source=VmHWM" not in hwm_line:
                continue
            measured = True
            peak = int(hwm_line.split("hwm=")[1].split()[0])
            assert peak < _BOMB_RSS_CAP_KB, (
                f"the memo-cap refusal on {detail} peaked at {peak} kB RSS, "
                f"past the {_BOMB_RSS_CAP_KB} kB ceiling:\n{report}"
            )
        if not measured:
            pytest.skip(
                "peak RSS requires /proc/self/status; both lane refusal, "
                "no-signal-death, and no-hang assertions ran"
            )


class TestTheTruncatedStoredSpan:
    """A stored part whose declared compressed span runs past the end of the
    container is refused identically by the converting, macro-inspecting, and
    image-extracting surfaces across both input entries: the declared span is
    judged before any cap comparison or clamping, so the in-memory and
    seekable readers cannot disagree about which refusal a truncated part
    earns. Conversion ``to_text(path=...)`` reads the file into memory and
    reaches the in-memory ZIP audit, so its assertions pin input-entry
    parity; seekable-reader coverage comes from the ``path=`` calls on
    ``has_macros``, ``sniff``, and ``document_images``. Bounded sniffing still
    classifies from the metadata it can read, the same on both entries."""

    def test_conversion_refuses_identically_across_lanes(self, tmp_path: Path) -> None:
        """``to_text(path=...)`` reads the file into memory and reaches the
        in-memory ZIP audit, so this pins input-entry parity; the ``path=``
        calls on ``has_macros``, ``sniff``, and ``document_images`` below
        cover the seekable reader."""
        blob = _truncated_span_package()
        path = tmp_path / "truncated_span.docx"
        path.write_bytes(blob)
        with pytest.raises(ValueError, match="compressed span") as from_data:
            to_text(data=blob, format="docx", backend="oxide")
        with pytest.raises(ValueError, match="compressed span") as from_path:
            to_text(path=str(path), format="docx", backend="oxide")
        assert str(from_data.value) == str(from_path.value)
        assert "[Content_Types].xml" in str(from_data.value)

    def test_macro_inspection_refuses_identically_across_lanes(self, tmp_path: Path) -> None:
        """Fail closed: a metadata part the seekable inspector cannot read is a
        refusal naming the part, never a clean answer, on either input entry."""
        blob = _truncated_span_package()
        path = tmp_path / "truncated_span.docx"
        path.write_bytes(blob)
        with pytest.raises(ValueError, match="could not be read") as from_data:
            has_macros(data=blob)
        with pytest.raises(ValueError, match="could not be read") as from_path:
            has_macros(path=str(path))
        assert str(from_data.value) == str(from_path.value)
        assert "[Content_Types].xml" in str(from_data.value)

    def test_bounded_sniffing_classifies_the_same_on_both_lanes(self, tmp_path: Path) -> None:
        """The truncated metadata part contributes nothing it cannot read; the
        readable ``_rels/.rels`` and the conventional main-part presence still
        classify the package, the same on both input entries (``data=`` reads
        in memory, ``path=`` uses the seekable reader)."""
        blob = _truncated_span_package()
        path = tmp_path / "truncated_span.docx"
        path.write_bytes(blob)
        assert sniff(data=blob) == Format.DOCX
        assert sniff(path=str(path)) == Format.DOCX

    def test_checked_image_extraction_refuses_identically_across_lanes(
        self, tmp_path: Path
    ) -> None:
        """Image extraction refuses the truncated stored span identically on
        both input entries: ``data=`` through the in-memory ZIP reader,
        ``path=`` through the seekable reader."""
        blob = _truncated_span_package()
        path = tmp_path / "truncated_span.docx"
        path.write_bytes(blob)
        with pytest.raises(ValueError, match="compressed span past the end") as from_data:
            document_images(data=blob)
        with pytest.raises(ValueError, match="compressed span past the end") as from_path:
            document_images(path=str(path))
        assert str(from_data.value) == str(from_path.value)
        assert "[Content_Types].xml" in str(from_data.value)


class TestTheActualPassDoesNotTrustDeclarations:
    """The declared pass reads sizes the attacker writes; the actual pass
    reads the bytes the part produces. A part that declares a size inside
    every ceiling but inflates far past the ratio its compressed bytes
    justify is refused by the actual pass, which stops the inflate as soon as
    the ratio is breached rather than at the next absolute ceiling. (The
    per-part byte ceiling and the remaining-budget arithmetic are pinned
    directly on the audit's counting in ``documents_impl``'s unit tests, at
    fixture scale, because a container cannot report how much of it was
    inflated.)"""

    def test_a_lying_declared_size_is_refused_by_the_bytes_actually_produced(self) -> None:
        """A part declaring the metadata's own few hundred bytes while its
        stream inflates to 24 MiB of zeros at zeros' ~1,032x: the declared pass
        has nothing to object to, and the actual pass stops it once the
        produced bytes pass the ratio the consumed compressed bytes justify.
        (The same zeros compressed at level 1 sit near 300x, under the
        heuristic, and are inside every absolute ceiling — such a part is a
        legitimate 24 MiB part, not a bomb.)"""
        metadata_declared = sum(len(body) for _, body in _META)
        blob = _assemble(
            _meta_entries()
            + [
                _deflated_zeros(
                    b"word/document.xml", 24 * _MIB, declare=metadata_declared, level=9
                )
            ]
        )
        with pytest.raises(ValueError, match="inflation ratio") as caught:
            to_text(data=blob, format="docx", backend="oxide")
        message = str(caught.value)
        assert "word/document.xml" in message, message

    def test_a_legitimate_high_ratio_part_under_1000x_is_admitted(self) -> None:
        """Positive control beside the level-9 refusal: an honestly declared
        24 MiB level-1 deflated part (~229x, above the 16 MiB ratio floor and
        well below the 1,000x ceiling) is admitted by the audit on both lanes
        and the document converts cleanly."""
        entry = _deflated_zeros(b"word/media/pad.bin", 24 * _MIB, declare=24 * _MIB, level=1)
        ratio = entry.usize / entry.csize
        assert 200 < ratio < 1_000, f"expected ~229x control ratio, got {ratio:.1f}x"
        blob = _assemble(_meta_entries() + [_small_document(), entry])
        for backend in ("oxide", "anydoc"):
            fmt, text = to_text(data=blob, format="docx", backend=backend)
            assert fmt == "docx"
            assert "hello" in text

    @pytest.mark.parametrize("backend", ["auto", "anydoc"])
    def test_a_cfb_magic_prefix_cannot_bypass_the_anydoc_zip_audit(
        self, backend: str
    ) -> None:
        """Prepending a valid OLE/CFB container to a DOCX bomb clears the OLE
        directory guard and must not skip the anydoc lane's ZIP audit: anydoc
        opens DOCX with zip::ZipArchive, which skips prepended bytes, so the
        prefixed container must receive the same typed refusal as the bare
        archive."""
        metadata_declared = sum(len(body) for _, body in _META)
        bomb = _assemble(
            _meta_entries()
            + [
                _deflated_zeros(
                    b"word/document.xml", 24 * _MIB, declare=metadata_declared, level=9
                )
            ]
        )
        # Valid CFB container so `check_ole_directory` passes and the test
        # exercises the ZIP audit itself rather than an OLE-header refusal.
        cfb_prefix = (Path(__file__).parent / "legacy_corpus" / "t.doc").read_bytes()
        with pytest.raises(ValueError, match="inflation ratio") as bare_err:
            to_text(data=bomb, format="docx", backend=backend)
        with pytest.raises(ValueError, match="inflation ratio") as prefixed_err:
            to_text(data=cfb_prefix + bomb, format="docx", backend=backend)
        assert "word/document.xml" in str(bare_err.value)
        assert "word/document.xml" in str(prefixed_err.value)

    @pytest.mark.parametrize("backend", ["auto", "anydoc"])
    def test_a_genuine_legacy_xls_with_stray_eocd_bytes_converts_cleanly(
        self, backend: str
    ) -> None:
        """Skipping OLE/CFB magic on Kind::Excel only keeps genuine legacy
        .xls files working even when stray PK\\x05\\x06 bytes appear in the
        payload: anydoc routes OLE Excel to its BIFF reader, never ZIP."""
        xls_path = Path(__file__).parent / "legacy_corpus" / "book3.xls"
        xls_with_stray_eocd = xls_path.read_bytes() + b"PK\x05\x06" + b"\x00" * 18
        fmt, text = to_text(data=xls_with_stray_eocd, format="xls", backend=backend)
        assert fmt == "xls"
        assert text.strip()
