"""Contract gate for ``tors.b64_decode``: indistinguishable from
``base64.b64decode(s, validate=...)`` over ASCII strings (results, raised
exceptions, and messages): the decode direction of the content-addressing pair
whose encode half (``b64_encode_bytes``) is pinned in tests/test_b64.py.

Why error-path parity is the product: the decoded bytes are stored and compared
(content-addressing), so a caller swapping ``base64.b64decode`` for tors must
see the same ``binascii.Error`` messages any log scraping, retry logic, or test
suite already matches on, not just the same bytes on the happy path.

The implementation is a line-for-line port of the post-gh-145264
``binascii_a2b_base64_impl`` (Modules/binascii.c on CPython's 3.13 and 3.14
maintenance branches, identical there by the backport commits 1f9958f9 /
e31c5512), the algorithm ``base64.b64decode`` has delegated to since 3.11.
gh-145264 (March 2026) changed the machine in two ways, both pinned below:

- lenient mode no longer stops at the first completed pad sequence: excess
  pads are ignored per RFC 4648 §3.3 and later data chars resume decoding
  (``'Zg==Zg=='`` → ``b'f\\x06`'`` where the pre-fix machine returned
  ``b'f'``, silently dropping the second block). That truncation was a
  parser-differential CPython fixed as a security issue; tors ships the fixed
  machine on every interpreter it supports.
- strict mode classifies a pad at quad position 1 as the end-of-input length
  error (``'Z=g='`` → "number of data characters (1)" where the pre-fix
  machine raised "Discontinuous padding not allowed"), and a third pad beyond
  a quad is "Excess padding" rather than "Excess data after padding"
  (``'Zg==='``). Data-after-padding and discontinuous-padding remain distinct,
  reachable messages (``'Zg==Z'``, ``'Zg=g'``).

one behavior, by design: tors's output does not depend on the interpreter.
The recorded literals below are the post-fix machine's outputs, measured on
CPython 3.13.14 and byte-identical on 3.15.0b2 (both measured pre-implementation
on this box). The live differential against the running stdlib is gated on the
stdlib actually having the fix: asserted where it does, recorded-not-asserted
where it does not (every divergence printed for the record). The gate is a
behavioral probe of the running ``base64.b64decode``, not a version tuple;
measured on this box, 3.14.0 does not have the fix (the e31c5512 backport
arrives in later 3.14.x patch releases) while 3.13.14 does, so a
``sys.version_info >= (3, 13, 14) or >= (3, 14)`` gate would misfire on
exactly the patch levels a version gate exists to get right.

Documented divergences, named (the parity discipline):

- pre-fix stdlib (CPython ≤3.12.x, 3.13.0–3.13.13, 3.14.0 measured here): the
  lenient truncation and the two strict message changes above: tors keeps the
  fixed machine; the battery prints each divergence instead of asserting.
- CPython 3.10: ``base64.b64decode(validate=True)`` is not the binascii
  strict machine at all (3.11 added ``strict_mode``); it is a regex validator
  with its own messages ("Non-base64 digit found") that even accepts inputs
  the machine rejects (``'Zm9v='`` → ``b'foo'``). tors ships the 3.11+
  machine on 3.10 too; the stdlib comparison is recorded, never asserted,
  there.

The URL-safe and unpadded modes (``urlsafe=`` and ``padding=``) are pinned by
``TestUrlSafeAndUnpaddedDecoding`` instead: Python 3.12-3.14 has no padding
switch on ``base64.b64decode``, Python 3.15's
``base64.b64decode(..., padded=False)`` forbids padding altogether (raising on
``"Zg=="``) whereas tors's ``padding=False`` accepts both canonical padded and
wholly unpadded tails, and ``base64.urlsafe_b64decode`` is a lenient
translated-alphabet wrapper with no ``validate=``, so neither mode has a
row-for-row stdlib oracle. Their contract rests on RFC 4648's two alphabets, a
literal battery, cross-alphabet rejection, and round-trip symmetry with the
encoder in the same mode. The default spelling (``urlsafe=False, padding=True``)
remains the machine this whole module differentially pins against the stdlib.

Decisions pinned here (from the spec, unchanged by the retarget):
- ``validate=True`` is the default (the spec's signature; stdlib's default is
  False; the delta is intentional: decode-side callers want invalid input to
  fail loudly, and every encode-side caller already produced strict-valid
  output).
- The raised class is the real ``binascii.Error``, constructed via pyo3's
  ``PyErr::from_value`` on the class imported from the ``binascii`` module at
  raise time (pyo3 has no ``PyBinasciiError`` (``binascii.Error`` is a
  module-level C exception outside the ``PyExc_*`` table), but any exception
  class is constructible through ``PyErr``). So ``except binascii.Error`` and
  ``except ValueError`` both catch it, and ``type(exc) is binascii.Error``.
- The argument must be exactly ``str`` (``bytes`` / ``bytearray`` /
  ``memoryview`` → ``TypeError``): the signature's contract. stdlib also
  accepts bytes-likes; callers holding bytes already have the stdlib spelling
  and ``b64_encode_bytes`` is the bytes-side of this pair.
- A non-ASCII ``str`` raises plain ``ValueError("string argument should
  contain only ASCII characters")`` (from ``base64.py``'s
  ``_bytes_from_decode_data``, before any decoding), not ``binascii.Error``.
  The same holds for a str holding lone surrogates: the stdlib's
  ``s.encode("ascii")`` fails inside ``_bytes_from_decode_data`` and is
  converted to that same plain ``ValueError``, so tors pre-checks and raises
  it rather than letting pyo3's UTF-8 borrow surface its own
  ``UnicodeEncodeError`` (a type match with the stdlib by design, not the
  asymmetry a naive pyo3 passthrough would produce).
"""

from __future__ import annotations

import base64
import binascii

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tors import b64_decode, b64_encode_bytes

# The measured malformed battery, recorded on the post-gh-145264 machine
# (CPython 3.13.14; byte-identical outputs and messages on 3.15.0b2, both
# measured on this box before the retarget): (input, validate) →
# (expected bytes | (exception qualname, message)). Rows whose literal changed
# from the pre-fix battery carry a comment naming the change; the rows new to
# this battery pin behaviors only the fixed machine has.
_BATTERY: list[tuple[str, bool, bytes | tuple[str, str]]] = [
    # --- valid strict decoding (incl. the non-canonical trailing-bits case) ---
    ("Zm9vYmFy", True, b"foobar"),
    ("Zm9vYmFy", False, b"foobar"),
    ("", True, b""),
    ("", False, b""),
    ("Zg==", True, b"f"),
    ("Zm9=", True, b"fo"),
    ("Zh==", True, b"f"),  # non-canonical trailing bits: accepted, like a2b_base64
    ("ABCDEFGH", True, b"\x00\x10\x83\x10Q\x87"),
    # --- strict-mode errors ---
    (
        "Z",
        True,
        (
            "Error",
            "Invalid base64-encoded string: number of data characters (1) "
            "cannot be 1 more than a multiple of 4",
        ),
    ),
    (
        "Zm9vY",
        True,
        (
            "Error",
            "Invalid base64-encoded string: number of data characters (5) "
            "cannot be 1 more than a multiple of 4",
        ),
    ),
    (
        "Z==",
        True,
        (
            "Error",
            "Invalid base64-encoded string: number of data characters (1) "
            "cannot be 1 more than a multiple of 4",
        ),
    ),
    (
        "A==",
        True,
        (
            "Error",
            "Invalid base64-encoded string: number of data characters (1) "
            "cannot be 1 more than a multiple of 4",
        ),
    ),
    ("Zg=", True, ("Error", "Incorrect padding")),
    ("Zm9vYg", True, ("Error", "Incorrect padding")),
    ("Zm9vYg=", True, ("Error", "Incorrect padding")),
    # A third pad beyond a complete quad: "Excess padding" (was "Excess data
    # after padding" pre-fix; the completed quad no longer ends the parse).
    ("Zg===", True, ("Error", "Excess padding not allowed")),
    ("Zm9vYg===", True, ("Error", "Excess padding not allowed")),
    ("Zm9vYg====", True, ("Error", "Excess padding not allowed")),
    # Input continuing past a completed pad sequence with data: unchanged.
    ("Zg==Zg==", True, ("Error", "Excess data after padding")),
    ("Zm9vYg==Zg==", True, ("Error", "Excess data after padding")),
    ("Zg==Z", True, ("Error", "Excess data after padding")),
    ("Zh==X", True, ("Error", "Excess data after padding")),
    ("Zm9vYg==Zm9vYg==", True, ("Error", "Excess data after padding")),
    # A non-alphabet char after padding is "Only base64 data" (was "Excess
    # data after padding" pre-fix: the pad no longer ends the parse, so the
    # non-alphabet check fires first).
    ("Zm9vYg==\n", True, ("Error", "Only base64 data is allowed")),
    ("Zg==\n", True, ("Error", "Only base64 data is allowed")),
    ("Zm9v!", True, ("Error", "Only base64 data is allowed")),
    ("Zm 9v\nYg==", True, ("Error", "Only base64 data is allowed")),
    ("Zm9vYg=\n=", True, ("Error", "Only base64 data is allowed")),
    ("\n====", True, ("Error", "Only base64 data is allowed")),
    # A pad at quad position 1: the end-of-input length error (was
    # "Discontinuous padding" pre-fix: the machine now breaks to the count
    # error instead of classifying the pad itself).
    (
        "Z=g=",
        True,
        (
            "Error",
            "Invalid base64-encoded string: number of data characters (1) "
            "cannot be 1 more than a multiple of 4",
        ),
    ),
    (
        "Z==g=",
        True,
        (
            "Error",
            "Invalid base64-encoded string: number of data characters (1) "
            "cannot be 1 more than a multiple of 4",
        ),
    ),
    # A data char after one pad at quad position 2: still discontinuous.
    ("Zg=g", True, ("Error", "Discontinuous padding not allowed")),
    ("Zm8=g", True, ("Error", "Excess data after padding")),
    ("====", True, ("Error", "Leading padding not allowed")),
    ("=====", True, ("Error", "Leading padding not allowed")),
    ("Zm9v=", True, ("Error", "Excess padding not allowed")),
    ("Zm9v=Zg==", True, ("Error", "Excess padding not allowed")),
    # --- lenient-mode: non-alphabet discarded, excess pads ignored, data
    # --- after padding resumes decoding (the gh-145264 fix itself) ---
    (
        "Z",
        False,
        (
            "Error",
            "Invalid base64-encoded string: number of data characters (1) "
            "cannot be 1 more than a multiple of 4",
        ),
    ),
    (
        "Zm9vY",
        False,
        (
            "Error",
            "Invalid base64-encoded string: number of data characters (5) "
            "cannot be 1 more than a multiple of 4",
        ),
    ),
    (
        "Z==",
        False,
        (
            "Error",
            "Invalid base64-encoded string: number of data characters (1) "
            "cannot be 1 more than a multiple of 4",
        ),
    ),
    (
        "A=",
        False,
        (
            "Error",
            "Invalid base64-encoded string: number of data characters (1) "
            "cannot be 1 more than a multiple of 4",
        ),
    ),
    ("Zg=", False, ("Error", "Incorrect padding")),
    ("Zm9vYg", False, ("Error", "Incorrect padding")),
    ("Z=g=", False, ("Error", "Incorrect padding")),
    ("Zm9v!", False, b"foo"),
    ("Zm 9v\nYg==", False, b"foob"),
    ("Zm9vYg=\n=", False, b"foob"),
    ("Zg==\n", False, b"f"),
    # The security fix: data after a completed pad sequence is decoded, not
    # dropped (each of these was truncated at the pad pre-fix).
    ("Zg==!Zg==", False, b"f\x06`"),
    ("Zg==Zg==", False, b"f\x06`"),
    ("Zg==Zg==Zg==", False, b"f\x06`f"),
    ("Zm9vYg==Zg==", False, b"foob\x06`"),
    ("Zm9vYg==Zm9vYg==", False, b"foob\x06f\xf6\xf6 "),
    ("====", False, b""),
    ("=====", False, b""),
    ("Zm9v=", False, b"foo"),
    ("Zm9v=Zg==", False, b"foof"),  # stray mid-string pad starts a fresh quad
    ("Zg===", False, b"f"),
    ("Zm9vYm E=", False, b"fooba"),
]


def _stdlib_outcome(s: str, validate: bool) -> bytes | tuple[str, str]:
    """The stdlib's outcome shape: decoded bytes, or (class qualname, message)."""
    try:
        return base64.b64decode(s, validate=validate)
    except Exception as exc:  # noqa: BLE001 - the battery's own classification
        return type(exc).__qualname__, str(exc)


def _tors_outcome(s: str, validate: bool) -> bytes | tuple[str, str]:
    try:
        return b64_decode(s, validate=validate)
    except Exception as exc:  # noqa: BLE001 - the battery's own classification
        return type(exc).__qualname__, str(exc)


def _stdlib_has_the_security_fix() -> bool:
    """Does the running ``base64.b64decode`` carry the gh-145264 machine?

    Probed behaviorally, not by version tuple: the pre-fix machine truncates
    lenient decoding at the first completed pad sequence (``b'f'``), the
    fixed machine decodes the trailing block (``b'f\\x06`'``). Measured on
    this box: fixed in 3.13.14 and 3.15.0b2, not in 3.14.0 (the e31c5512
    backport arrives in later 3.14.x) nor in any 3.12.x, so a version gate keyed
    on ">= (3, 13, 14) or >= (3, 14)" would misfire on 3.14.0, and patch
    levels are exactly where version gates lie. The probe reads the behavior
    itself, so it is right on every patch release without claiming anything
    about ones not measured.
    """
    return base64.b64decode("Zg==Zg==") == b"f\x06`"


_STDLIB_FIXED = _stdlib_has_the_security_fix()

# The variants where the pre-fix stdlib truncates but tors keeps decoding,
# printed (recorded, not asserted) on pre-fix interpreters so the known
# divergence is visible in every run's log instead of silently passing.
_PRE_FIX_DIVERGENCE_NOTE = (
    "gh-145264 divergence (recorded, not asserted; the running stdlib "
    "predates the fix; tors ships the fixed machine): "
)


class TestBatteryAgainstTheStdlib:
    @pytest.mark.parametrize(
        ("s", "validate", "expected"),
        _BATTERY,
        ids=[f"{s!a}-{'strict' if v else 'lenient'}" for s, v, _ in _BATTERY],
    )
    def test_tors_ships_the_recorded_post_fix_machine_and_matches_the_stdlib_where_it_has_the_fix(
        self, s: str, validate: bool, expected: bytes | tuple[str, str]
    ) -> None:
        """Every battery row must equal the recorded post-fix literal (tors
        ships one behavior on every interpreter: output must not depend on
        the Python it runs under), and must equal the running interpreter's
        own ``base64.b64decode`` outcome where the stdlib has the fix. On
        pre-fix stdlibs the comparison is recorded, not asserted: each
        divergence is printed with the gh-145264 note (the 3.10 leg diverges
        on far more: its regex validator is a different machine entirely)."""
        tors = _tors_outcome(s, validate)
        assert tors == expected, (
            f"{s!r} validate={validate}: tors diverged from the recorded "
            "post-gh-145264 literal; tors must ship the fixed machine on "
            "every interpreter"
        )
        stdlib = _stdlib_outcome(s, validate)
        if _STDLIB_FIXED:
            assert stdlib == expected, (
                f"{s!r} validate={validate}: the running (post-fix) stdlib "
                "disagrees with the recorded literal; re-record the battery"
            )
        elif tors != stdlib:
            print(
                f"{_PRE_FIX_DIVERGENCE_NOTE}{s!r} validate={validate}: "
                f"tors={tors!r} stdlib={stdlib!r}"
            )


class TestErrorPathTypeParity:
    @pytest.mark.parametrize(
        ("s", "validate", "expected"),
        [(s, v, e) for s, v, e in _BATTERY if isinstance(e, tuple)],
        ids=[
            f"{s!a}-{'strict' if v else 'lenient'}" for s, v, e in _BATTERY if isinstance(e, tuple)
        ],
    )
    def test_raises_the_real_binascii_error_class_with_the_recorded_message(
        self, s: str, validate: bool, expected: tuple[str, str]
    ) -> None:
        """The raised exception is ``binascii.Error`` itself, constructed via
        pyo3's PyErr machinery from the class imported from the ``binascii``
        module, so existing ``except binascii.Error`` handlers keep working,
        and ``except ValueError`` catches it too (the subclass relation the
        spec's parity requirement rests on). The message is tors's recorded
        literal (the fixed machine) on every interpreter; it equals the
        running stdlib's message only where the stdlib has the fix."""
        with pytest.raises(binascii.Error) as excinfo:
            b64_decode(s, validate=validate)
        exc = excinfo.value
        assert type(exc) is binascii.Error
        assert isinstance(exc, ValueError)
        assert str(exc) == expected[1]
        if _STDLIB_FIXED:
            assert str(exc) == _stdlib_outcome(s, validate)[1]

    def test_the_length_error_interpolates_the_data_char_count(self) -> None:
        """The one parameterized message: the count is derived from emitted
        bytes (complete quads × 4 + 1), so a 5-data-char string reports 5, a
        9-data-char string 9, the count a caller's log scraping keys on.
        The formula is unchanged by the gh-145264 retarget."""
        for data_chars in (1, 5, 9):
            count = data_chars  # a bare data run has no complete quads before it
            s = "A" * data_chars
            with pytest.raises(binascii.Error, match=rf"data characters \({count}\)"):
                b64_decode(s, validate=True)
        # Two complete quads (8 chars) plus one straggler, no padding at all:
        # the count is complete-quads × 4 + 1 = 9, in both modes.
        for validate in (True, False):
            with pytest.raises(binascii.Error, match=r"data characters \(9\)"):
                b64_decode("Zm9vYmFyZ", validate=validate)

    def test_the_pad_at_quad_position_one_is_the_length_error(self) -> None:
        """The gh-145264 strict-mode change, pinned by name: a pad arriving
        at quad position 1 breaks to the end-of-input count error (count 1,
        no complete quad was emitted), not the pre-fix machine's
        "Discontinuous padding" classification of the following data char."""
        for s in ("Z=g=", "Z==g="):
            with pytest.raises(binascii.Error, match=r"data characters \(1\)"):
                b64_decode(s, validate=True)
        # The contrast row: a data char after one pad at quad position 2 is
        # still "Discontinuous padding"; the two classes stay distinct.
        with pytest.raises(binascii.Error, match="Discontinuous padding"):
            b64_decode("Zg=Zg==", validate=True)


class TestValidateFalseLenientParity:
    @given(st.binary(max_size=48))
    @settings(max_examples=300)
    def test_lenient_mode_equals_the_stdlib_over_arbitrary_shapes(self, raw: bytes) -> None:
        """Differential over arbitrary bytes rendered to b64 strings and then
        corrupted: whitespace and junk chars injected between the alphabet
        characters, plus truncated/padded variants: the lenient discard
        rules must agree with the post-fix ``a2b_base64`` on every shape.
        Runs only where the running stdlib has the fix: on a pre-fix stdlib
        the machines diverge by design (tors decodes past padding), so
        there is nothing to assert; the battery's recorded leg carries the
        pre-fix signal."""
        if not _STDLIB_FIXED:
            pytest.skip(
                "running stdlib predates the gh-145264 base64 security fix; "
                "tors ships the fixed machine, so lenient "
                "parity with THIS stdlib does not hold; asserted on "
                "post-fix interpreters (3.13.14+/3.15+ measured), recorded "
                "in the battery leg on pre-fix ones"
            )
        s = base64.b64encode(raw).decode("ascii")
        variants = [
            s,
            "  \t" + s + "\n",
            s[: max(0, len(s) - 1)],
            s + "==",
            s + "!!!",
            "!!!".join(s[i : i + 3] for i in range(0, len(s), 3)) or "!",
            "=" + s,
            s.replace("=", "=\n=", 1) if "=" in s else s + "=",
        ]
        for variant in variants:
            assert _tors_outcome(variant, False) == _stdlib_outcome(variant, False), (
                f"lenient divergence on {variant!r}"
            )

    @given(st.binary(max_size=48))
    @settings(max_examples=300)
    def test_strict_mode_equals_the_stdlib_over_the_same_shapes(self, raw: bytes) -> None:
        """The strict twin of the lenient differential: the same corrupted
        variants, where every non-alphabet byte must raise the stdlib's own
        message. Same gating as the lenient twin (3.10's regex validator and
        pre-fix machines are documented divergences, not parity targets)."""
        if not _STDLIB_FIXED:
            pytest.skip(
                "running stdlib predates the gh-145264 base64 security fix "
                "(or is 3.10's regex validator); tors ships the 3.11+ "
                "strict machine, so parity with THIS stdlib does not hold; "
                "asserted on post-fix interpreters, recorded in the battery "
                "leg on pre-fix ones"
            )
        s = base64.b64encode(raw).decode("ascii")
        variants = [
            s,
            "  \t" + s + "\n",
            s[: max(0, len(s) - 1)],
            s + "==",
            s + "!!!",
            "=" + s,
        ]
        for variant in variants:
            assert _tors_outcome(variant, True) == _stdlib_outcome(variant, True), (
                f"strict divergence on {variant!r}"
            )


class TestRoundTrip:
    @given(st.binary(max_size=96))
    @settings(max_examples=400)
    def test_round_trips_through_tors_b64_encode_bytes(self, raw: bytes) -> None:
        """The pair's own round trip: ``b64_decode(b64_encode_bytes(raw))`` is
        the identity, both strict (the encoder always emits strict-valid
        output) and lenient. Interpreter-independent (no stdlib comparison),
        so it runs ungated."""
        s = b64_encode_bytes(raw)
        assert b64_decode(s, validate=True) == raw
        assert b64_decode(s, validate=False) == raw

    @pytest.mark.parametrize("length", range(65))
    def test_every_length_up_to_64_round_trips(self, length: int) -> None:
        raw = bytes((i * 251 + 7) % 256 for i in range(length))
        s = b64_encode_bytes(raw)
        assert b64_decode(s) == raw
        if _STDLIB_FIXED:
            assert b64_decode(s) == base64.b64decode(s)


def _length_error(data_chars: int) -> tuple[str, str]:
    """The length error's recorded ``(class qualname, message)`` for a count."""
    return (
        "Error",
        f"Invalid base64-encoded string: number of data characters ({data_chars}) "
        "cannot be 1 more than a multiple of 4",
    )


# The URL-safe and unpadded decode modes' literal battery:
# (input, urlsafe, padding, validate) -> expected bytes or (qualname, message).
# These modes have no row-for-row stdlib decode oracle (Python 3.12-3.14 has no
# padding switch on ``base64.b64decode``, Python 3.15's
# ``base64.b64decode(..., padded=False)`` forbids padding altogether by raising
# on ``"Zg=="`` whereas tors's ``padding=False`` accepts both canonical padded
# and wholly unpadded tails, and ``urlsafe_b64decode`` is the lenient
# translated-alphabet wrapper), so each row's expected value is spec'd from
# RFC 4648 and pinned here.
_DECODE_MODE_BATTERY: list[tuple[str, bool, bool, bool, bytes | tuple[str, str]]] = [
    # --- URL-safe alphabet, padded and unpadded ---
    ("-_8=", True, True, True, b"\xfb\xff"),
    ("-_8", True, False, True, b"\xfb\xff"),
    ("-_-_", True, True, True, b"\xfb\xff\xbf"),
    ("-_-_", True, False, True, b"\xfb\xff\xbf"),
    # The other alphabet's 62/63 symbols are non-alphabet characters: strict
    # rejects them with the standard message, lenient discards them.
    ("-_8=", False, True, True, ("Error", "Only base64 data is allowed")),
    ("+/8=", True, True, True, ("Error", "Only base64 data is allowed")),
    ("+/-_8=", True, True, False, b"\xfb\xff"),
    # --- Optional padding: a wholly unpadded tail or canonical padding ---
    ("Zg", False, False, True, b"f"),
    ("Zm8", False, False, True, b"fo"),
    ("Zm9vYg", False, False, True, b"foob"),
    ("Zh", False, False, True, b"f"),
    ("Zg==", False, False, True, b"f"),
    ("Zm9vYg==", False, False, True, b"foob"),
    # Partial padding and 1-mod-4 tails stay errors in Optional mode.
    ("Zg=", False, False, True, ("Error", "Incorrect padding")),
    ("Zm9vYg=", False, False, True, ("Error", "Incorrect padding")),
    ("Z", False, False, True, _length_error(1)),
    ("Z==", False, False, True, _length_error(1)),
    # Optional lenient keeps its own end-of-input errors.
    ("Zg=", False, False, False, ("Error", "Incorrect padding")),
    ("Zm9vY", False, False, False, _length_error(5)),
    # --- The default padding mode still rejects the unpadded tail ---
    ("Zg", False, True, True, ("Error", "Incorrect padding")),
    ("Zm9vYg", False, True, True, ("Error", "Incorrect padding")),
]


def _decode_mode_outcome(
    s: str, *, validate: bool, urlsafe: bool, padding: bool, strict_padding_bits: bool
) -> bytes | tuple[str, str]:
    """``_tors_outcome`` with the mode switches passed explicitly.

    Kept separate so ``_tors_outcome`` keeps calling the extension with the
    new keywords omitted: that is what makes the defaults-equality test a real
    comparison against the live signature defaults rather than a tautology.
    """
    try:
        return b64_decode(
            s,
            validate=validate,
            urlsafe=urlsafe,
            padding=padding,
            strict_padding_bits=strict_padding_bits,
        )
    except Exception as exc:  # noqa: BLE001 - the battery's own classification
        return type(exc).__qualname__, str(exc)


def _stdlib_optional_outcome(s: str, *, validate: bool, urlsafe: bool) -> bytes | tuple[str, str]:
    """The stdlib outcome after completing only a wholly unpadded final quad."""
    translated = (
        s.translate(str.maketrans({"-": "+", "_": "/", "+": "!", "/": "!"}))
        if urlsafe
        else s
    )
    data_positions = [
        index
        for index, char in enumerate(translated)
        if (char.isascii() and char.isalnum()) or char in "+/"
    ]
    remainder = len(data_positions) % 4
    last_data = data_positions[-1] if data_positions else -1
    if remainder in (2, 3) and "=" not in translated[last_data + 1 :]:
        translated += "=" * (4 - remainder)
    return _stdlib_outcome(translated, validate)


class TestUrlSafeAndUnpaddedDecoding:
    """The two independent decode axes: RFC 4648 §5's alphabet and §3.2's
    optional padding. Python 3.12-3.14 has no padding switch on
    ``base64.b64decode``, Python 3.15's ``base64.b64decode(..., padded=False)``
    forbids padding altogether (raising on ``"Zg=="``) whereas tors's
    ``padding=False`` accepts both canonical padded and wholly unpadded tails,
    and ``base64.urlsafe_b64decode`` is a lenient translated-alphabet wrapper
    (``b64decode(s.translate(...))`` with no ``validate=``), so neither mode has
    the row-for-row stdlib differential the default spelling has. Their contract
    is therefore pinned three ways: the literal battery, cross-alphabet
    rejection, and round-trip symmetry with the encoder in the same mode.

    The default decode path is unchanged: ``urlsafe=False, padding=True`` is
    exactly the legacy ``decode(s, strict)`` machine, and
    ``test_the_default_keywords_are_the_legacy_spelling`` pins that equality
    against the existing battery path."""

    @pytest.mark.parametrize(
        ("s", "urlsafe", "padding", "validate", "expected"),
        _DECODE_MODE_BATTERY,
        ids=[
            f"{s!a}-{'urlsafe' if u else 'standard'}-"
            f"{'required' if p else 'optional'}-{'strict' if v else 'lenient'}"
            for s, u, p, v, _ in _DECODE_MODE_BATTERY
        ],
    )
    def test_each_recorded_row(
        self,
        s: str,
        urlsafe: bool,
        padding: bool,
        validate: bool,
        expected: bytes | tuple[str, str],
    ) -> None:
        outcome = _decode_mode_outcome(
            s,
            validate=validate,
            urlsafe=urlsafe,
            padding=padding,
            strict_padding_bits=False,
        )
        assert outcome == expected

    @given(
        st.text(
            alphabet=st.sampled_from("AZaz09+/-_=! \n"),
            max_size=12,
        )
    )
    @settings(max_examples=300)
    def test_optional_padding_matches_stdlib_after_completing_only_the_final_quad(
        self, s: str
    ) -> None:
        if not _STDLIB_FIXED:
            pytest.skip("optional-padding differential requires the post-fix stdlib decoder")
        for urlsafe in (False, True):
            for validate in (True, False):
                assert _decode_mode_outcome(
                    s,
                    validate=validate,
                    urlsafe=urlsafe,
                    padding=False,
                    strict_padding_bits=False,
                ) == _stdlib_optional_outcome(s, validate=validate, urlsafe=urlsafe), (
                    f"{s=!r} {urlsafe=} {validate=}"
                )

    @pytest.mark.parametrize(
        ("urlsafe", "padding"),
        [
            pytest.param(False, True, id="standard-padded"),
            pytest.param(False, False, id="standard-unpadded"),
            pytest.param(True, True, id="urlsafe-padded"),
            pytest.param(True, False, id="urlsafe-unpadded"),
        ],
    )
    def test_every_mode_round_trips_its_own_encoder_output(
        self, urlsafe: bool, padding: bool
    ) -> None:
        for raw in (b"", b"f", b"fo", b"foo", b"foob", bytes(range(64)), bytes(range(256))):
            encoded = b64_encode_bytes(raw, urlsafe=urlsafe, padding=padding)
            assert b64_decode(encoded, urlsafe=urlsafe, padding=padding) == raw
            # Optional padding also accepts the canonical padded spelling, so
            # a padded encoder's output decodes under both padding modes.
            assert b64_decode(encoded, urlsafe=urlsafe, padding=False) == raw

    def test_the_default_keywords_are_the_legacy_spelling(self) -> None:
        for validate in (True, False):
            for s in ("Zm9v", "Zg==", "Zg", "Z", "Zm9v!", "Zg==Zg==", "===="):
                assert _decode_mode_outcome(
                    s,
                    validate=validate,
                    urlsafe=False,
                    padding=True,
                    strict_padding_bits=False,
                ) == _tors_outcome(s, validate), f"{s!r} validate={validate}"

    def test_the_stdlib_urlsafe_oracle_decodes_padded_url_safe_output(self) -> None:
        # An independent alphabet oracle: the stdlib's own §5 translation maps
        # the encoder's ``-``/``_`` output back to the original bytes.
        for raw in (b"", b"f", b"fo", b"foo", b"foob", bytes(range(256))):
            encoded = b64_encode_bytes(raw, urlsafe=True)
            assert base64.urlsafe_b64decode(encoded) == raw

    @given(st.binary(max_size=48))
    @settings(max_examples=300)
    def test_urlsafe_lenient_decode_equals_the_stdlib_oracle(self, raw: bytes) -> None:
        s = base64.urlsafe_b64encode(raw).decode("ascii")
        assert b64_decode(s, urlsafe=True, validate=False) == base64.urlsafe_b64decode(s)

    @pytest.mark.parametrize(
        ("urlsafe", "padding"),
        [
            pytest.param(True, True, id="urlsafe-required"),
            pytest.param(True, False, id="urlsafe-optional"),
            pytest.param(False, False, id="standard-optional"),
        ],
    )
    def test_argument_boundary_is_checked_before_the_new_modes(
        self, urlsafe: bool, padding: bool
    ) -> None:
        # The ASCII/surrogate boundary runs before any decoding, so it is
        # independent of the mode switches and keeps the stdlib's plain
        # ValueError type.
        for bad in ("\u00f1", "Zg\udcff", "\udcffZg=="):
            with pytest.raises(ValueError, match="only ASCII") as excinfo:
                b64_decode(bad, urlsafe=urlsafe, padding=padding)
            assert type(excinfo.value) is ValueError


# The strict-padding-bits flag's literal battery (RFC 4648 §3.5): every row
# runs with ``strict_padding_bits=True``, and the non-canonical twin of each
# canonical pair differs only in the final symbol's unused low bits (4 bits
# for a 2-symbol tail, 2 for a 3-symbol tail), which is the exact condition
# the flag rejects. (input, urlsafe, padding, validate) -> expected.
_STRICT_BITS_BATTERY: list[tuple[str, bool, bool, bool, bytes | tuple[str, str]]] = [
    # --- canonical final symbols stay accepted, padded and unpadded ---
    ("", False, True, True, b""),
    ("Zm9v", False, True, True, b"foo"),
    ("Zm9vYmFy", False, True, True, b"foobar"),
    ("Zg==", False, True, True, b"f"),
    ("Zg", False, False, True, b"f"),
    ("Zm8=", False, True, True, b"fo"),
    ("Zm8", False, False, True, b"fo"),
    ("--8=", True, True, True, b"\xfb\xef"),
    ("--8", True, False, True, b"\xfb\xef"),
    ("aQ==", True, True, True, b"i"),
    # --- 2-symbol tails (4 unused bits): a non-zero low nibble is rejected ---
    ("Zh==", False, True, True, ("Error", "Incorrect padding")),
    ("Zv==", False, True, True, ("Error", "Incorrect padding")),
    ("Zh", False, False, True, ("Error", "Incorrect padding")),
    ("aR==", True, True, True, ("Error", "Incorrect padding")),
    # --- 3-symbol tails (2 unused bits): a non-zero low bit pair is rejected ---
    ("Zm9=", False, True, True, ("Error", "Incorrect padding")),
    ("Zm9", False, False, True, ("Error", "Incorrect padding")),
    ("--9=", True, True, True, ("Error", "Incorrect padding")),
    ("--9", True, False, True, ("Error", "Incorrect padding")),
    # --- lenient mode: line-wrapped canonical output passes, and the padded
    # --- non-canonical twin fails where its pad completes the quantum ---
    ("Zg==\n", False, True, False, b"f"),
    ("Zm9vYg==\n", False, True, False, b"foob"),
    ("Zg==Zg==", False, True, False, b"f\x06`"),
    ("Zh==\n", False, True, False, ("Error", "Incorrect padding")),
    ("Zh==Zg==", False, True, False, ("Error", "Incorrect padding")),
    # --- orthogonal to validate and padding on every other axis ---
    ("Zh==", False, True, False, ("Error", "Incorrect padding")),
    ("Zm9=", False, True, False, ("Error", "Incorrect padding")),
    ("Zm9", False, False, False, ("Error", "Incorrect padding")),
    ("Zh", False, False, False, ("Error", "Incorrect padding")),
]


class TestStrictPaddingBits:
    """RFC 4648 §3.5's canonical trailing-bit rule as the optional
    ``strict_padding_bits`` keyword: orthogonal to ``validate``, ``urlsafe``,
    and ``padding``, rejecting a non-zero unused bit in the final symbol with
    the same real ``binascii.Error`` every other decode error uses. Off by
    default, where the non-canonical spelling stays accepted exactly as
    ``base64.b64decode`` accepts it."""

    @pytest.mark.parametrize(
        ("s", "urlsafe", "padding", "validate", "expected"),
        _STRICT_BITS_BATTERY,
        ids=[
            f"{s!a}-{'urlsafe' if u else 'standard'}-"
            f"{'required' if p else 'optional'}-{'strict' if v else 'lenient'}"
            for s, u, p, v, _ in _STRICT_BITS_BATTERY
        ],
    )
    def test_each_recorded_row(
        self,
        s: str,
        urlsafe: bool,
        padding: bool,
        validate: bool,
        expected: bytes | tuple[str, str],
    ) -> None:
        outcome = _decode_mode_outcome(
            s,
            validate=validate,
            urlsafe=urlsafe,
            padding=padding,
            strict_padding_bits=True,
        )
        assert outcome == expected

    def test_raises_the_real_binascii_error_with_the_incorrect_padding_message(self) -> None:
        """The flag's rejection is the same real ``binascii.Error`` (and so
        the same ``ValueError`` subclass) as every other decode error, with the
        one message the core already renders for ``IncorrectPadding``."""
        for s, kwargs in [
            ("Zh==", {}),
            ("Zm9=", {}),
            ("--9=", {"urlsafe": True}),
            ("Zh", {"padding": False}),
        ]:
            with pytest.raises(binascii.Error, match="^Incorrect padding$") as excinfo:
                b64_decode(s, strict_padding_bits=True, **kwargs)
            assert type(excinfo.value) is binascii.Error
            assert isinstance(excinfo.value, ValueError)

    @pytest.mark.parametrize(
        ("s", "kwargs"),
        [
            ("Zh==", {}),
            ("Zv==", {}),
            ("Zm9=", {}),
            ("Zh", {"padding": False}),
            ("Zm9", {"padding": False}),
            ("--9=", {"urlsafe": True}),
            ("aR==", {"urlsafe": True}),
        ],
        ids=lambda value: value if isinstance(value, str) else "",
    )
    def test_off_keeps_the_legacy_acceptance(self, s: str, kwargs: dict) -> None:
        """With the flag off (the default, spelled out) the non-canonical
        symbol decodes exactly as before; turning the flag on rejects the same
        input. The pair is what makes the flag additive rather than a behavior
        change to the shipped spelling."""
        decoded = b64_decode(s, **kwargs)
        assert b64_decode(s, strict_padding_bits=False, **kwargs) == decoded
        with pytest.raises(binascii.Error, match="Incorrect padding"):
            b64_decode(s, strict_padding_bits=True, **kwargs)

    @given(st.binary(max_size=96))
    @settings(max_examples=300)
    def test_accepts_every_canonical_encoder_output(self, raw: bytes) -> None:
        """The encoder only ever emits canonical quanta, so its output must
        decode under the flag in every mode: the rejection is confined to
        inputs no conforming encoder produces."""
        for urlsafe in (False, True):
            for padding in (True, False):
                encoded = b64_encode_bytes(raw, urlsafe=urlsafe, padding=padding)
                assert (
                    b64_decode(encoded, urlsafe=urlsafe, padding=False, strict_padding_bits=True)
                    == raw
                )


class TestArgumentContract:
    @pytest.mark.parametrize(
        "not_str",
        [b"Zm9vYg==", bytearray(b"Zm9vYg=="), memoryview(b"Zm9vYg=="), 123, None],
        ids=["bytes", "bytearray", "memoryview", "int", "none"],
    )
    def test_non_str_arguments_raise_type_error(self, not_str: object) -> None:
        """The signature is ``s: str``, the str-side counterpart of
        ``b64_encode_bytes``'s bytes-only contract. (stdlib also accepts
        bytes-likes; that spelling stays with the stdlib.)"""
        with pytest.raises(TypeError):
            b64_decode(not_str)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "keyword", ["validate", "urlsafe", "padding", "strict_padding_bits"]
    )
    @pytest.mark.parametrize(
        "value", [1, 0, "true", None, 1.0], ids=["int1", "int0", "str", "none", "float"]
    )
    def test_non_bool_keywords_raise_type_error(self, keyword: str, value: object) -> None:
        """``validate``, ``urlsafe``, ``padding`` and ``strict_padding_bits``
        are booleans at the boundary: pyo3's ``bool`` extraction raises
        ``TypeError`` for any non-``bool`` (ints, strings, ``None``) rather
        than truth-testing an arbitrary object."""
        with pytest.raises(TypeError):
            b64_decode("Zm9v", **{keyword: value})  # type: ignore[arg-type]

    def test_mode_keywords_are_keyword_only(self) -> None:
        """Every switch after ``s`` is keyword-only, so a positional call is a
        ``TypeError`` rather than a silent reinterpretation of the arguments."""
        with pytest.raises(TypeError):
            b64_decode("Zg==", True, False, True, True)

    @pytest.mark.parametrize("validate", [True, False])
    def test_non_ascii_str_raises_value_error_before_any_decoding(self, validate: bool) -> None:
        """``base64.b64decode`` refuses a non-ASCII ``str`` with plain
        ``ValueError`` from ``_bytes_from_decode_data``, before binascii is
        ever reached, so tors must too: same type (not binascii.Error), same
        message, in both validate modes."""
        ascii_only = "string argument should contain only ASCII"
        with pytest.raises(ValueError, match=ascii_only) as excinfo:
            b64_decode("\u00f1", validate=validate)
        assert type(excinfo.value) is ValueError

    @pytest.mark.parametrize("surrogate", ["\udcff", "\udcffZg==", "Zg==\udcff"])
    @pytest.mark.parametrize("validate", [True, False])
    def test_lone_surrogates_raise_the_stdlibs_plain_value_error(
        self, surrogate: str, validate: bool
    ) -> None:
        """A ``str`` holding lone surrogates (possible in CPython, impossible
        in UTF-8) meets the stdlib's ``s.encode("ascii")`` inside
        ``_bytes_from_decode_data``, whose handler converts the encode
        failure to the same plain ``ValueError`` every other non-ASCII str
        gets, measured on 3.12.7 and 3.13.14, and the same on every
        supported interpreter. tors raises that ValueError at the argument
        boundary instead of letting the UTF-8 borrow surface pyo3's own
        ``UnicodeEncodeError`` (a subclass of ValueError, so naive
        ``pytest.raises(ValueError)`` would pass; the ``type(...) is``
        assertion is the actual pin)."""
        with pytest.raises(
            ValueError, match="string argument should contain only ASCII"
        ) as excinfo:
            b64_decode(surrogate, validate=validate)
        assert type(excinfo.value) is ValueError
        try:
            base64.b64decode(surrogate, validate=validate)
        except ValueError as stdlib_exc:
            assert type(stdlib_exc) is ValueError
            assert str(stdlib_exc) == str(excinfo.value)
        else:  # pragma: no cover - the stdlib raising here is measured
            pytest.fail("the running stdlib accepted a lone-surrogate str")
