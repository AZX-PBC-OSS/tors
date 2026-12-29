# API reference

Every function releases the GIL for its whole native pass (`py.detach`); the
GIL-held residue of a call is only pyo3's argument borrow and the return
marshalling. One deliberate exception is `utf8_byte_len`'s
no-detach spelling — its whole body is the argument borrow plus an O(1) read,
so a detach would bracket no work and starve a co-resident event loop's
heartbeat instead of feeding it (the inverted static pin in
`tests/test_utf8_byte_len.py` holds this both ways: utf8 must NOT detach,
utf16's twin must). `unfold_spans` follows the detached-core model with
GIL-yielding chunked marshalling: it validates and extracts caller spans under
a 2,000,000-span ceiling (`ValueError` past the cap), runs the span mapping
detached under `py.detach`, and releases the GIL once per ~7ms (sampled at
4,096-item boundaries) on large input and output batches (and
`FoldedText.origins` / `FoldedText.origin_ends` build their fresh Python lists
with the same ~7ms / 4,096-item release cadence on large maps). The heartbeat
cells in `tests/test_gil_release.py` cover the fold-family functions' native
passes and `unfold_spans` behaviorally.
Signatures below are the typed surface of
`python/tors/__init__.pyi` (with public type aliases and `TypedDict`s
defined in `python/tors/_types.py` and re-exported by both `tors` and
`python/tors/__init__.pyi`), pinned to the live functions by
`tests/test_pyi_drift.py`.

## Lone surrogates

A Python `str` may hold lone surrogates (`U+D800`–`U+DFFF`), which UTF-8
cannot encode. Surfaces that re-encode or hash the text (`normalize`,
`finalize`, `nfc`/`nfd`/`nfkc`/`nfkd`, `strip_accents`, ...) refuse such a
`str` with `UnicodeEncodeError` ("surrogates not allowed").

The folding, control, redaction, scrubbing, key-matching, multi-pattern
replace, compiled-regex, and HTML-extraction surfaces are total over every
Python `str` `text` argument:
`has_visible_ink`, `strip_invisible`, `fold_with_offsets`, `strip_controls`,
`strip_unstorable`, `strip_html_tags`,
every `CompiledRedactor` scan method,
`CompiledKeyMatcher.matching_key`/`is_sensitive`, `scrub_log_text`,
`scrub_pii`/`scrub_pii_report`, `scrub_secrets`/`scrub_secrets_report`,
`replace_many`, `replace_many_masked`, `CompiledPatterns.replace_many`,
`CompiledPatterns.replace_all`,
`CompiledPatterns.replace_many_masked`, and every `CompiledRegex` scan
method (`is_match`, `search`, `find_spans`, `replace_all`).
They neutralize each lone surrogate to
exactly one `U+FFFD` at the same character index and remember that position
as non-printable (a lone surrogate's `str.isprintable()` is `False`, a literal
`U+FFFD`'s is `True`), so:

- `has_visible_ink` treats it as no ink;
- `renderless` / `nfkc_renderless` / `ascii_printable` folding and
  `strip_invisible(mode="renderless")` drop it, while `minimal`,
  `default_ignorable`, `nfkc_invisible`, and `nfkc_default_ignorable` keep the
  replacement `U+FFFD`;
- `strip_controls(mode="nonprintable")` collapses it into its non-printable
  run, while `mode="c0"` keeps the replacement (a surrogate is not a C0
  control);
- `strip_unstorable` deletes it outright, with every `U+0000`: a surrogate has
  no UTF-8 spelling and a NUL is rejected by PostgreSQL, so neither belongs in
  a string bound for storage;
- a raw scan sees the replacement as an ordinary printable `U+FFFD`
  character: a class wide enough to contain it (a `non_ws_delim` run, the log
  scrub's userinfo password run) redacts it with the rest of its run, while a
  narrow class (an ASCII token, digit, or key grammar) cannot span it. Either
  way the scan is total, and `find_spans`, `scrub_report`, `scrub_pii_report`,
  and `scrub_secrets_report` keep reporting exact character indices into the
  argument (`text[span["start"]:span["end"]]` is the true match even after
  an adjacent high+low pair);
- a key query is the same story: the surrogate becomes one `U+FFFD` before
  matching, and it is never a separator, so it cannot close a `token`
  segment;
- `replace_many`, `replace_many_masked`, `CompiledPatterns.replace_many`,
  `CompiledPatterns.replace_all`, and `CompiledPatterns.replace_many_masked`
  neutralize each lone surrogate in
  `text` 1:1 to `U+FFFD` (matching the redaction entry points), while
  replacement keys, replacement values, compiled patterns, `mask`, and
  `replacement` stay strict UTF-8;
- a `CompiledRegex` scan neutralizes the surrogate before matching, so the
  replacement `U+FFFD` is an ordinary printable character a class can match,
  and `find_spans` reports indices into the argument (`text[start:end]` names
  the surrogate's position even though the matched scalar is the
  replacement); its `pattern` and `replacement` stay strict UTF-8;
- in folded scans (`scrub_folded`, `contains_folded`, `find_spans_folded`, and
  `matched_labels_folded`), printability-sensitive fold modes (`renderless`,
  `nfkc_renderless`, and `ascii_printable`) treat the neutralized surrogate as
  non-printable, just as `fold_with_offsets` does, so a secret split by a lone
  surrogate is revealed under those modes, while `nfkc_invisible` and
  `nfkc_default_ignorable` (along with `minimal` and `default_ignorable`)
  retain ordinary `U+FFFD` behavior. By contrast, a literal `U+FFFD` stays
  printable under `minimal`, `default_ignorable`, `renderless`,
  `nfkc_invisible`, and `nfkc_default_ignorable` (and `nfkc_renderless`
  intentionally drops literal `U+FFFD` as an evasion-fold character so
  replacement characters cannot split secrets or identifiers).

Config arguments stay strict: a surrogate in `salt=`, `rules=`, `families=`,
`mode=`, `tag_separator=`, a compiled rule spec, a `CompiledRegex` pattern or
replacement, or `replace_many*`'s keys, values, patterns, or `mask` still
raises `UnicodeEncodeError` before a single character of text is scanned.

Output text is always valid UTF-8. A surrogate-bearing input never returns
the original object (even when the transform is otherwise the identity), and,
with offsets requested, `fold_with_offsets` reports the exact 1:1 offset map —
an adjacent high+low pair stays two characters, never one astral scalar.

Cost: a valid-UTF-8 input keeps the zero-copy borrow, adding no
surrogate-specific work to the existing borrow, detached transform, and output
marshalling. A surrogate-bearing input pays one O(n) GIL-held
extraction (its `surrogatepass` UTF-8 encoding — the one residue outside the
opening paragraph's argument-borrow-plus-marshalling bound) before the same
detached pass; only a `str` something decoded or spliced a surrogate into
reaches that lane.

## `tors.normalize`

```python
def normalize(text: str) -> str: ...
```

Applies, in order:

1. Unicode NFC normalization.
2. `\r\n` and `\r` folded to `\n`.
3. Trailing whitespace (spaces/tabs) before a newline is dropped.
4. Runs of 3 or more consecutive newlines collapse to exactly 2.
5. A final strip, using Python's exact whitespace set (including the `0x1c`-`0x1f`
   separator control characters, which `str.strip()` treats as whitespace but Rust's
   `char::is_whitespace()` does not).

This is a common preprocessing pipeline for text extracted from PDFs, OCR, and other messy
sources.

### GIL behavior

The entire transform runs inside `py.detach` (PyO3's GIL-release call): the GIL is free
for the rest of your program for the whole call, not just part of it. This is the reason
`tors` exists: Python's `re` module and `str` methods never release the GIL regardless of
input size, so the equivalent pure-Python pipeline holds the GIL for its whole duration no
matter what thread it runs on.

### Identity return

When the complete pipeline is a no-op on the input, i.e. already NFC (Unicode
quick-check Yes), no CR, no spaces/tabs before a newline, no 3+ newline runs, and no
whitespace at either end, `normalize` returns the original input object:

```python
tors.normalize(s) is s  # True whenever the pipeline changes nothing
```

Zero allocation, zero copy, zero marshalling (the same idiom CPython's
`unicodedata.normalize` fast path uses). An output-equals-input comparison after any
full pass extends the guarantee beyond provably-clean input: `tors.normalize(s) is s`
holds exactly whenever `tors.normalize(s) == s`. The same contract applies to
`tors.nfc` / `nfd` / `nfkc` / `nfkd`, `tors.strip_accents`, `tors.html_unescape`,
`tors.strip_html_tags`, and the string element of
`tors.finalize` / `tors.finalize_utf8`.

### Example

```python
import tors

tors.normalize("line one  \n\n\n\nline two\r\n")
# "line one\n\nline two"
```

**Async**: `await tors.aio.normalize(...)` runs this under `asyncio.to_thread` (see [Async use](async.md); the facade is a submodule — `import tors.aio` once, not an attribute of `import tors`).

## `tors.finalize`

```python
def finalize(text: str) -> tuple[str, str]: ...
```

`(normalize(text), sha256)` in the same single GIL-released pass, where `sha256` is the
lowercase-hex SHA-256 of the normalized text's UTF-8 bytes: byte-identical to
`hashlib.sha256(normalized.encode("utf-8")).hexdigest()`. It exists for pipelines that
normalize then content-hash (dedupe gates), collapsing two whole-text passes into one.
On the identity path the digest is computed straight from the borrowed input buffer and
the string element is the original object (`tors.finalize(s)[0] is s` when the pipeline
changes nothing). A `str` holding lone surrogates is refused at the argument boundary
with `UnicodeEncodeError` ("surrogates not allowed"): pyo3's `&str` extraction
behavior, the same boundary `normalize` and the other re-encoding surfaces here
share — and the opposite of the folding, control, and scrubbing surfaces,
which neutralize lone surrogates 1:1 instead (see
[Lone surrogates](#lone-surrogates)).

```python
text, digest = tors.finalize("line one  \n\n\n\nline two\r\n")
# ("line one\n\nline two", "e986ba08...f7b942a")
```

**Async**: `await tors.aio.finalize(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.strip_controls`

```python
def strip_controls(
    text: str,
    *,
    mode: Literal["c0", "nonprintable"] = "c0",
    strip_ansi: bool = False,
    replacement: Literal[" ", ""] = " ",
) -> str: ...
```

Replace every maximal run of scrubbed characters with a single ASCII space
(or delete it), one GIL-released native pass. Two modes, each a pinned
contract:

- `c0` (the default) — C0 controls (`U+0000`–`U+001F`, tabs and newlines
  included) and DEL (`U+007F`), byte-identical with the default replacement
  to `re.compile(r"[\x00-\x1f\x7f]+").sub(" ", text)`. The shape
  model-authored display text needs before it is stored or served (a chatty
  or injected model cannot plant terminal control sequences in a row the UI
  renders).

- `nonprintable` — every maximal run of non-printable scalars, collapsed to
  one space: C0, DEL, C1 (`U+0080`–`U+009F`), line/paragraph separators
  (`U+2028`, `U+2029`), format/bidi controls (`U+200B`, `U+202E`,
  `U+2066`–`U+2069`), non-ASCII spaces (`U+00A0`, `U+3000`, ...), and
  unassigned/private-use scalars — Unicode 16.0.0 `str.isprintable()`
  semantics, the same pinned table the folding surface reasons from. The
  maximal scrub for text that must not carry any non-printable character
  onto a wire or into a log. Printable but renderless scalars such as
  `U+2800` and `U+3164` are preserved; use
  `strip_invisible(..., mode="renderless")` when those must be removed too.

Two scope cuts on the default mode. C1 controls (`U+0080`–`U+009F`) pass
through untouched there: the adopted call-site regexes do not cover them
either, so covering them in the default would silently change adopted
behavior — the maximal scrub is its own pinned mode, not a silent widening.
And `\t`, `\n`, `\r` are scrubbed (they are C0): do not reach for the default
on multi-line prose you want to keep line-shaped. No edge strip either: a
scrubbed run at either end becomes an edge space for the caller to
`.strip()`.

`strip_ansi=True` removes ANSI/VT500 escape sequences in the same pass: 7-bit
`ESC`-prefixed CSI (including private and multi-parameter forms), OSC
(terminated by BEL, 7-bit `ESC \`, or 8-bit `U+009C` ST), DCS, SOS/PM/APC,
and two-byte or intermediate-byte `ESC` sequences, together with their 8-bit
C1 equivalents (`U+0090`, `U+0098`, `U+009B`, `U+009D`, `U+009E`, `U+009F`).
An unterminated sequence at end of input is dropped. A scrubbed run interrupted
by a removed sequence stays one run, so
`strip_controls("\x00\x1b[31m\x00", strip_ansi=True) == " "`. Non-ASCII text
is classified one scalar at a time, so a UTF-8 continuation byte that happens
to equal `0x9C` never terminates a sequence: `"Ü"` stays text.

`replacement` is the closed policy for a scrubbed run: `" "` (the default)
writes one space and `""` deletes the run entirely. Any other string raises
`ValueError` naming the accepted pair, so a caller cannot amplify output by
substituting a longer marker for every control character. `strip_ansi` and
`replacement` are independent: the default pair reproduces the original
`strip_controls(text)` result byte for byte.

`tors.strip_controls(s, **options) is s` exactly when `s` is surrogate-free
and survives every requested policy unchanged.

A lone surrogate is neutralized to `U+FFFD` at the argument boundary:
`nonprintable` collapses it with the surrounding non-printable run
(`strip_controls("a\ud800b", mode="nonprintable") == "a b"`), while `c0`
keeps the replacement (`== "a\ufffdb"`). See
[Lone surrogates](#lone-surrogates).

```python
tors.strip_controls("score: 4\x00\x01great\x7f")
# "score: 4 great "
tors.strip_controls("score\u200b: 4\u00a0great", mode="nonprintable")
# "score : 4 great"
tors.strip_controls("render\x1b[31mred\x1b[0m text", strip_ansi=True)
# "renderred text"
tors.strip_controls("line one\x00\x00line two", replacement="")
# "line oneline two"
```

**Async**: `await tors.aio.strip_controls(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.strip_unstorable`

```python
def strip_unstorable(text: str) -> str: ...
```

Delete every scalar a PostgreSQL string value cannot hold, one GIL-released
native pass: `U+0000` and every lone UTF-16 surrogate. Nothing else is
touched. `\n`, `\r`, `\t`, the remaining C0 controls and DEL, C1 controls, a
literal `U+FFFD`, and all ordinary Unicode, astral scalars included, survive
verbatim.

This is the primitive for text bound for a `text`/`varchar` column or a
`jsonb` string value: PostgreSQL rejects `U+0000` outright, and a lone
surrogate has no UTF-8 spelling. It is deliberately narrower than
[`strip_controls`](#torsstrip_controls): it deletes rather than replaces, and
it keeps control characters that are storable but not display-friendly. Reach
for `strip_controls` when a control run must become one space or disappear.

It is **not** a raw JSON escaper. It does not quote, backslash-escape, or
validate JSON syntax, and it leaves every JSON-significant character in place:
the result is a storable string, not a serialized JSON document.

`tors.strip_unstorable(s) is s` exactly when `s` holds no NUL and no lone
surrogate. A surrogate-bearing argument never comes back as the original
object: each surrogate is deleted, so the output is always valid UTF-8.

```python
tors.strip_unstorable("line one\x00line two")
# "line oneline two"
tors.strip_unstorable("keep \t\r\n and \ufffd")
# "keep \t\r\n and \ufffd": unchanged, and the same object
tors.strip_unstorable("a\ud800b")
# "ab": the lone surrogate is deleted, not replaced
```

**Async**: `await tors.aio.strip_unstorable(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## Input limits on the scrubbers

`tors.scrub_log_text`, `tors.scrub_pii`, `tors.scrub_secrets` and their
`tors.aio` twins take the same input-limit options as
[`tors.CompiledRedactor`](#torscompiledredactor), parsed by the same Rust
module and the same boundary, so the two surfaces share one vocabulary and one
fail-closed policy:

```python
LimitExceededAction = Literal["throw", "redact"]

# Every scrubber, and its tors.aio twin, adds these keyword-only parameters.
max_input_chars: int | None = None
on_limit_exceeded: LimitExceededAction = "throw"
overflow_replacement: str | None = None
```

- `max_input_chars=None` (the default) is unbounded, exactly the call made
  without it: every existing caller keeps its result byte for byte.
- The cap counts **Unicode scalar values** (a lone surrogate and an astral
  scalar each count one), is inclusive, and is read from the `str`'s own
  character count *before* the text crosses into the engine, so an oversized
  input is never copied, never neutralized and never scanned.
- It applies whatever `rules` selects, `rules=[]` included: the identity lane
  still refuses rather than echoing an oversized text back.
- `on_limit_exceeded="throw"` (the default) raises `ValueError` carrying
  `.kind == "input_limit_exceeded"` and the message
  `max_input_chars exceeded: more than N characters`: a character count only,
  never a byte count.
- `on_limit_exceeded="redact"` answers `overflow_replacement` (default
  `"***"`) without reading the text, so the answer is never the argument and
  never a partly scanned prefix. While `scrub_pii` and `scrub_secrets` emit
  correlation tokens (`<head>~<digest>` or PII tags) for normal matches,
  `scrub_log_text` masks matches with `"***"`, and it leaves a value that is
  already exactly one `scrub_secrets` correlation token alone, so the two
  surfaces compose; configure a distinct marker
  (such as `"[too long]"`) if callers need to tell an overflow from a normal
  redaction. A replacement longer than 64 KiB, or one configured under
  `"throw"`, raises `ValueError` with `.kind == "refused"`.
- The report twins (`tors.scrub_pii_report`, `tors.scrub_secrets_report`) take
  `max_input_chars` only, and always refuse an oversized text: a report that
  could not be completed must never look clean.

Validation is ordered: argument types first, then `rules`/`families`/`salt`,
then the limit options, then the cap, then the scan. A typo in a rule name is
therefore always reported as that typo, never as a limit refusal.

```python
import tors

tors.scrub_log_text("postgres://u:pw@h", max_input_chars=17)
# 'postgres://u:***@h'
tors.scrub_log_text("postgres://u:pw@h", max_input_chars=8)
# ValueError: max_input_chars exceeded: more than 8 characters
tors.scrub_secrets(
    "AKIAIOSFODNN7EXAMPLE",
    max_input_chars=4,
    on_limit_exceeded="redact",
    overflow_replacement="[too long]",
)
# '[too long]'
tors.scrub_pii_report("a@b.co", max_input_chars=2)
# ValueError: max_input_chars exceeded: more than 2 characters
```

**Async**: the `tors.aio` twins take the same options and enforce them in the
worker thread (see [Async use](async.md)).

## `tors.scrub_pii`

```python
def scrub_pii(
    text: str,
    rules: Sequence[PiiRuleName] | None = None,
    *,
    salt: str | None = None,
    families: Sequence[str] | None = None,
    max_input_chars: int | None = None,
    on_limit_exceeded: LimitExceededAction = "throw",
    overflow_replacement: str | None = None,
) -> str: ...

# PiiRuleName = Literal["contact_email", "contact_phone", "api_keys",
#                      "iban", "credit_card", "us_ssn", "ipv4"]
```

Replace contact material — email addresses and phone numbers —
credential material — provider/platform API keys — and, opt-in,
checksum/structurally validated identifiers — payment cards, US SSNs,
IBANs and IPv4 addresses — inside
free text with correlation tokens, in one GIL-released pass. The call-site
driver: telemetry is the one store a data purge cannot reach, so an error
excerpt, rejection message, or response-body excerpt that echoes a person's
address or number — or the credential the request authenticated with —
must be scrubbed before it reaches the log: provider and platform error
text can quote the credential back (five private consumers evidenced; the
strongest, a platform whose own code comments that a vendor auth failure
"can quote the key" and keeps the full text in an admin-served ledger).
The contact rules are a port of a private consumer's telemetry-safety
module, pinned byte-identical to it at `salt=""`; the api_keys rule is an
extension past that contract.

What the tokens are: `@domain~<digest>` for an email (the domain is the
non-identifying half an operator actually reasons about — "the ambiguity is on
the corporate domain"), `prefix~<digest>` for a phone number, where `prefix`
is the dialling prefix of a `+`-led match: its first three code points (a
canonical E.164's country code: `"+47"` compact, `"+1 "` for the
international spelling of a NANP number, where the third code point is the
space), while any other spelling gets the digest alone: a domestic match's
head digits are the area code, the identifying half of the number, exactly
the context a visible prefix would surface, and `<family prefix>~<digest>`
for an API key, where the family
prefix is kept VERBATIM (`sk-`, `sk-ant-`, `github_pat_`, `AIza`, `Bearer`) —
the non-secret half that tells the operator WHICH credential to rotate. In
every rule `<digest>` is the first 12 hex chars of `sha256(salt + match)`.
A token is a correlation handle, not a secret: it lets an operator tie two log
lines to the same address without the record holding the address.

```python
tors.scrub_pii("unknown candidate fungai.chetima@example.com called from +14155552671 twice")
# "unknown candidate @example.com~3aa8d1d0bb1a called from +14~115f5ee5ea90 twice"

tors.scrub_pii("ring +1 (415) 555-2671 about ticket 4096")
# "ring +1 ~dc750721a848 about ticket 4096"
```

The seven rules, a closed set (anything else is a `ValueError` naming it):

- `contact_email` — the deliberately permissive local part
  `[A-Za-z0-9._%+\-]+`, a domain of ASCII letters/digits/dots/hyphens, and a
  two-plus-letter ASCII tail after the largest dot the greedy backtracking
  can reach (`a@b.co9` scrubs `a@b.co` and leaves the `9`; `a@b.c.d` never
  matches; `a@.b.co` matches with the domain kept verbatim). URLs, `mailto:`
  links, and code spans get no special treatment: whatever email sits inside
  them matches — over-matching costs a token where a literal string would
  have read fine, while under-matching leaks. Plus-addressed spellings match
  whole, the tag included: `ada+tag@azx.io` is one match, multiple tags and
  a trailing `+` included (pinned in the battery).
- `contact_phone`, two matchers —
  - *international*: anchored on a literal `+` because a bare digit run is an
    order number, byte count, or timestamp, and redacting that would destroy
    the diagnostic the scrubber exists to preserve. The grammar is the
    ported `\+\d[\d\-. ()]{6,}\d`: a digit directly after the `+`, six or
    more middle class characters, a final digit — the middle counts
    separators, so a long spelling matches on seven digits
    (`+1 415 555`) while `+1234567` never does. The separators are the ones
    humans and upstream APIs use (`( ) - . ` and space); the digit class is
    Unicode Nd (every decimal-digit script); and a `~` or a second `+`
    breaks a run. One run is ONE match: two numbers split by one space
    (`+4712345678 1234567890`) are a single match with a single digest
    over the whole run (space-bridged over-merge, documented not fixed).
    A `+` before a run marks international intent for the whole run: the
    grammar matches, or the run is the ported non-match, and the domestic
    matcher never fires behind a `+` — `+ (415) 555-2671` stays untouched,
    exactly as the source leaves it. `ticket 4096` above survives
    untouched.
  - *domestic* (the extension past the ported source): un-plussed NANP
    shapes — a full run of exactly ten digits, or eleven with an ASCII
    leading `1`, in any `( ) - . ` spelling, `1 (415) 555-2671` and
    `1-415-555-2671` included. THREE discipline rules, all load-bearing:
    (1) the match must carry at least one SEPARATOR STRICTLY BETWEEN its
    first and last digit, so a bare unseparated digit run is never
    scrubbed even at exactly ten digits — it is an order number or id
    (the same reasoning that anchors the international matcher on `+`),
    and neither is a bare run behind a `-`, `.`, `(`, or `)` that the
    span absorbs: the absorbed leading separator is part of the
    spelling, not one between digits; the requirement is also what
    keeps a token's own digest hex unmatchable, so phone-only stays
    strictly idempotent and scrub-twice convergence cannot be chained
    adversarially through chosen digests; (2) the match must start at a
    CLEAN boundary — its first char glued to neither `~` nor a lowercase
    `a`-`f` (the token-interior alphabet: hex `a`-`f` plus `~`, exactly —
    conjunction, not disjunction: either predecessor alone is dirty; not
    "letters" — `g`/`z`/`A`-`F` are clean and still match), so a run
    starting inside a token digest can never flow out through a separator
    into following text (`…~e292cb255128 4096` stays untouched) — and a
    token span itself (`~` + 12 digest hex) is a breaker: runs never
    start inside a digest (the scan resumes after the token instead of
    spending a composed digest-plus-number run whole, which would
    silently swallow the real number after it), and the byte after a
    token is a clean boundary even when the digest ends hex-dirty, so
    an adjacent number still scrubs exactly; and
    (3) no partial match inside a longer run — twelve-plus digits is an
    id, not a phone — EXCEPT the width cut's group re-scan: a wider run
    that bridges numbers with SPACES (`415-555-2671 415-555-2672`) is
    re-scanned at group granularity, and each group the domestic grammar
    accepts (exactly 10 or 11-with-`1` digits, a separator between its
    first and last digit, a clean start, the completing digit followed
    by a space or the run's end) scrubs with its own digest — the old
    whole-run skip silently
    leaked every bridged number. The cut fires on SPACES only, which is
    what keeps the near-miss neighbors out (see the residual list).
    The scanner also steps over a canonical RFC 4122 / 9562 UUID
    (`8-4-4-4-12` groups of ASCII hex in either case, with no version or
    variant nibble check — canonical is the shape, not a validity
    verdict) bounded on both sides by a non-ASCII-alphanumeric character:
    the UUID is opaque non-phone
    material, so its head digits are never redacted and its all-digit
    tail never swallows the number after it (`…-abcdef012345 415
    555-2671` scrubs the phone and leaves the UUID byte-identical). A
    UUID glued to an ASCII alphanumeric is not bounded — it is a
    fragment of a longer identifier, so the guard does not step over it
    and any domestic-phone-shaped digit head still scrubs. The scoping is
    domestic-only: a `+`-led run
    belongs to the international grammar, so
    `+96964210-92db-4a47-b4e4-861204680757` still tokenizes its
    international prefix. Because a match must not depend on a boundary
    a later replacement exposes, a number chained to a UUID by `-`,
    `.`, `(`, or `)` stays unredacted (see the residual list).
    Leading spaces are skipped (word separation); a
    leading structural separator (`-`, `.`, `(`, `)`) is ABSORBED into
    the match, not stripped (`x -415-555-2671` scrubs `-415-555-2671`
    whole); trailing separators survive past the last digit, same as
    international; and eleven digits not led by ASCII `1` are excluded
    (the NANP trunk-prefix shape) — ten-digit runs carry no
    leading-digit check at all, so a `0`-led ten-digit shape
    (`020-794-6095`) scrubs like any other and only its eleven-digit
    `0`-led spelling stays out (the `+` form is the international
    spelling of those). Its token is the digest alone, no digits of the
    number in it; the `+`-led spelling of the same digits is what keeps
    the dialling prefix.
    One reachable interaction is documented rather than fixed: an email
    token whose DOMAIN spells a domestic number (`user@555.1234567.co`)
    has its digit half re-tokenized by the phone pass — over-redaction
    in the safe direction, converging on the second scrub like every
    other shape.
- `api_keys` (the credential extension past the ported source) — the
  evidence-backed closed set of provider/platform key families, each a
  literal prefix plus a minimal tail (the shared `[A-Za-z0-9_-]`
  alphabet except where the table names its own) consumed MAXIMALLY
  (a key glued to further charset material is one long key):

  | family | shape (`tail` is `[A-Za-z0-9_-]` except where the row names its own alphabet) | token prefix |
  |---|---|---|
  | OpenAI | `sk-` / `sk-proj-` / `sk-svcacct-` + tail{20,} | the matched prefix verbatim |
  | Anthropic | `sk-ant-` + tail{20,} | `sk-ant-` |
  | Google | `AIza` + tail{35,} | `AIza` |
  | Fireworks | `fw-` / `fw_` + tail{20,} | verbatim |
  | Modal | `ak-` / `wk-` + tail{20,} | verbatim |
  | GitHub | `ghp_` / `gho_` / `ghu_` / `ghs_` / `ghr_` + tail{36,}; `github_pat_` + tail{22,} | verbatim |
  | GitLab | `glpat-` / `glagent-` / `glsoat-` / `glrtr-` / `glcbt-` / `glptt-` / `glimt-` / `gloas-` / `glft-` / `gldt-` / `glrt-` / `glwt-` / `glffct-` + tail{20,} and `_gitlab_session=` + `[A-Za-z0-9+/=]{40,}` (the token-prefix set of GitLab's documented token overview, the session-cookie marker included) | verbatim |
  | Minted | `azxdev_` + tail{20,}; `wd-` + tail{43,}; `w-` + the legacy unconditional tail{43,} plus a urlsafe-guarded tail{32,42}; `wa-` + a urlsafe-guarded tail{32,}; `cn-` + the first-party Cennan segmented grammar `[A-Za-z0-9_-]{12}` `.` `[A-Za-z0-9_-]{43,}`, alongside the legacy `cn-` + tail{20,} (the Cennan pair is FROZEN) | verbatim |
  | JWT | `Bearer eyJ` + three base64url segments, single-dot separated | `Bearer` |
  | AWS | `AKIA` / `ASIA` + `[0-9A-Z]{16,}`; `A3T` + `[0-9A-Z]{17,}`; `AGPA` / `AIDA` / `AIPA` / `ANPA` / `ANVA` / `AROA` + `[0-9A-Z]{16,}` (the access-key-ID regex's full prefix set — the legacy and resource-ID siblings the same regex carries, every row 20 chars total) | the matched head verbatim |
  | XAI | `xai-` + tail{20,} | `xai-` |
  | GCP OAuth | `ya29.` + tail{20,} | `ya29.` |
  | PEM | `-----BEGIN [words] PRIVATE KEY-----` … `-----END [same words] PRIVATE KEY-----` (the PGP label's ` PRIVATE KEY BLOCK-----` close accepted the same way with at least one label word, both markers required); an unterminated BEGIN is a non-match and the whole block is the match. ZERO algorithm words is RFC 7468 §4's PKCS#8 `PRIVATE KEY` label, so the bare block redacts like any other; a doubled space, a mismatched label and an unterminated block stay refused | `PEM` |
  | Azure | `AccountKey=` + `[A-Za-z0-9+/=]{40,}` | `AccountKey=` |
  | Airtable | `pat` + `[A-Za-z0-9]{14}` `.` + `[0-9a-fA-F]{64,}` (Airtable's 17-character ID, a period, then the secret; the `64+` tail is the maximal-tail broadening) | `pat` |
  | SendGrid | `SG.` + `[A-Za-z0-9_-]{22}` `.` + `[A-Za-z0-9_-]{43,}` (the fixed 69-character key; `43+` maximal tail) | `SG.` |
  | Webhook secret | `whsec_` + `[A-Za-z0-9+/=_-]{24,}`; `whsk_` + `[A-Za-z0-9+/=]{24,}` (Standard Webhooks v1/v2a AND Stripe's `whsec_`, which is not always padded base64) | the matched head verbatim |
  | Hugging Face | `hf_` + `[A-Za-z0-9]{20,}` (alnum-only, so `hf_model_name` never matches) | `hf_` |
  | Groq | `gsk_` + `[A-Za-z0-9]{20,}` (alnum-only, so `gsk_api_key_value` never matches) | `gsk_` |
  | npm | `npm_` + `[A-Za-z0-9]{36,}` | `npm_` |
  | PyPI | `pypi-AgE` + `[A-Za-z0-9_-]{50,}` (both `pypi.org` and `test.pypi.org` macaroons) | `pypi-AgE` |
  | Slack | case-insensitive `xox[abprso]-` + one-or-more digit-run/dash sections + a maximal alnum final run (detect-secrets' Slack detector) | the first four code points (`xoxb`) |
  | Stripe | `sk` / `rk` / `pk` + `_live_` / `_test_` + `[A-Za-z0-9]{24,}` | the matched 8-char prefix verbatim |

  Provenance is per grammar, honestly labelled: PKCS#8 PEM, Airtable,
  SendGrid, Standard Webhooks and the first-party Cennan grammar carry
  verified primary-source locators; `github_pat`'s 22+ floor, Stripe's
  `whsec_`, Hugging Face, Groq, npm and PyPI are OBSERVED/CONSUMER
  grammars with deliberate recall-broadening floors rather than
  published specs (`src/pii_impl.rs`'s `KeyGrammar` doc carries the
  locators and each broadening).

  The minted `w-`/`wa-` gateway bands are the one shape whose length rule
  carries an extra predicate: a 32..=42-byte `w-` tail and every `wa-` tail from 32
  bytes count only when the run looks like a random urlsafe credential
  rather than a human-authored identifier. Splitting the tail on `-` and `_`
  into segments (including the whole tail as one segment when neither
  separator appears), the guard admits a run that is not all ASCII hex, is
  not a canonical `8-4-4-4-12` UUID, has at least one segment carrying
  both a lowercase letter (at any position in that segment) and an
  uppercase letter past that segment's first byte (index > 0), and carries
  either a digit or an adjacent uppercase pair. A 43+-byte `w-` tail stays
  unconditional (the released behaviour), so legacy `w-` credentials keep
  matching whatever they spell; the same 43+-byte kebab slug under `wa-`
  stays visible.

  AWS `AKIA`/`ASIA` access-key IDs are INCLUDED, evidence-backed
  (the table's `aws` row), and so are the Slack `xox…` and Stripe
  `sk_live_`/`pk_live_` shapes and the major-service grammars above.
  Further exclusions are shape decisions, not evidence gaps, each with
  its why:
  the AWS secret key (the 40-char secret carries no public prefix —
  undetectable without false-positive shape matching), Azure client
  secrets (no distinctive public prefix), and Mistral keys (no
  distinctive public prefix). One exclusion is evidence WITH a shape
  cut: Google's OAuth refresh-token spelling `1//…` — the prefix is
  documented, but its verbatim token head would be the one family head
  ending in an Nd digit, and a phone number and a refresh token in one
  space-bridged run (`+14155552671 1//…`) compose a longer international
  phone match through the token's own head (the phone pass runs after
  keys and cannot tell a token head from run material), breaking the
  report's overlap contract. The row waits for a head that ends outside
  the digit class. The set is closed on evidence —
  the families five private consumers' leaked-credential shapes
  backed — and growing it is a new-evidence decision, never a
  drive-by; an unlisted provider's key shape passes through whole.
  The JWT family is MARKER-SCOPED (`Bearer eyJ…` only): a bare `eyJ…`
  triple is never touched, because one consumer's API legitimately
  carries eyJ-shaped non-secret cursors in its payloads, and redacting
  those would destroy the diagnostic this scrubber exists to preserve.
  Three discipline rules. (1) The prefixes are tried LONGEST-FIRST with
  fall-through: `sk-ant-` outranks bare `sk-` when its own grammar
  holds, and a too-short `sk-ant-` tail falls through to the `sk-`
  family on a non-hyphen boundary, whose tail swallows the `ant-`
  spelling — still scrubbed, with the generic prefix. (2) A prefix glued
  to a preceding word character (`[A-Za-z0-9_]`) is MID-TOKEN and never
  fires: `xak-…` and `my_AKIA…` survive whole, the same reasoning as the
  phone rule's clean-boundary cut (in real text a key glued to a word is
  that word's fragment), and it is what keeps a second key glued to a
  token's digest hex from firing, UNLESS that char ends a complete
  escape sequence (`%XX`, `\uXXXX`, `\UHHHHHHHH`, `\xHH`, `\NNN` octal,
  `\X`, or an ANSI CSI sequence `ESC [ params final`): logs carry keys
  inside JSON strings (`\n`), .NET spellings (`\u0027`), URL encodings
  (`%3D`), C byte reprs (`\x1f`), octal spellings (git's quoted-path
  `\346…` output), Python's `ascii()`/`backslashreplace` non-BMP
  spelling (`\U0001F600`), and ANSI-colored terminal output
  (`\x1b[31m…`), and the escape's tail letter/digit is formatting
  material, not the word a key head would be glued to. A literal ASCII
  `-` directly before the head (not ending an escape/CSI or opening PEM)
  is accepted by unambiguous vendor prefixes (`AKIA`/`ASIA`/AWS
  siblings, `hf_`, `gsk_`, `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`,
  `github_pat_`, Stripe `sk_live_`/`sk_test_`/`pk_live_`/`pk_test_`/
  `rk_live_`/`rk_test_`, `npm_`, `whsec_`/`whsk_`, `pypi-AgE`, `AIza`,
  `SG.`, Airtable `pat`, `ya29.`, `AccountKey=`, GitLab prefixes and
  `_gitlab_session=`, `sk-proj-`, `sk-svcacct-`, `sk-ant-`, `fw_`,
  `azxdev_`, and Slack `xox[abprso]-`) so hyphen-joined labels and flags
  (`-AKIA…`, `build-hf_…`) scrub cleanly with the span starting after
  the hyphen; short 1–3 lowercase hyphenated heads (`sk-`, `xai-`,
  `ak-`, `wk-`, `fw-`, `cn-`, `wd-`, `w-`, `wa-`) and `Bearer` JWTs still
  require a non-hyphen clean boundary so ordinary kebab-case identifiers
  never false-positive. The escape sequence must be COMPLETE and
  DIRECTLY before the head: a doubled backslash escapes itself (the
  neighbor stays a literal, the head stays mid-token — `\xHH` and `\NNN`
  recount their backslash run; `\uXXXX`/`\UHHHHHHHH` do not, the one
  released over-trigger), a percent sign without two hex digits is
  prose, a one-digit `\x4` is prose, octal munch is maximal (`\1234` is
  escape `\123` + a literal `4`), a `[` without the ESC byte is prose
  (`[31msk-…` stays mid-token), and the control-char spelling `\cX`
  (shell/Perl) stays a documented non-match — the escape grammar is
  closed on evidence like the family set. A `-----BEGIN `
  head is likewise a clean boundary whatever precedes it: the carve
  does not consult the preceding byte's class at all, because a
  preceding block's `-----END …-----` close is armor, not a word — a
  dash run directly before the head
  (`END CERTIFICATE----------BEGIN …`), the SHARED CLOSE whose five
  dashes double as the preceding close's
  (`…CERTIFICATE-----BEGIN …`), a vendor token's tail
  (`_`, `+`, `/`, `=`, `.`) and prose are all the same case. The
  carve only opens the boundary; the PEM match downstream still
  requires both markers with the same words, so only a complete,
  self-validating private-key block redacts, its glue verbatim. And no
  other family's tail may consume a head — the tail run is CUT there,
  because a vendor token swallowing `-----BEGIN` would leave the block
  unanchored and its body in clear text. A glued pair therefore
  redacts as TWO adjacent spans — the token, clamped before the
  armor, then the block — each counted once in the report (the `github`
  family plus `pem` in this rule's accounting; `github_pat` plus
  `pem_private_key` in `scrub_secrets`), never one span swallowing the
  other.
  (3) The tail run is
  MAXIMAL, dots included nowhere: `sk-….x.co`
  scrubs the key and leaves `.x.co` (only the JWT grammar carries dots,
  inside its own marker-scoped shape; the `ya29.` dot is prefix, not
  tail — see the table). The digest is of the FULL match
  (prefix + tail).

**The presets.** Three exported tuples name the closed set's memberships,
in their published order, and each round-trips through `rules=`:

```python
tors.PII_RULES_DEFAULT = ("contact_email", "contact_phone", "api_keys")
tors.PII_RULES_STRUCTURED = ("iban", "credit_card", "us_ssn", "ipv4")
tors.PII_RULES_ALL = ("api_keys", "contact_email", "iban", "credit_card",
                      "us_ssn", "ipv4", "contact_phone")
```

`rules=None` is `PII_RULES_DEFAULT`. The four structured rules are
**opt-in**: the default call never redacts a plain number that happens to
look like a card, an SSN, a bank account or an address, because those
shapes are indistinguishable from order numbers and build versions by
shape alone. `PII_RULES_STRUCTURED` is the four alone (leaving emails,
phones and keys verbatim); `PII_RULES_ALL` is every rule in canonical
PIPELINE order, which is the order the passes run whatever order the
caller lists them in: `api_keys` first (a key's tail can spell a card or
a phone run, so the credential must be eaten first), then
`contact_email`, then the single structured pass (`iban` →
`credit_card` → `us_ssn` → `ipv4`), then `contact_phone` last. The
structured pass running BEFORE the phone pass matters in one direction,
and it is worth stating exactly: the domestic matcher's space-bridged
group re-cut rewrites ten/eleven-digit windows of a longer digit run, so
with `iban` enabled a spaced IBAN (`DE89 3704 0044 0532 0130 00`) is ONE
`iban~` token instead of the two `phone` tokens the phone pass leaves
behind on its own. A dash-separated card and a dashed SSN are not
domestic phone shapes (that grammar wants ten or eleven digits), so for
them the order is belt-and-braces; in the other direction a structured
token's `~<12hex>` tail is a phone breaker, so the second scrub is the
identity whatever order a caller lists the rules in.

**The four structured rules** (opt-in; each validates before it fires,
and a validation failure leaves the candidate in clear — never a partial
redaction):

- `credit_card` — 13–19 ASCII digits with optional single ASCII space or
  hyphen separators (`4111-1111-1111-1111`, `4111 1111 1111 1111`,
  `4111111111111111`) bounded immediately on both edges by a
  non-ASCII-alphanumeric byte, validated by the ISO/IEC 7812 Luhn
  checksum. That immediate edge check matches `iban` (whereas `us_ssn`
  checks digit/`-` and `ipv4` checks digit/`.` on entry and digits only at
  the end), so single-token
  embedded runs such as commit SHAs (`0f9a4111111111111111b2`) or
  directly letter-glued numbers (`VISA4111111111111111`) stay untouched,
  while `_`, `-`, spaces, and non-ASCII bytes remain clean boundaries —
  delimiter-separated groups (`Order A123 4111 1111 1111 1111`,
  `deadbeef-4111-1111-1111-1111-cafe`, or a 13–19 digit Luhn-valid
  suffix after a space/hyphen in `VISA4102 3782 822463 10005`) still
  redact their cleanly bounded group(s). Candidates are evaluated per
  clean group end and the longest cleanly bounded candidate wins, so the
  redaction boundary never falls inside a printed group: a card followed
  by another number (`… 2025`) still redacts, and a longer letter-glued
  19-digit number (`4111 1111 1111 1111 003a`) redacts its cleanly
  bounded 16-digit prefix and leaves the trailing glued group (` 003a`)
  verbatim (whereas clean `4111 1111 1111 1111 003` redacts whole as one
  token). Token: `cc~<digest>`. An all-zero run is vacuously Luhn-valid
  and therefore matches — the spec'd grammar is digits + checksum, and
  redacting a placeholder is the safe direction.
- `us_ssn` — the dashed `AAA-GG-SSSS` spelling only, bounded on both
  edges against adjacent ASCII digits and `-` (so a fragment of a longer
  number/date chain never fires), with the SSA assignment rules: area
  `001..=899` excluding `666`, group `01..=99`, serial `0001..=9999`.
  `000-…`, `666-…`, `9xx-…`, `…-00-…` and `…-0000` are the identity, as
  is an undashed nine-digit run. Token: `ssn~<digest>`.
- `iban` — ISO 13616: `[A-Z]{2}` country code + two check digits,
  bounded immediately on both edges by a non-ASCII-alphanumeric byte,
  the country's registered total length (111 prefixes this version knows:
  the 89 ISO-registry rows plus the 22 national-format prefixes in use
  outside the registry, included because omitting one would leak that
  country's accounts), single-space grouping,
  and MOD-97 == 1 computed incrementally (no bigint). Lowercase is
  refused: an IBAN is uppercase by definition. Token: `iban~<digest>`.
  Note this is the rule that repairs a pre-existing phone over-match: a
  spaced IBAN carries space-bridged ten-digit windows the domestic
  matcher tokenizes, and the structured pass takes the whole IBAN first.
- `ipv4` — exactly four decimal octets `0..=255`, one to three digits
  each, single dots, at a clean start: a candidate glued to a digit or a
  dot is refused, so `256.0.0.1`, `1.2.3`, `x256.0.0.1` and
  `999.1.2.3.4` are the identity, while a sentence-final `10.0.0.1.`
  still matches. A quad inside a longer dotted numeral is still a
  complete address (`1.2.3.4.5` redacts the quad and leaves `.5`) —
  over-redaction in the safe direction, chosen over a chain lookahead
  that would make the decision depend on bytes a neighbouring
  redaction rewrites. Token:
  `ipv4~<digest>`.

A structured token keeps no input verbatim: the prefix is the rule's
identity (`cc`, `ssn`, `iban`, `ipv4`), and the digest is
`sha256(salt + match)` over the whole matched spelling (separators
included), so the same card printed two ways yields two tokens.

**Key-family selection (`families=`).** The family set is closed:

```python
tors.KEY_FAMILIES: tuple[str, ...]
# ("openai", "anthropic", "google", "fireworks", "modal", "github",
#  "minted", "jwt", "aws", "xai", "gcp_oauth", "pem", "azure", "gitlab",
#  "airtable", "sendgrid", "webhook_secret", "huggingface", "groq",
#  "npm", "pypi", "slack", "stripe")
```

the canonical tuple, in the KeyFamily discriminant order, and the base for all-but-X
selections (`[f for f in tors.KEY_FAMILIES if f != "jwt"]`). `families=None` (the
default) is every key family this version knows; the set grows when new
families land — semver-visible — so callers needing stability list names
explicitly. A list selects exactly those families (order irrelevant,
duplicates deduped; tuples accepted); a bare string is a `TypeError`,
never an iterated character list. A valid selection is harmless —
ignored — when `api_keys` is not in the active rules, but validation is
still at the boundary: an unknown name is a `ValueError` naming the accepted set — `families must be one of ('openai', 'anthropic', 'google', 'fireworks', 'modal', 'github', 'minted', 'jwt', 'aws', 'xai', 'gcp_oauth', 'pem', 'azure', 'gitlab', 'airtable', 'sendgrid', 'webhook_secret', 'huggingface', 'groq', 'npm', 'pypi', 'slack', 'stripe'), not "ssn"` — and `[]` is a `ValueError`, never a silent no-op — `families selects no key families; use None for all or list names`.

**Threat model: diagnostic-preserving, NOT adversarial-robust.** The
grammars above are parity-correct against the ported source at
`salt=""`, and parity is exactly why they are narrow: widening them
silently would break the byte-identical contract. The residual
bypassables below are DOCUMENTED, not fixed — attacker-controlled
formatting bypasses this scrubber, and that is the expected trade-off
for a scrubber that must never eat order numbers, byte counts, and
timestamps:

- `/`, `:`, `,`, `;` (and every other non-class char) split runs:
  `a/b.co`, `a:b.co`, `a,b.co` never match, exactly as the source
  leaves them.
- Fullwidth `＋` (U+FF0B) is not the literal `+`, and fullwidth/odd
  spaces are not the ASCII space class: `＋12345678` stays untouched.
- RFC local characters outside `[A-Za-z0-9._%+-]` fragment-leak: `!`,
  `#`, `$`, `&`, `'`, `*`, `/`, `=`, `?`, `^`, `` ` ``, `{`, `|`, `}`,
  `~` split the local part, so `a!b@x.co` scrubs `b@x.co` and the `a!`
  survives (pinned in the battery).
- RFC quoted-string locals leak WHOLE, not as fragments: `"user@name"@example.com`
  and `"a@b"@x.co` never match at all — `"` is outside the local class,
  and the quote immediately before the real `@` blocks the match, so the
  whole address survives. Canonicalize (strip RFC quotes / split
  display-names) before scrubbing if quoted locals are in threat; no
  grammar widening — widening would break the `salt=""` byte-identical
  contract.
- Without the opt-in `ipv4` rule, IP-literal and dotted-quad domains
  leak WHOLE: `user@[192.168.1.1]` never matches the email rule (`[` breaks
  the domain run) and `user@192.168.1.1` never matches it either (the
  trailing quad has no two-letter ASCII tail), so the whole address
  survives. Enabling `ipv4` still redacts the address half, including
  inside brackets, although neither spelling produces an email span.
  Canonicalize (normalize IP literals / dotted quads to a scrubbed
  spelling) before scrubbing if these spellings are in threat and `ipv4`
  is not enabled; no email-grammar widening (parity).
- IDN / non-ASCII domains leak whole: the email classes are ASCII-only,
  so `a@exämple.com` never matches (the documented non-match). For
  internationalized domains, idna-to-punycode BEFORE scrubbing
  (`user@exämple.com` → `user@xn--exmple-cua.com`) so the ASCII grammar
  can see it — and treat the pre-image as sensitive until that step runs.
- Bare digit runs never match even at ten/eleven digits (`4155552671`,
  `14155552671` are order numbers), and a bare run behind a leading
  structural separator the span would absorb is still an id
  (`order-1234567890`, `(1234567890)`, `v.1234567890`): the separator
  has to sit between digits. Short `+`-led runs never match
  (`+1234567`, seven digits, is the ported non-match).
- The domestic group re-scan cuts on SPACES only: dash- or dot-bridged
  pairs leak whole (`415-555-2671-415-555-2672`, `415-555-2671.415-555-2672`
  — the same shape the dash-chained id spells, ambiguous with it), as do
  pairs bridged by any other separator (`)`-close then space). A pair
  separated by a comma or newline was never a single run (neither char is
  phone-class) and always scrubbed as two matches. A domestic phone
  chained to a canonical UUID by `-`, `.`, `(`, or `)` is likewise left
  unredacted: the prefix reads as part of that identifier, and cutting it
  would make the match depend on whether a later replacement exposes the
  UUID's boundary (a following phone's token newly bounding it), which
  strict idempotence forbids. Canonicalize (map `-`/`.` between digit
  groups to spaces) before scrubbing if those spellings are in threat.
- 4-digit credit-card groupings stay out of the same re-scan
  (`4111 1111 1111 1111`): the digit count passes through ten only
  INSIDE a digit run, and a cut never fires mid-spelling — the count
  must complete at a space or the run's end.
- Extensions survive past the last digit: `415-555-2671 x1234` scrubs
  `415-555-2671` and leaves ` x1234` untouched, same as international
  (trailing separators survive; the extension is not part of the match).
- NPA/NXX are unvalidated: any ten-digit NANP-width run with a
  separator between digits matches — area/exchange codes are never
  checked against the NANP plan.
- Email-then-phone composition over-redacts in the safe direction: the
  email local removal can trim a too-long digit run into exactly ten
  (or eleven-with-`1`) digits that then scrub (`1415 555 2671
  12345a@b.co` scrubs the trimmed `1415 555 2671` though the input run
  was sixteen digits). No digits leak; the id is partially tokenized.
  The parity lanes route these inputs to the extension lane.
- A natural (non-email) `~` + 12-lowercase-hex span is treated as a
  token breaker: the number after it scrubs even when glued
  hex-dirty. Over-redaction in the safe direction — and the reason a
  digest tail can never suppress the number after it.
- Punctuation inside a key splits the tail: `sk-abc…/…rest` never
  matches whole, and an inserted `/`, `:`, `;`, or `.` leaks the key's
  fragments — the same attacker-formatting trade-off as the contact
  grammars (the shared tail charset is deliberately narrow — the Azure
  row names its own wider alphabet — and widening it would eat
  identifiers that merely look key-shaped). Invisible characters
  inside a key or a PEM marker behave the same way: a zero-width
  space (U+200B), RTL override (U+202E), or combining mark inserted
  into the tail run or the `-----BEGIN ` literal breaks the grammar
  and leaks. Directly BEFORE a key head the same characters are the
  safe direction — they are not key-charset bytes, so the head fires
  clean (pinned). Canonicalize (strip Cf, map combining marks away)
  before scrubbing if invisible-character insertion is in threat.
- An unlisted provider's key shape leaks WHOLE: the family table is the
  evidence-backed closed set above — a new family is a new-evidence
  decision with its own pins, never a silent widening — and the
  prefix-less shapes pass through as documented above.
- Contact-glue under-redaction: a key glued with ZERO separator to
  preceding contact material is mid-token under the boundary rule and
  survives whole, and no later pass recovers it — a phone number's last
  digit (`+14155552671sk-…`), an email domain's last letter
  (`a@b.cosk-…`), a prior token's digest hex (`+14~abc123def456sk-…`):
  field concatenation without separators, the machine-plausible form.
  The composed call still scrubs the contact half; the key half leaks.
  Separate fields before scrubbing if concatenations are in threat.
- Directly letter-glued credit cards, ungrouped or grouped, leak WHOLE:
  under the immediate non-ASCII-alphanumeric boundary rule (see the
  `credit_card` rule bullet above for the full group-end and
  delimiter-separated boundary mechanics), `credit_card` declines any
  spelling glued to a letter that has no cleanly bounded 13–19-digit
  Luhn-valid window inside it: `VISA4111111111111111`,
  `4111111111111111a`, `VISA4111 1111 1111 1111`,
  `VISA4111-1111-1111-1111`, `4111 1111 1111 1111x`,
  `4111-1111-1111-1111exp` — the deliberate trade-off that prevents
  commit SHAs and similar embedded hex identifiers from firing. Those
  ordinary ungrouped and 4-4-4-4 grouped 16-digit forms also stay whole
  under `PII_RULES_ALL` (4-digit groupings stay out of the phone re-scan
  and bare runs never match it, above). A letter-glued spaced spelling
  whose remaining groups expose a 10/11-digit space-bridged window at a
  clean group boundary is only partially recovered: `contact_phone`
  redacts `1111 1111 003` in `VISA4111 1111 1111 1111 003a` and leaves
  `VISA4111 1111 ` and `a` verbatim, so unredacted digits still leak.
  Separate card labels from digits before scrubbing if concatenated
  spellings are in threat.
- Preserved-span cloaking under family selection: a span an unselected
  family spends whole stays whole — including any selected family's key
  inside it (a key in a deselected PEM block's body, a key shape inside
  a deselected JWT's segments). Deselecting families reintroduces leak
  risk for material inside the preserved spans; `families=None` is the
  only full-coverage selection, and `report["skipped"]` names exactly
  what each narrowed call preserved.
- >3-segment JWT/JWE survival: the JWT grammar is exactly three
  segments, so a 5-part JWE behind `Bearer ` scrubs through the third
  segment and keeps parts 4-5 verbatim. Split or reject multi-dot
  `Bearer` material before scrubbing if JWEs are in threat.
- A bare `eyJ…` triple (no `Bearer ` marker) is never touched, even
  three well-shaped base64url segments: one consumer's API legitimately
  carries eyJ-shaped non-secret cursors, so the JWT family fires only
  behind the marker — the deliberate under-redaction side of that
  scoping.
- The kept family prefix is a coarse provider label (`sk-` vs
  `sk-ant-`), not a credential: it exists so the token tells the
  operator which credential to rotate. It narrows the search space for
  whoever already holds the log — the same known-salt reasoning as
  below, priced in.

If your threat includes adversarial formatting (an attacker choosing
the spelling to dodge the scrubber), canonicalize BEFORE scrubbing —
and treat the scrub as one layer, not the whole control. `tors.nfkc`
alone is insufficient: NFKC folds fullwidth alphanumerics and some
compatibility spaces, but it does not fold every separator the phone
grammar splits on. Map explicitly first:

```python
import re, unicodedata

_SEP = re.compile(r"[\t\n\r\f\v\u0020\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+")

def canonicalize_for_scrub(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    # Zs/Zl/Zp + \t\n\r\f\v -> U+0020: every Unicode space separator
    # (Zs, Zl, Zp) plus ASCII whitespace the grammar does not class.
    text = _SEP.sub(" ", text)
    # Then canonicalize separators/domains to the grammar above:
    # `/ : , ;` -> " " (or ""), fullwidth ＋ (U+FF0B) -> "+",
    # IDN -> idna punycode, RFC quotes -> stripped.
    return text
```

Then scrub the canonicalized text.

`rules=None` applies `PII_RULES_DEFAULT` in the canonical order — the keys
substitution over the whole string first, then the email substitution over
its result, then the opt-in structured pass over that (skipped when no
structured rule is selected), then the phone substitution over that, each
exactly once —
because the credential must be eaten whole before the contact passes scan
(a key's tail can spell a dash-separated domestic phone run, and a whole
key can spell an email local part: `sk-…@x.co` would otherwise be one
email match), and an email's local part may itself
carry a `+`-led digit run (`user+14155552671@example.com` is one email, and
the phone rule must see its token, never the address). One reachable
composition is documented rather than fixed: the keys pass eats a
key-shaped local part and leaves `<family>~<digest>@domain`, whose digest
hex is itself local-part material, so the email pass tokens
`hex@domain` — over-redaction in the safe direction, converging on the
second scrub. `[]` applies no rules
(the original object for surrogate-free input); duplicates dedupe and listing
order is irrelevant; each name restricts the scrub to that rule.

### The report twin: `tors.scrub_pii_report`

The same scrub under the
same single GIL-released pass, plus the accounting:

```python
def scrub_pii_report(
    text: str,
    rules: Sequence[PiiRuleName] | None = None,
    *,
    salt: str | None = None,
    families: Sequence[str] | None = None,
    max_input_chars: int | None = None,
) -> ScrubPiiReport: ...
```

`report["text"] == scrub_pii(text, rules, salt=salt, families=families)`
for the same arguments, byte-exact — the shape below is the accounting
for that string:

```python
{"text": <scrubbed str>, "redacted": {"contact_email": 1, "api_keys": 3, "openai": 2, "jwt": 1}, "skipped": {"jwt": 1}, "spans": [{"type": "api_keys:openai", "start": 12, "end": 64}]}
```

`redacted` counts what scrubbed: per-rule totals (`contact_email`,
`contact_phone`, `api_keys`, and the structured rules under their own
names — `iban`, `credit_card`, `us_ssn`, `ipv4`) plus per-family totals
under their lowercase
names (`openai`, `jwt`, …) — absent types omitted. `skipped` counts what
detection saw but redaction preserved: families NOT in the active
selection that would have matched anyway (detection runs, redaction does
not) — the "preserved a JWT, log it separately" signal: select
all-but-jwt, scrub, then route `report["skipped"]` to the separate
credential-rotation queue. Always `{}` when `families=None`; `{}` when
`api_keys` is inactive. `spans` mark every redaction, ordered by start —
codepoint indices into the INPUT, each typed `<rule>`
(`contact_email`, `contact_phone`, `iban`, `credit_card`, `us_ssn`,
`ipv4`) or `api_keys:<family>`
(`api_keys:openai`, `api_keys:jwt`, …). `text[start:end]` is the match
it replaced, with two documented exceptions where passes compose: a
match that began inside a prior token's digest is recorded from that
token's input end (only the input-side suffix is addressable), and a
match that ran into a prior token's verbatim head overlaps the
producing span (the input bytes fed two tokens; both spans are
recorded, keys before email before the structured pass before phone at
shared starts; a span END
at the head boundary maps affinely to the head end, so the span text
is exactly what the match ate). Empty input
is the empty report: `{"text": "", "redacted": {}, "skipped": {},
"spans": []}`. When `max_input_chars` is set and the text holds more Unicode
scalar values than the cap, `scrub_pii_report` always refuses with
`ValueError` carrying `.kind == "input_limit_exceeded"` (see
[Input limits on the scrubbers](#input-limits-on-the-scrubbers)). Salt,
idempotence, and the surrogate boundary behave exactly as documented above.

**The salt trade-off, stated plainly.** `salt=None` resolves to ONE
unified default tag, `"tors/scrub_pii/v1"`, for EVERY rule — the two
contact rules, the keys rule and the four structured rules share it
(there is deliberately no second, rule-specific constant). It is a
fixed, non-secret, versioned domain-separation tag (frozen: changing it
would silently change every deployment's token values). An explicit
salt string salts every rule alike (the
`""` spelling is unsalted for every rule — the migration lane:
byte-identical tokens with an unsalted upstream). A KNOWN salt, the public default
included, does
not make the digest secret: the E.164 space is small enough to enumerate, so
an attacker with a candidate list can still confirm whether a specific
number appeared — and the same holds for EMAIL addresses (common
local-parts on common domains are enumerable too), for API keys
(provider key alphabets are smaller than their length suggests: the
secret tail of an `sk-` key is ~62^20, far beyond enumeration, but the
PREFIX half is kept in the clear by design — see above), for the
structured rules (the card and address spaces are enumerable), and for `salt=""`
(the unsalted migration lane re-publishes the source chain's documented
weakness by design: byte-identical tokens with an unsalted upstream).
The digest is `sha256(salt + match)` with plain concatenation, so
`salt`/`match` boundaries can alias (`salt="a"` + `match="bc"` digests
like `salt="ab"` + `match="c"`) — a second reason the salt is
domain-separation, not a key. The digest is 12 hex chars (48 bits):
at ~119k distinct matches the birthday merge rate is ~2.5% — two
different contacts sharing one token — frozen-for-stability (widening
the digest would break the `salt=""` byte-identical contract).
The tokens are redaction, not pseudonymization crypto;
deployments that care pass their own secret salt, and a consumer migrating
from an unsalted upstream scrubber passes `salt=""` to keep its token values
byte-identical — any other salt changes them.

**Idempotence, as it true is.** Tokens are individually fixed points, and the
output is a fixed point unless an email token is immediately followed by
`@`-shaped text — reachable when two email matches were adjacent
(`a@b.co9@x.yz`) or when a match is followed by an unmatched `@`-run whose
own local part the match consumed (`x@b.co@w.vu`). A token's digest hex is
local-part material, so a second pass fires once more on that boundary and
then holds: **scrubbing twice always converges**. If your excerpts can chain
emails like that and you need a guaranteed fixed point, scrub twice
(`scrub_pii(scrub_pii(x))` — the documented helper shape; the fuzz target
asserts convergence structurally — no input match survives verbatim into
the converged output and the third pass is the identity — not token-exact
values, which the parity gates pin; the hypothesis ports mirror that
boundary); everything else is one pass. Phone-only is strictly idempotent,
the structured rules are strictly idempotent in isolation (a structured
token's prefix
is lowercase letters and its `~<12hex>` tail carries no `-`/space/dot
spelling any of the four grammars accepts, and a candidate starting
inside a digest half is a breaker) — with one converging seam: the
phone pass's domestic group re-cut can split a long digit run the
structured pass declined, exposing one further candidate on the second
scrub — and keys-only is too, by
construction: a key token's family prefix ends
`-`, `_`, `=`, or `.`, or is a bare head (`AIza`, `Bearer`, `PEM`, the
4-char `AKIA`/`ASIA` head), the byte after it is `~` — never tail
charset — and no family prefix can be spelled inside 12 lowercase digest
hex, so the second scrub never re-fires (a key token's `~` + 12 hex is a
breaker for the phone pass as well, so a number after it keeps its own
clean run).

`tors.scrub_pii(s, ...) is s` exactly when `s` is surrogate-free and no active
rule matches. A `str` holding lone surrogates is total input: each surrogate
is neutralized 1:1 to `U+FFFD` at the argument boundary, so every rule still runs over the
replacement as the printable character it is and the output is always valid
UTF-8, with exact character span indices (see
[Lone surrogates](#lone-surrogates)). The ported chain leaves such text
with its surrogates intact; the parity gates never feed either side a
surrogate, and tors's neutralization is pinned in its own right
(`tests/test_surrogate_totality.py`). A surrogate in `salt=`, `rules=`, or
`families=` is still refused with `UnicodeEncodeError` — config arguments are
strict, text is total. Live re-sync cadence/owner: the quoted pin
in `tests/reference.py` is the CI oracle; the live source module is
re-checked manually whenever its grammar changes and at least once per
Unicode/dependency bump (owner: the scrub_pii maintainer).

**Async**: `await tors.aio.scrub_pii(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). The thread-hop costs tens of microseconds: noise next to a millisecond pass, real overhead next to a microsecond-scale excerpt — prefer the sync spelling below ~100KB of error-excerpt text, `tors.aio` above it. `await tors.aio.scrub_pii_report(...)` is the report twin under the same hop.

## `tors.scrub_log_text`

```python
def scrub_log_text(
    text: str,
    rules: Literal["default", "all"]
    | Sequence[
        Literal[
            "uri_userinfo",
            "pg_detail_lines",
            "auth_headers",
            "cookie_headers",
            "oauth_tokens",
            "jwt_tokens",
            "presigned_url_sigs",
            "uri_query_creds",
            "uri_query_creds_extended",
            "libpq_conninfo_creds",
            "secret_tokens",
            "pem_key_truncated",
            "uri_userinfo_full",
            "bare_bearer",
            "uri_query_creds_bare",
            "auth_headers_extended",
            "uri_userinfo_passwordless",
            "auth_headers_strict",
            "bare_bearer_strict",
            "api_key_headers",
        ]
    ]
    | None = None,
    *,
    max_input_chars: int | None = None,
    on_limit_exceeded: LimitExceededAction = "throw",
    overflow_replacement: str | None = None,
) -> str: ...

#: The `rules=None` default: the eleven high-precision rules, in canonical
#: pass order.
tors.LOG_RULES_DEFAULT: tuple[LogRuleName, ...]
#: The default plus the nine opt-in lanes: `pem_key_truncated`,
#: `uri_userinfo_full`, `bare_bearer`, `uri_query_creds_bare`,
#: `auth_headers_extended`, `uri_userinfo_passwordless`,
#: `auth_headers_strict`, `bare_bearer_strict`, and `api_key_headers`.
tors.LOG_RULES_ALL: tuple[LogRuleName, ...]
#: The known HTTP authentication scheme table consulted by every auth-header
#: lane for membership and prefix recognition, including default
#: `auth_headers` ambiguity decisions, and used by `auth_headers_extended`
#: and `auth_headers_strict` as the known-scheme set that selects their
#: per-scheme value grammar, in canonical display casing and longest-first
#: scanner order (a scheme in this table keeps its prefix in every non-strict
#: lane, while an ambiguous opaque-shaped unknown candidate fails closed
#: across the whole value). Compare ASCII case-insensitively, the way the
#: scanner matches (`'bearer' in tors.AUTH_HEADER_SCHEMES` is `False`, while
#: `authorization: bearer ...` still matches).
tors.AUTH_HEADER_SCHEMES: tuple[str, ...]
```

Named-rule log and exception-text scrubbing, input-linear scans with
O(N log N) memoized anchor handoffs, and splice under one `py.detach`: the
scrub a worker applies to
`str(exc)`/`repr(exc)`/rendered tracebacks before any of it reaches a log
line, a span, or an exported attribute, byte-identical to the bounded fixed
point of the reference grammar — pinned by a
differential
harness that races tors against that reference (see
[Design and scope](design.md) for why this is a *named-rule* surface
rather than a pattern parameter).

Twenty names, one closed set:

- `uri_userinfo` — `scheme://user:password@host` becomes
  `scheme://user:***@host`: scheme and username preserved verbatim (including
  empty usernames and email-shaped usernames such as
  `postgresql://user@contoso.com:pass@host/db`), and userinfo split at the
  last `@` within the authority component so passwords containing unencoded
  `@` are redacted whole without crossing into the path, query, or fragment.
  Two delimiter tiers end an authority. The hard terminators are
  unconditional: `/`, `?`, `#`, whitespace, and the unencoded framing
  characters `"`, `<`, `>`, `{`, `}`, `[`, `]`. The log delimiters (`&`,
  `;`, `,`, `'`, `(`, `)`) end it only before the first `:`. After that
  first `:`, a canonical port followed immediately by `&`, `;`, or `,` and a
  `key=` field ends a bare origin there. The username
  scan stops at either delimiter tier, so a bare URL followed by a log field
  (`url=https://example.test&email=ada@example.test`,
  `url=https://example.test;ts=10:00:00;email=ada@example.test`, and the JSON
  and repr spellings of the same line) no longer swallows the field's `@`,
  and the contact-email rule receives the whole address. The password scan
  stops only at a hard terminator, so every RFC 3986 sub-delimiter and an
  unencoded `@` stay inside a password:
  `postgres://user:p&ss;w=d@host` and
  `postgresql://user@contoso.com:p&ss@host` mask their whole password. The
  framing characters are RFC 3986-illegal in userinfo, so that boundary has
  two visible outcomes when one appears unencoded in a password. When no `@`
  precedes the framing character (for example `postgres://user:p[a]ss@host`,
  or a JSON-escaped quote in
  `{"dsn":"postgres://svc:Xk9\"m2@db.internal/prod"}` where JSON escaping
  does not percent-encode `"` for the URI scanner), the authority ends at
  that character before any `@` and stays unmasked. When an unencoded `@`
  precedes the framing character (`postgres://svc:Xk9@m2[Qz@db.internal/prod`),
  the authority still ends at the framing character, so only the prefix
  before that earlier `@` masks (`postgres://svc:***@m2[Qz@db.internal/prod`)
  and the remainder stays exposed. Percent-encoding the framing character
  (`p%5Ba%5Dss`, `%22`, and so on) restores full masking in both cases, as
  for a pre-colon delimiter. An
  IPv6 host is untouched because its `[`/`]` sit after the `@`
  (`http://u:p@[::1]:8080/x` becomes `http://u:***@[::1]:8080/x`), and
  `https://[::1]:8080\nDETAIL:x` no longer false-positives as a masked
  password under the default chain. Two further lexical
  boundaries are disclosed rather than silently guessed. An unencoded log
  delimiter in a username or bare authority token
  (`postgres://user&name:pass@host`, `https://token&x@host`) reads as a field boundary,
  so a real credential carrying one before the `:` must percent-encode it
  (`%26`, `%3B`, and so on). After the first `:`, a canonical port ends a
  bare origin at a glued log field. The rule is evaluated only at that first
  `:`; a later colon or `@` never re-arms it. The host prefix before the colon
  must be non-empty ASCII `[A-Za-z0-9._-]` with at least one letter or digit,
  taken after the last
  `@` when the username is email-shaped. The port must be `1` to `65535`,
  written without a leading zero. Only `&`, `;`, and `,` count as the
  delimiter, and a key matching `[A-Za-z_][A-Za-z0-9_.-]*=` must start
  immediately after it. So `url=https://example.test:8080&email=ada@example.test`
  and its `;` and `,` spellings keep the field's address for the
  contact-email rule, and the wider userinfo lanes mask the token in
  `https://token@host:8080&email=ada@example.test` instead of leaking it. The
  rule is deliberately narrow, which leaves two residual ambiguities: a password that is exactly a canonical port followed by `&`,
  `;`, or `,` and a `key=` (`https://user:8080&email=ada@example.test`) reads
  as a bare origin and stays unchanged, and an email-shaped username before
  a port (`https://user@contoso.com:8080&email=ada@example.test`) is
  lexically a passwordless token, so `uri_userinfo` leaves it alone while
  `uri_userinfo_full` and `uri_userinfo_passwordless` mask the username.
  Percent-encode the delimiter (`%26`, `%3B`, `%2C`) in a real password to
  keep the credential reading and the mask. Under `uri_userinfo` and
  `uri_userinfo_full`, port spellings that are not canonical (`:0`, `:007`,
  `:08080`, `:65536`, `:99999`), empty or punctuation-only hosts (`://:8080`,
  `://.:8080`), a non-`key=` tail (`:8080&=x`, `:8080&1=2`,
  `:8080&ada@example.test`), a ported passworded DSN
  (`dsn=postgres://user:pass@db.internal:5432&email=ada@example.test` still
  becomes `dsn=postgres://user:***@example.test`), and a password carrying
  `@` before its own port (`https://u:p@S3CRET:8080&k=v@host` still becomes
  `https://u:***@host`) all keep the fail-closed whole mask (see
  `uri_userinfo_passwordless` below for how the token-only lane handles a
  non-canonical port). A
  double-quoted JSON, bracket, or angle field carries a hard terminator
  before the field and stops cleanly; a single-quoted Python repr of a ported
  URL does not, because `'` is a log delimiter only before the first `:`, so
  it fails toward masking the credential whole rather than risking a partial
  password.
  When an authority-inline repr-escaped PostgreSQL `DETAIL:` marker
  (`(?:\\r)?\\n[ \t|+]*DETAIL:`) starts before the authority ends, its start
  acts as an unconditional fail-closed boundary: the span from `:` up to the
  marker masks to `***`, leaving the escaped `DETAIL:` run intact for
  `pg_detail_lines` to drop. Both hard terminators and pre-colon log
  delimiters (`&`, `;`, `,`, `'`, `(`, `)`) stop the authority scan before a
  later escaped `DETAIL:` marker is reached (so `pg://u&x:hunter2\nDETAIL:y@h`
  leaves the authority unmasked while `pg_detail_lines` still drops
  `\nDETAIL:y@h`), whereas post-colon log delimiters do not preempt that
  boundary (`pg://u:hunter2&x\nDETAIL:y@h` masks to `pg://u:***\nDETAIL:y@h`
  under `uri_userinfo` and `pg://u:***` under the default chain).
- `uri_userinfo_full` — the opt-in widest mode of the SAME userinfo pass: the
  WHOLE userinfo segment masks, so `scheme://user:password@host` and the
  passwordless `scheme://token@host` both become `scheme://***@host`. Opting
  in is how a caller says a bare authority token is a credential and an
  authentication username is personal data, rather than stopping at the
  password. The scanner is `uri_userinfo`'s (the shared scheme anchor, the
  shared two-tier authority scan, and the same
  authority-inline repr-escaped `DETAIL:` boundary), sharing ONE pass with
  `uri_userinfo` whenever both are named, widest mode winning,
  so a selection naming both can never mask twice or disagree. The escaped
  `DETAIL:` marker is not itself a match anchor in this mode: a real
  non-empty candidate before it truncates fail-closed, so
  `https://u:p@ss\\nDETAIL:`, `postgres://user:secret\\nDETAIL:`, and
  `https://token@h\\nDETAIL:` mask through the marker, while a host-only or
  empty authority stays untouched (`https://example.com\\nDETAIL:`,
  `https://@host\\nDETAIL:`, `https://:\\nDETAIL:`). It also leaves
  `https://@host` and `https://:@host` (zero credential bytes),
  `mailto:a@b`, and an `@` in a path, query, or fragment untouched. A
  `host:port` authority with no `@` is never mistaken for userinfo:
  `https://example.com:8080/api` is unchanged, and a pathless one stays
  untouched too unless it is glued directly to an escaped `DETAIL:` marker,
  where it is indistinguishable from `user:password` and masks the whole
  `host:port` — `https://example.com:8080\\nDETAIL:connection refused` returns
  `https://***\\nDETAIL:connection refused`. A canonical port glued to a
  `key=` field ends the authority at that field, so
  `https://token@host:8080&email=ada@example.test` becomes
  `https://***@host:8080&email=ada@example.test` while a ported origin with
  no userinfo (`https://example.test:8080&email=ada@example.test`) stays
  untouched. Part of `LOG_RULES_ALL`, never
  the default.
- `uri_userinfo_passwordless`: the opt-in authority-token lane.
  A passwordless `scheme://token@host` becomes `scheme://***@host`. The
  authority scan is the userinfo pass's own, and the lane fires when
  the userinfo-ending `@` sits past the authority start AND no `:` precedes
  it in the authority, so `scheme://user:pass@host`, `scheme://u:p@ss@host`,
  `scheme://user@contoso.com:pass@host`, and `https://:@host` all stay with
  `uri_userinfo` (a colon before the userinfo-ending `@` means a password to mask),
  while `https://@host` has no userinfo byte at all. A canonical port glued
  to a `key=` field records the last `@` before that first colon, so
  `https://token@host:8080&email=ada@example.test` masks `token` and keeps
  `@host:8080&email=...` verbatim. Non-canonical port spellings (`:0`, `:007`,
  `:08080`, `:65536`, `:99999`) do not rewind the userinfo-ending `@`, so the
  port's `:` still precedes that `@`: `uri_userinfo_passwordless` leaves
  `https://token@host:08080&email=ada@example.test` unchanged, while
  `uri_userinfo_full` masks to `https://***@example.test` and `uri_userinfo`
  masks `:08080&email=ada` (`https://token@host:***@example.test`). A `host:port`
  authority with no `@` is never mistaken for userinfo. Selecting it
  alongside `uri_userinfo` runs BOTH scanners over the input and unions
  their spans before one splice, so one pass masks a password and a bare
  authority token; `uri_userinfo_full` still wins over both when it joins.
  Part of `LOG_RULES_ALL`, never the default.
- `pg_detail_lines` — PostgreSQL `DETAIL:` lines quote caller-supplied row
  values, so the whole line is dropped. Both separator spellings: real
  newlines (line content deleted, the newline kept — a blank line is left
  behind; a CRLF line's `\r` is consumed with the content; the
  `traceback.format_exception` gutter run of an `ExceptionGroup`/`except*`
  sub-exception — repeated `| `/`+ ` markers, one layer per nesting level —
  absorbed before the anchor), and the `repr()`-flattened `\nDETAIL:` runs
  a traceback's final line carries (consumed up to the next escaped
  separator or the repr tail — a quote followed by the run of `)`/`]`
  closers `repr()` ends with, `')` plain and `')])` inside an
  ExceptionGroup's list — which is preserved:
  `PostgresError('msg\nDETAIL: … exists.')` comes back as
  `PostgresError('msg')`).

  > [!WARNING]
  > SECURITY POLICY: the repr-flattened run's lookahead is FAIL-CLOSED. A
  > run whose tail matches neither safe delimiter — an unterminated repr
  > (no closing quote), or one with more text behind the quote — scrubs
  > THROUGH END OF LINE: a delimiter miss deletes MORE text, never less of
  > the secret.
- `uri_query_creds` — the URI-query anchor of the credential pass over
  the six shared credential names, the grammar shared with
  `libpq_conninfo_creds` below: `[?&]name=value` → `[?&]name=***`.

  > [!NOTE]
  > The default chain (`rules=None`) runs `uri_query_creds_extended`, which
  > masks the extended credential-key set (`?sig=`, `?api_key=`, `?token=`,
  > `?key=`, and the rest below) in addition to the shared six. Select
  > `uri_query_creds` explicitly when you want only the six-name contract.
- `uri_query_creds_extended` — the SAME `[?&]` anchor over the EXTENDED
  credential-key set: the shared six plus the ops-standard
  query-parameter names and the evidenced cloud, webhook, OAuth, and
  signing credential names (`access_key`, `access_token`, `account_key`,
  `api_key`, `apikey`, `auth`, `auth_token`, `aws_session_token`,
  `bearer_token`, `client_assertion`, `client_secret`, `key`, `oauth_token`,
  `passkey`, `private_key`, `pw`, `refresh_token`, `sas_token`, `secret`,
  `secret_access_key`, `secret_key`, `session_token`, `shared_key`, `sig`,
  `signing_secret`, `token`, `webhook_secret`). The names
  are the published scanner lists, transcribed and closed: ESLint
  `no-credentials-in-query-params` (eslint-plugin-browser-security)'s
  default sensitive terms (`password`, `token`, `secret`, `api_key`/
  `apiKey`, `auth`), detect-secrets' AWS secret-keyword list (`key`,
  `pass`, `password`, `pw`, `pwd`, `token`), and Azure's own SAS
  query grammar (`?sv=...&sig=...`) — the credential-in-URL problem
  class CWE-598 names (query strings land in
  access logs, proxy logs, browser history, and the `Referer` header of
  every outbound link). Judicious cuts, stated: no
  `session`/`sessionid`/`sid` (session identifiers are not credentials;
  masking them corrupts a log line for nothing). The set stays closed:
  names arrive as evidence names them, never by pattern (`access_token=`
  is the canonical CWE-598 leak shape; `refresh_token=`/`oauth_token=`/
  `auth_token=` its OAuth and session siblings; `aws_secret_access_key=`
  and `client_secret=` the cloud and OAuth-client spellings).
- `libpq_conninfo_creds` — the keyword/value anchor of the SAME pass:
  `name=value` where the name is not the tail of a longer word (the
  live chain's `(?<![A-Za-z0-9_])` lookbehind), so libpq conninfo text
  (`host=db password='hun ter2'` — no `://`, no `?`) and `=`-delimited
  env/INI/logfmt assignments (`AWS_SECRET_ACCESS_KEY=...`, including `/`,
  `+`, and trailing `=`) mask too, and `cpwd=` is not mistaken for `pwd=`.
  JSON/YAML colon-delimited forms (such as `"aws_secret_access_key": "..."`)
  are intentionally outside this `=`-delimited conninfo grammar; use
  [`CompiledRedactor`](#torscompiledredactor) with `Rule.kv` when you need
  colon-delimited key/value redaction for arbitrary field names.

  The shared value grammar, all four names: the credential names
  (`uri_query_creds`/`libpq_conninfo_creds` match the six shared
  parameters `aws_secret_access_key`, `password`, `passphrase`, `passwd`,
  `pwd`, `sslpassword`; `uri_query_creds_extended` and its bare-anchor
  sibling `uri_query_creds_bare` the extended superset)
  matched CASE-INSENSITIVELY (libpq names are case-insensitive and
  operators' DSNs and env dumps echo back whatever casing was written).
  `[ \t]*` may surround the `=` (PostgreSQL's own conninfo grammar tolerates
  `password = 'x'`; horizontal whitespace only, so an arm never crosses a
  line), and the value is a libpq single-quoted string — which may carry
  spaces, honors the `\'` and `\\` escapes and SQL's `''` doubling — a
  double-quoted string (the same with `"`), or an unquoted token running
  to whitespace or `&`, deliberately NOT stopping at `@` (a password may
  legally contain an unencoded `@`, and a mask that stops there leaves
  the tail riding after the `***`). Name, delimiter and spacing are
  preserved: `?password=a@b` → `?password=***`, `pwd = 'my''pass'` →
  `pwd = ***`, `AWS_SECRET_ACCESS_KEY=wJalr...` → `AWS_SECRET_ACCESS_KEY=***`.
  An already-masked value keeps the canonical punctuation after it, so
  `access_token=***, next=1` is unchanged and `dict(password='secret')`
  becomes `dict(password=***)`; both are fixed points. A value that is exactly
  one `scrub_secrets` correlation token is
  preserved (`password='AKIA~d46f248e6407'` stays verbatim, quoted interior
  included). When `api_key_headers` is active, `[?&]api_key=` is delegated to
  that lane and the conninfo pass advances its cursor past the exact owned
  value extent instead of re-masking it: `?api_key=***` stays borrowed with
  zero compiled spans and compact JSON or shell wrappers are not corrupted,
  while `LOG_RULES_DEFAULT`, standalone `uri_query_creds_extended`, and
  standalone `uri_query_creds_bare` keep the owned one-span behavior (the
  shared-six `uri_query_creds` selection does not match `api_key` and stays
  borrowed). The delegation itself is a single monotonic, allocation-free
  cursor advance. Conninfo structural handling caches one line view per escape
  arity in `0..=8` (at most 9 `O(N)` builds per line, so total view work and
  retained memory stay `O(N)` with a fixed constant) with `O(log K)`
  active-container lookups; escape arity above 8 fails closed.
- `uri_query_creds_bare`: the opt-in bare query anchor of the SAME pass.
  It uses the extended key set with byte 0 admitted alongside `?` and `&`, so an
  un-anchored leading parameter of a query-shaped log field masks too
  (`key=…`, `token=…`, `auth=…`, `pw=…`, `secret=…` at index 0, and the
  rest of the extended set with them). The anchor set is byte 0, `?`, and
  `&` ONLY: an occurrence after whitespace or a newline is not anchored, a
  leading `?` is tolerated and preserved, and nothing is percent-decoded,
  HTML-unescaped (`&amp;` is value tail, not a separator), or split on `;`.
  An empty value is not a mask. The query modes are ordered by width
  (`uri_query_creds_bare` > `uri_query_creds_extended` > `uri_query_creds`),
  so the widest selected one wins the whole pass and enabling this lane can
  never re-expose what a narrower one scrubs. The evidence class is the
  query string as telemetry captures it (the OTel semantic conventions'
  stable `url.query` attribute records the whole query string verbatim, and
  RFC 3986 §3 makes the query component the part of a URI that carries
  unencoded parameter data), on top of the CWE-598 credential-in-URL class
  the extended set already names. Part of `LOG_RULES_ALL`, never the
  default.
- `auth_headers` — `Authorization` credentials, raw
  (`Authorization: Bearer x`), JSON/repr quoted
  (`"Authorization": "Bearer x"`, `'Authorization': 'Bearer x'`) and
  escaped (`\"Authorization\": \"Bearer x\"`), with the schemes
  `Bearer`/`Token`/`Basic`, plus a standalone `Bearer`/`Token`/`Basic`
  credential. Header name and scheme are preserved and only the value
  becomes `***`; the scheme-to-value separator is horizontal whitespace, so
  a mask never crosses a line. Behind the header name the scheme alone
  identifies the credential; standalone there is no frame to separate it
  from prose, so the value must also be at least 16 UTF-8 bytes long and
  contain an ASCII digit (`Bearer ghp_0123456789abcdef` → `Bearer ***`,
  while `bearer of bad news` and `Basic dXNlcjpwYXNz` stay).
  `Proxy-Authorization` and `Authorization` are also framed behind `=`, and
  the flattened dump's underscore spelling `proxy_authorization` behind
  either delimiter (`proxy_authorization: Bearer x`,
  `proxy_authorization=Bearer x`), each guarded by the same header-name left
  boundary, so `my_proxy_authorization:` and `my_authorization=` stay
  unmatched. A bare `=`-delimited value is one field of a flattened
  `key=value` dump and stops at `&` (`authorization=Bearer abc&next=1` →
  `authorization=Bearer ***&next=1`), while a quoted value keeps an interior
  `&` and the `:` header frame runs to the end of the line. When an owning
  lane is active in the selected rules or in another builtin compiled into the
  same `CompiledRedactor`, this lane preserves a valid anchor owned by that
  active lane (`Cookie:`/`Set-Cookie:` with an RFC 6265 `<cookie-name>=` pair,
  an OAuth parameter key with a non-empty value, an API-key header, or a nested
  auth header) and stops its mask before the anchor so the owning lane masks
  the following credential. Partial owners (`oauth_tokens` and
  quoted/escaped-quoted `cookie_headers`) are delegated only when their value
  is complete at a safe boundary (EOF or EOL, an outer closer, a trailing
  non-anchor logfmt field, or a clean iterative anchor chain); multi-word,
  quoted, list, glued, non-query `&`, and dirty-chain tails fail closed at the
  outer lane. Reserved anchors rejected by their owning lane shadow generic
  logfmt field preservation and are masked closed. Handoff validation is
  iterative and keeps one stack-allocated per-lane memo (two interval slots,
  one per query-field context, restricted to stateless unquoted OAuth spans,
  an exact last-candidate cache
  keyed by anchor context, cold-path `BTreeMap`s for multi-anchor chain
  verdicts, multi-step handoff chains, and nested legacy empty-header chains,
  two verified bare fail-closed record-suffix ranges, a line-scoped bare-cookie
  tail cache (three inline unencoded wrapper-quote
  slots plus lazily allocated active encoded-frame slots, each with certified
  neutral-state ranges and a bounded set of extra quote-phase layers), a
  shared two-slot verified prose-tail bank recording clean endpoints and
  negative-rejection
  ranges, eight verified policy-free whitespace-tail slots
  keyed by query-field and quote-closer context that each retain an enclosing
  verified range across interior misses, bounded four-way per-probe strict
  record-tail and list-value tail suffix banks covering up to four concurrent
  `(comma_mode, bare_kind, anchors, wrapper, policy, context_key)` keys per
  probe context including colon and equals fields, which splice at certified
  loop-top positions with exact landing-quote-rejection and query-`&`
  prefix-delimiter state matching, and conninfo's line-scoped sibling-sequence
  verdict memo), so ordinary anchor
  paths stay linear and
  cold multi-anchor chains are O(N log N), with no heap allocation for the
  memo on ordinary single-anchor paths. Repeated stateful bare-cookie,
  prose-tail, and strict record/list value tails reuse certified line-scoped
  suffix state;
  strict tail reuse stays conservative when a walk reads the candidate header
  frame start, so only same-frame scans share that suffix, and strictly
  linear time is not claimed when inline memo span/range/map storage spills to
  sorted storage (including the cookie wrapper line index, which spills
  `plain_spans` to a sorted `Vec` and `encoded` to a `BTreeMap`, with
  logarithmic lookups past inline capacity), or when more than four concurrent
  strict-tail keys share one probe bank. A valid
  mid-value PEM private-key header is
  preserved unconditionally because the header label is never credential
  material; `secret_tokens`/`pem_key_truncated` owns the key block. A
  pre-existing `***` immediately before a preserved anchor keeps its exact
  width in one round (`Authorization: Bearer ***Cookie: sid=secret123`
  becomes `Authorization: Bearer ***Cookie: ***`). Standalone `auth_headers`
  with no companion owning lane keeps its existing behavior on non-PEM
  anchor-shaped values, so `Authorization: Bearer Cookie:sid=secret123` still
  becomes `Authorization: Bearer ***`.

  For `Bearer`, `Token`, and `Basic`, basic `auth_headers` keeps its
  single-token value grammar and does not parse their `#auth-param` lists. An eligible unknown scheme
  (an ASCII-alpha-led RFC 9110 `tchar` word excluding `'` and `&`, including
  `_ . + ~` punctuation)
  followed by horizontal whitespace masks its proved credential while keeping
  the scheme when the candidate is not also claimed by the opaque arm
  (`Authorization: SSWS tok123` becomes `Authorization: SSWS ***`,
  `Authorization: custom_scheme tok123` becomes `Authorization: custom_scheme
  ***`). A known scheme in `tors.AUTH_HEADER_SCHEMES` keeps its scheme prefix
  in every non-strict lane. An ambiguous opaque-shaped unknown candidate of
  at least sixteen bytes carrying an opaque tell, including opaque-punctuation
  shapes the opaque arm claims (`opaque_tok_with_digit_123456`,
  `TOKEN_ABC_12345678`), fails closed across the whole value while preserving
  clean trailing diagnostics and exact redaction markers or correlation tokens
  (`Authorization: AbcdefGhijKlmnop status=200` becomes `Authorization: ***`,
  `Authorization: opaque_tok_with_digit_123456 tok123` becomes
  `Authorization: ***`, `Authorization: CustomSchemeSignature
  token=secret status=200` becomes `Authorization: *** status=200`, and
  `Authorization: AbcdefGhijKlmnop ***` becomes `Authorization: *** ***`).
  Prose failing the structural or single-leading-token proof is spared, and a
  short plain lowercase single word stays unmasked. Quoted values and malformed
  closer/quote-led tails fail closed: `Authorization: Bearer token="raw-secret"` masks to
  `Authorization: Bearer ***`, `Authorization: Bearer ),secret`,
  `Authorization: Bearer ) "secret"`, and
  `Authorization: Bearer }"secret` mask to `Authorization: Bearer ***`, and the
  scheme-less `Authorization: ""secret` masks to `Authorization: ***`.
  Ordinary single-token trailing prose (`Authorization: Bearer
  super-secret-jwt db connection dropped` becomes
  `Authorization: Bearer *** db connection dropped`) and genuine empty frames
  (`Authorization: Bearer "" db prose`) stay intact. `LOG_RULES_DEFAULT`
  selects basic `auth_headers` alongside the other default lanes; compose
  `auth_headers_strict` or `auth_headers_extended` when full parameter-list
  credential framing is required.

  Across the auth-header, API-key, cookie, and OAuth lanes, quote-aware frames
  scan backslash runs rather than consuming pairs. A plain unescaped outer
  quote closes a JSON or Python-repr container, so repr-escaped inner quotes
  (`\\"`) stay credential content or defer to a later outer quote, and a real
  JSON string ending in a literal escaped backslash
  (`{"hdr": "Authorization: foo\\", "next": "safe"}`) closes at the true
  outer quote and preserves sibling fields. Nested escaped frames count maximal
  runs by depth: `1 mod 4` closes an escaped quote and `3 mod 4` is an inner
  escaped quote; `2 mod 8` closes a double-escaped quote and `6 mod 8` is an
  inner escaped quote. Literal `\uXXXX` escapes are never decoded into
  delimiters. A trailing escaped backslash followed by a safe logfmt field
  keeps that field (`"Authorization: foo\\" status=200` becomes
  `"Authorization: ***" status=200`), while ambiguous unframed trailing text
  such as `curl -H "Authorization: token=\\" https://x` fails closed through
  the end of the line.
- `bare_bearer` — the opt-in bare-token lane: a token-shaped standalone
  `Bearer <token>` masks its value (`Bearer status-secret` → `Bearer ***`),
  covering the token shapes the `auth_headers` bare-scheme guard deliberately
  spares (runs under its 16-byte floor, and digit-free runs) when the shape
  guards below still separate them from prose. Standalone `auth_headers`
  keeps its existing masking contract on non-PEM values, and the opt-in
  shape is a separate named rule; when both `auth_headers` and `bare_bearer`
  are selected both grammars scan the input and overlapping value spans are
  unioned before splicing (keeping `auth_headers`' wider span on shared
  matches while ensuring a framed header value never hides a following
  bare-Bearer credential). `bare_bearer` and `bare_bearer_strict` remain
  independent lanes and both still apply when selected together, so
  `bearer foo-bearer ab1234` becomes `bearer *** ***` under
  `LOG_RULES_ALL`. A mid-token valid PEM private-key header clamps the token
  before its separator and the truncated prefix is revalidated through the
  shape guard, so `Bearer abcdef123456/-----BEGIN PRIVATE KEY-----` masks
  only `abcdef123456` and keeps the PEM header for `secret_tokens`. The
  contract:
  the `[A-Za-z0-9_]` left word boundary; the ASCII case-insensitive scheme
  `Bearer` ONLY (never `Token` or `Basic`); a horizontal-whitespace
  separator only; and a value run of RFC 6750 §2.1 `b64token` bytes
  (`[A-Za-z0-9._~+/-]+` plus trailing `=*` padding) ending at end of text,
  whitespace under Python's `str.isspace` rule, a structural closer
  (`,`, `;`, `'`, `"`, `)`, `]`, `}`, `>`), a punctuation delimiter that
  terminates a credential in prose (`!`, `?`, `#`, `&`, `|`), a literal
  escaped whitespace spelling (`\n`, `\r`, `\t`, the way a flattened repr or
  JSON dump carries a line break or a tab, never a general `\`), or a singly
  escaped `\"`/`\'`. A direct `:` ends the run as well when it closes the
  phrase (end of text, whitespace, or an escaped whitespace spelling follows
  it) and the run is not itself a reserved `key:` anchor, so
  `Bearer abc123secret: token expired` masks while `Bearer host:8080`,
  `Bearer user:pass`, and `Bearer https://example.com` keep their colon as
  value content. A reserved colon-anchored name keeps its name instead of
  being overwritten by this lane. For `Bearer access_token: secret`,
  `Bearer Set-Cookie: sid=secret`, and `Bearer x-api-key: secret`, that
  preserves the anchor for the downstream cookie, API-key, OAuth, and KV
  rules under the full preset. Those reserved guards do not consult active
  owners: `Bearer access_token: secret` keeps its anchor even when
  `oauth_tokens` is inactive. That remains a documented deferred boundary
  outside the active-owner anchor contract. The historical `authorization` suffix rule
  can also reserve a hyphenated name whose plain value has no owning lane:
  `Bearer x-proxy-authorization: secret` and
  `Bearer my-proxy-authorization: secret` stay whole under the bare lanes
  and the full preset too. The underscore spellings
  `Bearer x-proxy_authorization: secret` and
  `Bearer my_authorization: secret` are not reserved and mask as tokens. A
  padded run (`Bearer YWJjMTIz==:`) is never a key, so its colon needs no
  anchor check. The run is a
  VALUE, never an assignment anchor: guards keep the lane monotonic
  over `LOG_RULES_DEFAULT`, so opting in never re-exposes what the default
  chain scrubs. A spaced or quoted `=`/`:` separated from the run by
  whitespace or a quote marks a key/header frame the token must not
  overwrite (`Bearer key = val`,
  `{"Bearer access_token": "secret"}`, `\"Bearer access_token\": \"secret\"`);
  a direct one stays the boundary rule's call. A reserved `=`-anchored
  credential key followed by a value keeps its anchor,
  both standalone (`Bearer password= mysecret`, `Bearer access_token= ***`)
  and as a non-word-preceded suffix (`Bearer db.access_token= ...`,
  `Bearer svc/password= ...`), reusing the scanner's canonical OAuth and
  conninfo key tables under the word-byte boundary plus the auth and API-key
  header name tables under the shared header-name boundary, so
  `Bearer x-api-key=!secret` and
  `Bearer api_key= secret` keep their anchor for `api_key_headers` and
  `auth_headers` under `LOG_RULES_ALL`. A closing quote ends the
  value only at a clean boundary (end of text, whitespace, a non-quote
  structural closer); inside a quote frame that matches the one the scheme
  opened, a punctuation delimiter and an escaped whitespace spelling end it
  too, and a matching opening frame also accepts its enclosing
  outer quote. Thus `\"Bearer dG9rZW4=\"` masks, a framed
  `"Bearer abc123secret"!` and `'Bearer abc123secret'#frag` mask, while a
  quoted auth challenge such as
  `WWW-Authenticate: Bearer realm="admin", error="invalid_token"` keeps its
  parameters; an unframed quoted value whose leading space is content
  (`Bearer realm=" admin"`) is treated as a KV pair, and a spaced quote after
  the `=` is a spaced assignment (`Bearer realm= "admin"`). The disclosed
  lexical boundary: an unframed `Bearer dG9rZW4=" next` reads as
  `key="value"` and stays, while `"Bearer dG9rZW4=" next`,
  `curl -H 'Bearer dG9rZW4=' https://x`, and
  `{"msg": "failed Bearer dG9rZW4="}` mask cleanly. The run
  must carry an ASCII letter and pass one of two shape
  guards: the STRONG shape (`len >= 6`, any scheme case: an ASCII digit,
  non-hyphen token punctuation (`_ . + / = ~`), or internal mixed case) or
  the HYPHENATED shape (`len >= 8`, scheme starting with an uppercase `B`,
  a `-` flanked by ASCII alphanumerics on both sides). A rejected candidate
  is non-consuming (the scan resumes one byte later), so it never swallows a
  later valid `Bearer` token.

  > [!IMPORTANT]
  > The disclosed tradeoffs, accepted by opting in: a sentence-initial
  > `Bearer non-transferable under the license` matches (`Bearer *** under
  > the license`), while lowercase prose (`bearer status-secret`,
  > `bearer of bad news`) and a plain single word (`Bearer secretword`) do
  > not. The lane buys coverage of the guarded short and digit-free token
  > shapes downstream telemetry sees, at the price of some prose specificity on
  > single words and on hyphenated words after a capitalized `Bearer`.
  >
  > The disclosed residuals, each a lexical boundary the scanner cannot
  > cross and stated here rather than guessed at:
  >
  > - Under `LOG_RULES_DEFAULT` (which has no bare-token lane) a query value
  >   with an unencoded space ends at the space, so
  >   `url=https://api.test/cb?auth=Bearer abc123secret&` masks only `Bearer`
  >   and leaves `abc123secret&` exposed; `LOG_RULES_ALL` (or an explicit
  >   `bare_bearer` / `bare_bearer_strict` selection) masks the token via the
  >   `&` delimiter. Percent-encoding the space (`Bearer%20abc123secret`)
  >   masks whole under the default too.
  > - A colon followed by token material is value content, so
  >   `Bearer abc123secret:expired` stays.
  > - A colon immediately before a closing quote does not close the phrase
  >   (the quote is not end of text, whitespace, or escaped whitespace), so
  >   `{"msg":"Bearer abc123secret:"}` stays.
  > - A phrase-closing colon after an unreserved token-shaped key masks the
  >   key, not the value: `Bearer custom_key: value` becomes
  >   `Bearer ***: value`. Only the reserved `authorization`, OAuth key,
  >   and auth, cookie, and API-key header names keep their name.
  > - A backtick never ends a run and never opens a quote frame, so an
  >   unframed credential glued to one (`` Bearer realm=`cmd` ``) stays.
- `auth_headers_extended`: the opt-in wider auth-header lane.
  It matches `Authorization`, `Proxy-Authorization`, and the flattened dump's
  `proxy_authorization` spelling only (never `WWW-Authenticate`,
  `Proxy-Authenticate`, or `Authentication-Info`; a hyphen-prefixed name
  such as `X-Authorization` is not this lane's header), matched ASCII
  case-insensitively, across the same raw, JSON/repr quoted, escaped, and
  wrapper-quoted framings. The scheme table is the known-scheme set of
  fourteen IANA HTTP Authentication Schemes (RFC 9110 §16.4.1: `Basic`,
  `Bearer`, `Concealed`, `Digest`, `DPoP`, `GNAP`, `HOBA`, `Mutual`,
  `Negotiate`, `OAuth`, `PrivateToken`, `SCRAM-SHA-1`, `SCRAM-SHA-256`,
  `vapid`) plus five non-IANA de facto schemes (`Token`, `ApiKey`, `NTLM`,
  `AWS4-HMAC-SHA256`, `Hawk`), nineteen entries in all. A bare
  `=`-delimited value stops at the next `&`
  outside a quoted auth-param, preserving the following flattened field.
  The value grammar is structural rather than
  per-scheme: a known scheme followed by horizontal whitespace takes either
  a comma/`&`-chained `#auth-param` list (`Digest username="Mufasa",
  realm="x"`; each parameter value is a token or a literal/escaped quoted
  string, so the flattened `username=\"Mufasa\"` spelling masks whole;
  `AWS4-HMAC-SHA256 Credential=…, SignedHeaders=host;range,
  Signature=…`) or a single token (`:` is a token byte, so
  `ApiKey acct:secret123` masks whole), and a token68 value is never misread
  as a parameter list (`Basic abc==`). A value opening with an eligible
  unknown scheme (an ASCII-alpha-led RFC 9110 `tchar` word excluding `'` and
  `&`, including `_ . + ~` punctuation) followed by horizontal whitespace masks only its proved
  credential and keeps the scheme when the candidate is not also claimed by
  the opaque arm: `Authorization: SSWS tok123` becomes `Authorization: SSWS
  ***`, `Authorization: custom_scheme tok123` becomes `Authorization:
  custom_scheme ***`, and a quoted, `#auth-param`, comma-list, or nested
  known-scheme credential masks in place while a clean diagnostic tail
  survives. A known scheme in `tors.AUTH_HEADER_SCHEMES` keeps its scheme
  prefix in every non-strict lane, including `AWS4-HMAC-SHA256` and
  `aws4-hmac-sha256`. An unknown scheme candidate that is not in that table
  and is also claimed by the scheme-less opaque arm, meaning a token of at
  least sixteen bytes carrying an opaque tell such as dense or sparse mixed
  case, a hyphenated or UUID shape, a digit, or opaque punctuation (`_ . + ~`),
  is ambiguous. When a proved credential follows, one atomic span covers the
  whole value from the scheme word through the credential, preserving clean
  trailing diagnostics, wrapper quotes, and query field cuts: `Authorization:
  AbcdefGhijKlmnop status=200` becomes `Authorization: ***`, `Authorization:
  opaque_tok_with_digit_123456 tok123` becomes `Authorization: ***`,
  `Authorization: CustomSchemeSignature token=secret status=200` becomes
  `Authorization: *** status=200`, and `Authorization: CustomSchemeSignature
  tok123 :: 401` becomes `Authorization: *** :: 401`. The earlier promise that
  `CustomSchemeSignature` stays a preserved scheme is withdrawn. An exact
  `***` marker or `scrub_secrets` correlation token as the credential is
  preserved while only the candidate word masks (`Authorization:
  AbcdefGhijKlmnop ***` becomes `Authorization: *** ***`). A punctuation-bearing
  candidate the opaque arm claims with no proved trailing credential keeps
  that opaque arm's established tail behavior (`Authorization:
  opaque_tok_with_digit_123456 :: 401` becomes `Authorization: *** :: 401`).
  The shared single-leading-token proof spares multi-word
  prose (`Authorization: unable to authenticate`), and a short plain
  lowercase single word stays unmasked unless quoted or structurally a list;
  `auth_headers_strict` masks those whole. A scheme-less value masks only
  when it is one complete `token68` run of at least sixteen bytes carrying an
  ASCII letter and a credential tell (a digit, non-hyphen token punctuation,
  internal mixed case, or an alphanumeric-flanked hyphen). The quoted
  whole-value rule spares multi-word prose, and the tells spare two-word
  PascalCase enum names such as `PermissionDenied` and `InvalidSignature`.
  In a quoted frame the whole remainder of the value masks; in a bare frame a
  trailing non-comma log field (`status=200`) stays. Header name and an
  unambiguous scheme are preserved and only the credential becomes `***`; an
  already-masked `***` value is left alone.
  When `auth_headers_strict` is selected alongside it, that lane completely
  subsumes this one. Otherwise, when the lane is selected alongside `auth_headers`,
  `bare_bearer`, and/or `bare_bearer_strict`, every selected grammar scans the
  same input and overlapping value spans are merged into their union before
  splicing once. In its single-token and opaque bare value arms, active owner
  anchors and valid mid-value PEM private-key headers are preserved the same
  way as `auth_headers_strict`'s anchor delegation below, so a selected
  companion owner masks the following credential instead of this lane
  overwriting its anchor. Active-owner gating applies to every anchor
  handoff in recognized-scheme value frames: only anchors whose owning lane is
  active in the selection or in a companion compiled builtin are preserved,
  and owner-declined anchors fail closed. Standalone `auth_headers_extended`
  with no companion owning lane keeps its existing behavior on non-PEM
  anchor-shaped values outside those frames.
  Part of `LOG_RULES_ALL`, never the default.
- `auth_headers_strict` — the opt-in fail-closed auth-header lane.
  It frames the same `Authorization`, `Proxy-Authorization`, and
  `proxy_authorization` names in the same four framings as
  `auth_headers_extended`. When selected with `auth_headers_extended`, it
  completely subsumes the extended lane. Paired with `auth_headers`, it runs
  that legacy scan only outside strict-owned header frames, which preserves
  hyphen-prefixed `*Authorization:` suffixes (`X-Authorization:`), CPython
  `re.IGNORECASE` Unicode-folded header names (`Authorİzation:`,
  `Authorızation:`, `proxy_authorızation:`), standalone `Bearer`/`Token`/`Basic`
  credentials, and outer structural closers such as `)` under
  `LOG_RULES_ALL` without re-masking the strict result. `bare_bearer` and
  `bare_bearer_strict` stay independent lanes and both still apply when
  selected together. A value whose first word is in the known
  `tors.AUTH_HEADER_SCHEMES` table keeps its scheme prefix, reuses
  `auth_headers_extended`'s quoted-frame and `#auth-param` spans, and resolves
  a bare non-parameter credential at the RFC 9110 single-credential boundary:
  the credential is one token or one closed quoted string, so trailing
  diagnostic prose survives. `Authorization: Bearer super-secret-jwt db
  connection dropped` becomes `Authorization: Bearer *** db connection
  dropped`, `Authorization: Digest response=deadbeef db connection dropped`
  becomes `Authorization: Digest *** db connection dropped`,
  `Authorization: Hawk id="abc", mac="secret" db connection dropped` becomes
  `Authorization: Hawk *** db connection dropped`, and
  `Authorization: Bearer "secret" db prose` becomes
  `Authorization: Bearer *** db prose`. Nested known schemes
  (`Authorization: Bearer Token <value>`), an unclosed or
  quote-desynchronized value (`Authorization: Bearer "unclosed secret`), and
  a closer-led value (`Authorization: Bearer )secret`) fail closed to
  `Authorization: Bearer ***`, including where the inner value looks like a
  logfmt field or a plain word (`Authorization: Bearer Token status=500` and
  `Authorization: Bearer Token expired`). An exact `***` and a `scrub_secrets`
  correlation token are the already-redacted form and stay verbatim when each
  is the whole credential (`Authorization: Bearer ***`,
  `Authorization: Bearer <head>~<12-hex>`), which keeps the lane a one-round
  value fixed point; material glued to a bare token, closed quote, or redacted
  prefix (including compact `,` or `;` tails without a record tail or
  complete active-owner anchor, glued `&` outside `=`-delimited query fields
  without a recognized anchor, glued closers, quotes, or backslashes) is
  credential material, so `Authorization: Bearer ***secret`,
  `Authorization: Bearer ***,hunter2secret`,
  `Authorization: Bearer abcdef123456,mac=secret`,
  `Authorization: Bearer abcdef123456;mac=secret`,
  `Authorization: Bearer abcdef123456)hunter2secret`, and
  `Authorization: Bearer github~abc1234def56secret` mask whole, while spaced
  record tails (`Authorization: Bearer abcdef123456, mac=secret`), recognized
  complete anchors with an active owner
  (`Authorization: Bearer abcdef123456,Cookie: sid=secret` becomes
  `Authorization: Bearer ***,Cookie: ***` with `cookie_headers`, and
  `Authorization: Bearer ***` without it), clean outer closers
  (`(Authorization: Bearer abcdef123456)`), and query `&`
  separators (`Authorization=Bearer abcdef123456&next=1`) survive.
  A value no scheme vouches for has no grammar that could tell credential
  from prose, so the lane fails closed: `Authorization: opaque_tok` and
  `Authorization: CustomScheme secret-value` become `Authorization: ***`,
  `Authorization=opaque_tok` becomes `Authorization=***`, and
  `{"authorization": "short_tok"}` becomes `{"authorization": "***"}`.
  Whole-value masking applies to strict-owned canonical frames
  (`Authorization`, `Proxy-Authorization`, `proxy_authorization`); on
  legacy-only complement frames such as `X-Authorization:` or Unicode-folded
  names, the legacy complement masks unknown-scheme credentials in place under
  `LOG_RULES_ALL` (`X-Authorization: SSWS tok123` becomes
  `X-Authorization: SSWS ***`), and nested legacy unknown-scheme frames
  inside strict/API-key values fail closed as reserved anchors
  (`Authorization: Bearer X-Authorization: SSWS tok123` becomes
  `Authorization: Bearer ***`). On a
  bare value, an unknown scheme token followed by a quoted, comma-chained, or
  malformed/desynced RFC 9110 `#auth-param` list
  (`Authorization: Signature id="abc",mac="SECRET"`,
  `Authorization: Signature id=abc, mac=SECRET`,
  `Authorization: CustomScheme token="SECRET"`, or
  `Authorization: Signature id="unclosed,mac="SECRET`) masks whole to `***`
  (respecting bare-`=` `&` outside quotes), and a bare comma-OWS list of
  plain credentials after an unknown scheme masks whole too:
  `Authorization: CustomScheme k1, k2` and
  `Authorization: CustomScheme k1, status=200` become `Authorization: ***`.
  The direct-comma shape is a disclosed fail-closed tradeoff: after a word no
  scheme vouches for, the lane cannot tell `status=200` from a second
  credential, so it redacts rather than guessing. A single unquoted
  `name=value` first element with no comma still preserves trailing logfmt
  fields (`Authorization: CustomScheme token=secret status=200` becomes
  `Authorization: *** status=200`), and logfmt following a resolved list
  survives (`Authorization: CustomScheme k1, k2 request_id=abc` becomes
  `Authorization: *** request_id=abc`). Quoted and mixed strict header lists
  mask atomically: `Authorization: "KEY_ONE", "KEY_TWO"`,
  `Authorization: k1, "k2"`, `Authorization: CustomScheme k1, "k2"`, and
  `Authorization: CustomScheme k1, "a status=SECRET"` all become
  `Authorization: ***`. A quoted element with trailing credential material or
  a glued tail fails closed over the rest of the value
  (`Authorization: CustomScheme k1, "k2" extra_secret` becomes
  `Authorization: ***`, and
  `authorization=CustomScheme k1, "k2" extra_secret&status=500` becomes
  `authorization=***&status=500`), while a quoted-key record boundary keeps
  the following sibling
  (`Authorization: CustomScheme k1, "next": "safe"}` becomes
  `Authorization: ***, "next": "safe"}`). A leading `#auth-param` list
  (`Authorization: CustomScheme id=1, "value"`) fails closed to
  `Authorization: ***`, and a preserved `***` or correlation-token first
  element keeps traversing the list (`Authorization: ***, "k2"` becomes
  `Authorization: ***, ***`). A serialized multi-value header array
  (`{"authorization": ["Bearer A", "Bearer B"]}`) is handled per element
  instead of this scalar comma-list grammar; see
  [Serialized multi-value header arrays](#serialized-multi-value-header-arrays).
  A bare first token that is itself no
  `name=value` parameter masks a following non-anchor field too, so
  `Authorization: opaque_tok status=500` and
  `Authorization: opaque_tok status=200` become `Authorization: ***`
  (breaking: earlier releases returned `Authorization: *** status=500`),
  while a recognized active credential-key anchor still ends the mask
  (`Authorization: opaque_tok access_token=secret` becomes
  `Authorization: *** access_token=***` when `oauth_tokens` is active, and
  `Authorization: ***` when it is not). A bare `token68` credential run
  with trailing `=` padding is credential material, not an empty
  `name=` field, in this lane and in `api_key_headers`:
  `Authorization: Bearer abc==` becomes `Authorization: Bearer ***`,
  `Authorization: CustomScheme dXNlcjpwYXNz=` and
  `Authorization: CustomScheme dXNlcjpwYXNz==` become `Authorization: ***`,
  and `x-api-key: prefix abc=` and `x-api-key: prefix abc==` become
  `x-api-key: ***`. An unknown
  `<word> ***` gets no exemption either, so
  `Authorization: my_secret_token ***` becomes `Authorization: ***`.
  A bare value no scheme vouches for runs to the earliest strict terminator: a
  real or literal `\r`/`\n`, `&` at a query-field or safe non-query boundary,
  an unquoted structural closer (`)` `]` `}` `>` `"` `'`), an owner-valid
  anchor at value start or mid-value (including after a quote, escape, or
  non-word/non-`-` separator), or a trailing `,`/`;` at a record boundary. In
  a colon-framed value, `&` ends the value only before a complete active
  handoff, a non-anchor logfmt field, or an empty record tail; otherwise it is
  credential content. In an `=`-delimited query field, a clean `&` ends the
  field; a tail rejected by the active strict guard fails closed across the
  separator. Thus `Authorization: opaque_tok&next=1` becomes
  `Authorization: ***&next=1`, `Authorization: CustomScheme abc&` becomes
  `Authorization: ***&`, `x-api-key: access_token=tok&secret2` becomes
  `x-api-key: ***`, and `x_api_key=access_token=tok&secret2` becomes
  `x_api_key=access_token=***&secret2`. A valid PEM private-key header
  (`-----BEGIN PRIVATE KEY-----` or `-----BEGIN <words> PRIVATE KEY[ BLOCK]-----`)
  is preserved unconditionally. Every other value-start and mid-value anchor
  is preserved only when its owning lane is active and the anchor satisfies
  that lane's complete-coverage grammar: `Cookie:`/`Set-Cookie:` with an RFC
  6265 `<cookie-name>=` delegates to `cookie_headers`, an OAuth parameter key
  with a non-empty value delegates to `oauth_tokens`, an API-key header
  delegates to `api_key_headers`, and a nested auth header delegates to
  `auth_headers_strict`. The `auth_headers_strict` and `api_key_headers`
  checks also prove complete coverage through a safe tail boundary before
  delegating; an empty frame is delegable only at that same safe boundary.
  Payloads that fail the owning lane's grammar (for
  example `Authorization: Cookie: plainsecretvalue`,
  `Authorization: -----BEGIN secret123`, and
  `Authorization: access_token=, secret123`) fail closed to `***`.
  Anchor delegation follows the selected rule set and any companion builtins
  in a `CompiledRedactor`: every handoff requires an active owning lane and
  complete coverage of the credential suffix. Strict and API-key lanes gate
  nested `Authorization`/`Proxy-Authorization`/`proxy_authorization` headers
  strictly on `auth_headers_strict` being active, never on the legacy
  `auth_headers` lane, and never delegate legacy hyphen-prefixed or
  Unicode-folded auth headers; they fail closed across them
  (`Authorization: Bearer X-Authorization: Basic secret123` becomes
  `Authorization: Bearer ***`). Running `auth_headers_strict` without a
  companion owning lane fails closed over foreign anchors
  (`Authorization: Cookie: sid=secret123` becomes `Authorization: ***`,
  `Authorization: Bearer x-api-key: secret123` becomes
  `Authorization: Bearer ***`, and
  `Authorization: access_token=prefix secret123` becomes
  `Authorization: ***`), while composing the owning lane preserves a
  complete anchor (`Authorization: Cookie: sid=secret123` becomes
  `Authorization: Cookie: ***` and
  `Authorization: Bearer access_token=prefix` becomes
  `Authorization: Bearer access_token=***`). Under `LOG_RULES_DEFAULT`
  non-strict prose preservation masks one token
  (`Authorization: Bearer access_token=tok db connection dropped` becomes
  `Authorization: Bearer *** db connection dropped`). Valid mid-value PEM
  private-key headers are preserved
  unconditionally across the auth and bare-Bearer lanes because the header
  text is never credential material; the PEM key block belongs to
  `secret_tokens`/`pem_key_truncated`. A pre-existing `***` immediately before
  a preserved anchor keeps its exact width in one round, so
  `Authorization: Bearer ***Cookie: sid=secret123` becomes
  `Authorization: Bearer ***Cookie: ***` and never grows to `****Cookie:`.
  Under `LOG_RULES_DEFAULT`, the default tuple includes `auth_headers`,
  `cookie_headers`, `oauth_tokens`, and `secret_tokens`, so
  `Authorization: Bearer Cookie: sid=secret123` becomes
  `Authorization: Bearer Cookie: ***` and
  `Authorization: Bearer access_token : secret123` becomes
  `Authorization: Bearer access_token : ***`, while
  `Authorization: Bearer x-api-key:secret123`,
  `Authorization: Bearer x-api-key=secret123`, and
  `Authorization: Bearer Authorization=opaque_tok` remain fully masked
  because `api_key_headers` is opt-in. A `CompiledRedactor` unions the active
  owners of all its compiled builtin rules at compile time, so separately
  composed same-stage or multi-stage builtins preserve each other's valid
  anchors just like `log:all`, while standalone compiled `log:auth_headers`
  and `log:auth_headers_extended` keep the standalone non-regression. A `'` and
  an `&` never join an unknown scheme name, so repr-style outer quotes and
  query-`&` boundaries keep working:
  `Error('failed Authorization: opaque_tok' status=200)` masks only the
  token, `Authorization: & status=200` stays unchanged, and
  `Authorization=foo&bar token=secret` becomes
  `Authorization=***&bar token=secret`. The record-tail comma keeps
  its boundary (`Authorization: opaque_tok, next=1` becomes
  `Authorization: ***, next=1`), a value made only of commas stays unchanged
  (`Authorization: ,,`), and a known scheme keeps its single-credential
  comma boundary (`Authorization: Bearer k1, k2` still becomes
  `Authorization: Bearer ***, k2`). A quoted
  header frame masks whole to its closer and fails closed to the line end when
  unclosed (exempting only valid PEM private-key headers so multi-line key
  bodies stay with `secret_tokens`/`pem_key_truncated`), so
  `{"Authorization": "Bearer *** secret"}` becomes
  `{"Authorization": "Bearer ***"}`; an empty or whitespace-only value is
  not a mask, and a leading redacted prefix at a clean boundary survives while
  the remaining value masks (`Authorization: *** trailing` becomes
  `Authorization: *** ***`).

  The auth-header frame owner is shared by the lanes and the reference oracle.
  A quote immediately after a delimiter that matches an adjacent wrapper quote is
  a genuine empty wrapper only when the post-quote tail is clean or delegates to
  an active anchor; otherwise it is the value's own quote opener. So
  `"Authorization: "CustomScheme SECRETALPHA123"` becomes
  `"Authorization: "CustomScheme ***"` in `auth_headers`, default, and extended
  lanes, and `"Authorization: ***"` in `auth_headers_strict` and `LOG_RULES_ALL`
  (its `X-Authorization` spelling masks through the legacy complement under
  `LOG_RULES_ALL`). A plain wrapper followed by an escaped value quote
  (`{"msg": "Authorization: \"CustomScheme SECRET123\""}`) is an
  escaped-quoted value frame: non-strict lanes preserve the escaped closer and
  outer quotes (`{"msg": "Authorization: \"CustomScheme ***\""}`), while
  strict and `LOG_RULES_ALL` mask the frame body
  (`{"msg": "Authorization: \"***\""}`). Canonical plain and key-quoted frames
  keep their established outputs. Malformed escaped-wrapper known-scheme frames
  are a reconciled frame class: extended now masks them, strict preserves the
  escaped opener and scheme instead of masking the whole wrapper, and a glued
  adjacent-wrapper known-scheme frame in standalone extended masks the
  credential in place.

  Frame punctuation is read syntactically. A colon-glued or repeated `&` run
  at an initial value boundary is credential material:
  `Authorization: &mac=TOPSECRET123`, `Authorization: &next=1`,
  `Authorization: &&mac=TOPSECRET123`, `Authorization: &;mac=TOPSECRET123`,
  `Authorization: )&mac=TOPSECRET123`, `Authorization: ,&mac=TOPSECRET123`,
  `Authorization: , &mac=TOPSECRET123`, `Authorization: ; &mac=TOPSECRET123`,
  and `Authorization: && status=200` all become `Authorization: ***`; a known
  scheme keeps its prefix (`Authorization: Bearer &mac=TOPSECRET123` becomes
  `Authorization: Bearer ***`), and a clean trailing logfmt field after one
  glued `&` survives (`Authorization: &mac=TOPSECRET123&next=1` becomes
  `Authorization: ***&next=1`; `Authorization: &mac=TOPSECRET123 status=200`
  becomes `Authorization: *** status=200`). The query spelling is different:
  `authorization=&next=1`, `authorization=&mac=TOPSECRET123`,
  `authorization=&verbose`, and `Authorization=""&next=1` are unchanged
  `=`-delimited query fields, and a spaced `&` with no glued key stays prose
  (`Authorization: & status=200`, `Authorization: & next=1`, and
  `Authorization: ""& status=200` are unchanged). A mid-value glued field
  still ends the value only before a clean query field
  (`Authorization: opaque_tok&next=1` becomes `Authorization: ***&next=1`;
  under `api_key_headers`, `x-api-key: k1,&status=200` becomes
  `x-api-key: ***,&status=200`).

  Container brackets are matched structurally against the line rather than
  treated as isolated punctuation. A clean matched opener around an empty
  frame leaves the line unchanged (`(Authorization: ) status=200`,
  `[Proxy-Authorization: ] status=200`, `{Authorization: } status=200`,
  `<Authorization: > status=200`, `((x-api-key: )) status=200`,
  `[(Authorization: )] status=200`, and `can't (Authorization: ) status=200`),
  while an orphan or excess closer at an initial value boundary fails closed:
  `Proxy-Authorization: ] mac=TOPSECRET123` and
  `Proxy-Authorization: ] status=200` become `Proxy-Authorization: ***`,
  `Proxy-Authorization: ] mac=TOPSECRET123 status=200` becomes
  `Proxy-Authorization: *** status=200`, `Authorization: ) mac=TOPSECRET123`
  becomes `Authorization: ***`, and `Authorization: Bearer ] mac=TOPSECRET123` becomes
  `Authorization: Bearer ***` (the `x-api-key: ] mac=TOPSECRET123` spelling
  belongs to `api_key_headers` and becomes `x-api-key: ***`). The same line context applies to surrounding
  prose: `[2026-12-18] Proxy-Authorization: ] mac=TOPSECRET123`,
  `error="expected [" Proxy-Authorization: ] mac=TOPSECRET123`,
  `{"note": "["} Authorization: ] mac=TOPSECRET123`,
  `path=/api/v1/[bad Proxy-Authorization: ] mac=TOPSECRET123`,
  `if a < b then Authorization: > mac=TOPSECRET123`,
  `if a < b, Proxy-Authorization: > mac=TOPSECRET123`,
  `note=(unclosed prose, Authorization: ) mac=TOPSECRET123`,
  `log=[warn; Proxy-Authorization: ] mac=TOPSECRET123`, and
  `log=[(ok); Proxy-Authorization: ] mac=TOPSECRET123` each mask only the
  header value. A comma re-arms only an opener of kind `(`, `[`, or `{` that
  just closed an item; `;`, `<`, and dirty or unclosed openers do not. An
  excess closer matches from the value (`(Authorization: )) status=200`
  becomes `(Authorization: ***`, and
  `Error(failed Authorization: ) status=200` becomes
  `Error(failed Authorization: ***`). A list-wrapped frame stays intact when
  its frames are genuinely empty (`[(Authorization: Bearer ), (x-api-key: )]
  status=200` is unchanged under `LOG_RULES_ALL`), while a masked earlier item
  still delegates to its owner (`[(Authorization: Bearer secret), (x-api-key:
  )] status=200` becomes `[(Authorization: Bearer ***), (x-api-key: )]
  status=200`); a resolved-scheme tail after a close keeps its boundary
  (`Authorization: Bearer Token ] status=200` becomes
  `Authorization: Bearer *** ] status=200`).

  Known-scheme leading commas enter the strict value walk:
  `Authorization: Bearer , TOPSECRET123` and its spellings across all
  nineteen schemes mask to `Authorization: <scheme> ***`, and
  `Authorization: Bearer , TOPSECRET123 status=200` becomes
  `Authorization: Bearer *** status=200`, while `Authorization: Bearer ,`,
  `Authorization: Bearer , )`, `Authorization: Bearer , next=1`, and
  `Authorization: Bearer Token , TOPSECRET123` (which becomes
  `Authorization: Bearer ***, TOPSECRET123`) keep their comma boundaries. An empty initial semicolon no longer fabricates a
  mask: `Authorization: ;;`, `Authorization: ; status=200`, and
  `Authorization: ;, status=200` are unchanged. `api_key_headers` shares the
  same punctuation, container, and empty-quote grammar: `x-api-key: ;;` stays
  unchanged while `x-api-key: , "k2"` becomes `x-api-key: ***`, and its
  immediate query-field guard keeps the pinned `x-api-key: ;&next=1` behavior
  (`x-api-key: ***&next=1`).
  A glued `; &<field>=<value>` or orphan
  `; ] <field>` tail fails closed (`Authorization: ; &mac=TOPSECRET123` and
  `Authorization: ; ] mac=TOPSECRET123` become `Authorization: ***`; a spaced
  `; & <field>` stays prose). The
  `;&<k>=<v>` shape remains a syntactic boundary:
  `Authorization: ;&mac=TOPSECRET123` becomes
  `Authorization: ***&mac=TOPSECRET123`, with the same residual for the
  `api_key_headers` (`x-api-key`) and `Bearer` spellings, because the scanner
  cannot distinguish the glued
  query field from the pinned safe case. An immediately empty wrapper quote
  whose close glues credential content reclassifies into the bare value
  grammar: `{"msg": "Authorization: ""Zq9SecretMarker"}` becomes `{"msg":
  "Authorization: ***"}`, `curl -H "Authorization: ""Zq9SecretMarker"`
  becomes `curl -H "Authorization: ***"`, `curl -H 'Authorization:
  ''Zq9SecretMarker'` becomes `curl -H 'Authorization: ***'`, and
  `{"msg": "Authorization: Bearer ""Zq9SecretMarker"}` becomes `{"msg":
  "Authorization: Bearer ***"}` (`{"msg": "x-api-key:
  ""Zq9SecretMarker"}` belongs to `api_key_headers` and becomes `{"msg":
  "x-api-key: ***"}`); an empty wrapper with a clean tail stays
  unchanged (`{"msg": "Authorization: "}` and `{"msg": "Authorization:
  Bearer "}`). Closer-led empty-quote tails fail closed: `Authorization: ) ""
  TOPSECRET123`, `Authorization: Bearer ) "" TOPSECRET123`, and their
  `status=200` and `mac=TOPSECRET123` siblings become `...: ***` (the
  `x-api-key: ) "" ...` spellings belong to `api_key_headers` and mask the
  same way), while a matched frame (`(Authorization: ) "" status=200`), an
  EOF frame (`Authorization: ) ""`), and preserved empty-Bearer prose
  (`Authorization: Bearer "" db prose`) stay unchanged. A preserved `***`
  prefix still walks the empty-quote tail (`Authorization: *** ""
  TOPSECRET123` becomes `Authorization: *** ***`; the `x-api-key: *** ""
  TOPSECRET123` spelling belongs to `api_key_headers` and becomes
  `x-api-key: *** ***`), an unknown-scheme value masks
  in one round (`Authorization: CustomScheme "" TOPSECRET123` becomes
  `Authorization: ***`), and a bare quoted empty value stays unchanged
  (`Authorization: "" TOPSECRET123`). Punctuation, container-bracket, and
  empty-quote handling is linear in the input outside the certified-tail memo
  sorted-spill lookup factor, the cookie wrapper line index sorted-spill lookup
  factor (`WrapperLineIndex` spills `plain_spans` to a sorted `Vec` and
  `encoded` to a `BTreeMap`, with logarithmic lookups past inline capacity),
  and the four-key strict-tail bank fallback noted
  under `scrub_log_text`, with container-frame work on an active line
  bounded by the furthest queried offset on that line; cold multi-anchor
  handoff chains retain the O(N log N) bound noted under `scrub_log_text`;
  conninfo's line-scoped sibling-sequence memo adds its `BTreeMap` log factor. A resolved-prefix
  `&<k>=<v>` shape is also an explicit syntactic boundary:
  `Authorization: Bearer Token &next=1` becomes `Authorization: Bearer ***
  &next=1`, `Authorization: Bearer Token &mac=TOPSECRET123` becomes
  `Authorization: Bearer *** &mac=TOPSECRET123`, and `Authorization: ***
  &mac=TOPSECRET123` stays unchanged.

  URL query parameters are bounded as URI-query fields across all three names
  `Authorization`, `Proxy-Authorization`, and `proxy_authorization` when one
  is immediately preceded by `?` or `&` with an `=` delimiter. For recognized
  schemes and scheme-collapsed correlation tokens the bare value stops at ASCII
  or Python Unicode whitespace, a literal `\t`, `&`, and a record `,` or `;`
  boundary while compact `,`/`;` stay value content:
  `GET https://x/v1?authorization=Bearer tok123\trejected` keeps the
  `\trejected` tail. Unknown schemes and opaque or punctuation-led values fail
  closed through a closed quote, a structural closer, `&`, a logfmt field, or
  end of record, so
  `GET https://x/v1?authorization=tok_secret rejected` becomes
  `GET https://x/v1?authorization=***`, `?authorization=tok1,tok2 rejected`
  masks whole, and `?authorization=tok, retrying` masks whole. A flattened `=`
  field not preceded by `?` or `&` keeps its RFC 9110 comma-OWS behavior.

  Under `auth_headers_strict` and `LOG_RULES_ALL`, a bare unquoted-key frame
  whose whole credential is a scheme-collapsed `scrub_secrets` correlation
  token whose head is in `AUTH_HEADER_SCHEMES`
  (`Authorization: Bearer~<12 lowercase hex>`) is the redacted form and stays
  verbatim while preserving clean trailing diagnostics such as
  `Authorization: Bearer~2cfeea2142b1 :: 401` or
  `Authorization: Bearer~2cfeea2142b1 rejected`. Quoted, escaped-quoted,
  double-escaped-quoted, wrapper-quoted, and quoted-key frames are excluded
  and keep their existing fail-closed geometry. Trailing text after the token
  is a lexical boundary, not a certification that the trailing content is
  benign: glued material (`Bearer~2cfeea2142b1&hunter2secret` becomes
  `Bearer~2cfeea2142b1&***`), a nested known scheme, a following emitted
  correlation token, a trailing `***` prefix, and an inactive reserved anchor
  all fail closed.

  Known-scheme single-token credentials across the auth-header lanes and bare
  scheme-collapsed correlation tokens under `auth_headers_strict` /
  `LOG_RULES_ALL` preserve a narrow whitespace-flanked `::` diagnostic tail
  whose status is a three-digit HTTP status `100..=599` followed by an
  existing clean tail boundary: `Authorization: Bearer
  super_secret_token_987654321 :: 401` becomes `Authorization: Bearer *** ::
  401` under `auth_headers`, `auth_headers_extended`, `auth_headers_strict`,
  and `LOG_RULES_ALL`, and `Authorization: Bearer *** :: 401` stays
  unchanged. Under `auth_headers_strict` and `LOG_RULES_ALL` only,
  scheme-less and unknown-scheme values still mask whole
  (`Authorization: opaque_tok :: 401` becomes `Authorization: ***`);
  `auth_headers` and `auth_headers_extended` leave
  `opaque_tok :: 401` unchanged, while `auth_headers_extended` masks a
  credential-shaped scheme-less token
  (`opaque_tok_with_digit_123456 :: 401` becomes `*** :: 401`). Chained
  `:: 401 :: 502`, `:: 401 Unauthorized`,
  `:: 401, retrying`, and `:: 401; retrying` survive. `auth_headers`,
  `auth_headers_strict`, and `LOG_RULES_ALL` fail closed on every other colon
  form each lane recognizes: `:`, `:::`, `::401`, `:: 099`, `:: 999`,
  `:: 401SECRET`, `:: 4010`, `:: SECRETMARK42`, `:: "SECRETMARK42"`,
  `:: 401)SECRETMARK42`,
  `:: 401"SECRETMARK42`, and `:: 401 : ) )SECRETMARK42`, preserving the colon
  and container-bracket protections above. `auth_headers_extended` keeps its
  existing single-token trailing-prose behavior for those other forms. Part of
  `LOG_RULES_ALL`, never the default.

  > [!IMPORTANT]
  > The disclosed tradeoff, accepted by opting in: an unrecognized scheme word
  > is credential material, so prose behind the header name masks too.
  > `authorization: granted` becomes `authorization: ***`. That is the
  > fail-closed direction: the lane cannot tell `granted` from an opaque
  > token, so it redacts rather than guesses.

  > [!WARNING]
  > The single-credential boundary breaks the earlier contract, which masked
  > the whole suffix after a known-scheme credential. Text after a resolved
  > credential is indistinguishable from the diagnostic prose the boundary
  > preserves, so these shapes stay under `auth_headers_strict`: a multi-word
  > secret (`Authorization: Bearer secret1 secret2` becomes
  > `Authorization: Bearer *** secret2`); an already-masked or correlation
  > token suffix (`Authorization: Bearer *** secretmaterial`,
  > `Authorization: Bearer *** "secret"`, and
  > `Authorization: Bearer github~abc1234def56 trailing` are unchanged); a
  > nested unknown scheme
  > (`Authorization: Bearer CustomScheme secret-value` becomes
  > `Authorization: Bearer *** secret-value`); and a non-ASCII homoglyph key
  > (`Proxy-Authorization: Digest dXNlcjpwYXNz api_\u212aey=hunter2`, whose
  > key spells its `K` as U+212A KELVIN SIGN, becomes
  > `Proxy-Authorization: Digest *** api_\u212aey=hunter2`). Strict and
  > API-key lanes never delegate legacy hyphen-prefixed or Unicode-folded
  > auth headers; they fail closed across them
  > (`Authorization: Bearer X-Authorization: Basic secret123` becomes
  > `Authorization: Bearer ***`), while standalone `auth_headers` preserves
  > the legacy anchor and masks its value. Under
  > `LOG_RULES_ALL` the `bare_bearer_strict` lane masks the trailing
  > credential in `Authorization: Bearer *** Bearer 1234567890`, which becomes
  > `Authorization: Bearer *** Bearer ***`.
  >
  > A `CompiledRedactor` whose stages run `log:auth_headers_extended` and then
  > `log:auth_headers_strict` applies each stage once to the previous stage's
  > output, so it can differ from `scrub_log_text`'s multi-round fixed point:
  > `Authorization: Bearer Token status=500` and
  > `Authorization: Bearer Token mac=secret` become
  > `Authorization: Bearer *** status=500` and
  > `Authorization: Bearer *** mac=secret` when the extended stage runs first,
  > while the strict lane alone returns `Authorization: Bearer ***`, and the
  > literal `Bearer:` in `Authorization: Bearer Token Bearer: abcdef` is not a
  > header anchor, so it survives that stage while the strict lane alone
  > leaves `Authorization: Bearer *** abcdef`.
- `bare_bearer_strict` — the opt-in wide-shape bare-`Bearer` lane. It reuses
  every boundary, guard, and frame rule of `bare_bearer` and replaces only
  the token-shape predicate with a floor of six bytes plus one alphanumeric
  byte, so a uniform credential masks:
  `Bearer 1234567890`, `Bearer SECRETTOKENVALUE`, and
  `Bearer abcdefghijklmnop` all become `Bearer ***`. A punctuation-only run
  still fails the predicate, so `Bearer ------` and `Bearer ......` stay. A
  second `Bearer` is a scheme introducing its own credential, so
  `Bearer Bearer 1234567890` and `Bearer bEaReR 1234567890` become
  `Bearer Bearer ***` and `Bearer bEaReR ***`. `log:bare_bearer` alone keeps its
  existing non-PEM behavior. Both bare lanes preserve valid mid-value PEM
  private-key headers unconditionally, clamping the token before its separator
  and revalidating the truncated prefix. Part of `LOG_RULES_ALL`, never the
  default.

  > [!IMPORTANT]
  > The disclosed tradeoff, accepted by opting in: any plain word of six or
  > more bytes after `Bearer` or `bearer` is masked as a credential, so
  > English prose such as `Bearer credentials missing` becomes
  > `Bearer *** missing` and `bearer authentication required` becomes
  > `bearer *** required`.
- `api_key_headers` — the opt-in API-key header lane. It frames the six
  spellings `x-goog-api-key`, `x_goog_api_key`, `x-api-key`, `x_api_key`,
  `api-key`, and `api_key` (longest first, ASCII case-insensitive, bounded
  away from identifier words and `-` so `my_api_key:` and `some-api-key:`
  stay untouched), behind `:` or `=`, in the same four framings as the auth
  lanes, and masks the value up to the strict bare or quoted record boundary
  the way `auth_headers_strict`'s scheme-less arm does (preserving trailing
  non-anchor logfmt fields and active-owner anchors), because these headers
  carry a
  bare credential with no scheme at all: `x-api-key: sk-example-token-value`,
  `x-goog-api-key: AIzaSyExampleTokenValue`,
  `{"x-goog-api-key": "example-token-value"}`, `api-key: short_tok`, and
  `x_api_key=val&next=1` each mask their own value, becoming
  `x-api-key: ***`, `x-goog-api-key: ***`,
  `{"x-goog-api-key": "***"}`, `api-key: ***`, and
  `x_api_key=***&next=1`. An exact
  `***` and a `scrub_secrets` correlation token are preserved in one pass.

  URL query parameters are bounded as URI-query fields across all six names:
  when a name is immediately preceded by `?` or `&` with an `=` delimiter, its
  bare value stops at ASCII or Python Unicode whitespace, a literal `\t`, `&`,
  and a record `,` or `;` boundary, while compact `,`/`;` stay value content
  and never record RFC 9110 list separators. `GET
  https://x/v1?api_key=tok_secret rejected` becomes `GET
  https://x/v1?api_key=*** rejected`, `GET
  https://x/v1?x-api-key=tok_secret (401 Unauthorized)` keeps the diagnostic,
  `?api_key=S "401 Unauthorized"` keeps its quoted tail, and `?api_key=tok,
  retrying` keeps its record comma. Quoted query values follow the same
  boundary: `GET https://x?api_key="a&token=secret" rejected` becomes `GET
  https://x?api_key="***" rejected`, while `GET
  https://x?api_key="tok_secret"SECRETMARK rejected` becomes `GET
  https://x?api_key=*** rejected`. `?api_key=*** rejected` is an unchanged
  one-round fixed point with borrowed identity (`tors.scrub_log_text(s, rules)
  is s`) and zero `CompiledRedactor` spans when `api_key_headers` is active.
  Leading literal `\t`/`\n`/`\r` whitespace stays outside the owner/auth
  mask (`?api_key=\t***`, `?authorization=\tBearer ***`), while standalone
  conninfo and `LOG_RULES_DEFAULT` mask the whole token (`?api_key=***`).

  When `api_key_headers` is active, standalone, composed with
  `uri_query_creds*`, or under `LOG_RULES_ALL`, it owns `[?&]api_key=` in the
  conninfo pass and advances past the exact owned value extent, so wrappers
  stay valid and compact JSON siblings still mask:
  `{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}`
  becomes
  `{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}`, and
  `{"url":"https://x?api_key=abc;password=secret", "status": 401}` becomes
  `{"url":"https://x?api_key=***", "status": 401}` in both `scrub_log_text`
  and `CompiledRedactor`. `curl -H 'GET
  https://x/v1?api_key=tok_secret' https://y` keeps its closing quote, and the
  quoted glued tail `GET
  https://x?api_key="a"SECRETMARK;password=secret", "status": 401` keeps the
  outer JSON wrapper. Byte-0 `api_key=`, `apikey`, and other query names fall
  outside the `[?&]api_key=` delegation rule and keep their existing lane
  behavior; `LOG_RULES_DEFAULT`, standalone `uri_query_creds_extended`, and
  standalone `uri_query_creds_bare` keep their existing owned behavior and one
  compiled span on `?api_key=***` (the shared-six `uri_query_creds` selection
  does not match `api_key`).

  A bare value also masks across RFC 9110 comma-OWS list separators until a
  terminator, so bare list elements of a multi-value header mask together:
  `x-api-key: k1, k2` and `x-api-key: k1, k2, k3` become `x-api-key: ***`,
  `x-api-key: k1, k2 request_id=abc` becomes
  `x-api-key: *** request_id=abc`, and `x-api-key=k2, k3&next=1` becomes
  `x-api-key=***&next=1`. Empty list elements belong to the list, so
  `x-api-key: k1, , k2` masks whole, while a value made only of commas and
  whitespace (`x-api-key: ,`, `x-api-key: , ,`) stays unchanged rather than
  fabricating a `***`. A preserved `***` or correlation token keeps
  traversing the list, so `x-api-key: ***, k2` becomes
  `x-api-key: ***, ***`, while `x-api-key: ***, , github~0123456789ab`
  stays unchanged. Trailing whitespace-delimited non-anchor logfmt fields,
  active-owner anchors with complete coverage, following query fields, and outer closers
  stay outside the mask, while inactive or owner-declined reserved anchors
  shadow generic logfmt preservation and fail closed. Under standalone
  `api_key_headers` the foreign anchors are unowned: `x-api-key: k1, Cookie: sid=1`,
  `x-api-key: Cookie: sid=secret123`,
  `x-api-key: Authorization: Custom secret123`, and
  `x-api-key: access_token=secret123` all become `x-api-key: ***`.
  With the owning lanes paired (`cookie_headers`, `oauth_tokens`,
  `auth_headers_strict`), complete clean anchors are delegated to their owner:
  `x-api-key: Cookie: sid=secret123` becomes
  `x-api-key: Cookie: ***`, `x-api-key: Cookie: "sid=tok1"` becomes
  `x-api-key: Cookie: "***"`, `x-api-key: access_token=secret123` becomes
  `x-api-key: access_token=***`, and
  `x-api-key: Authorization: Bearer secret123` becomes
  `x-api-key: Authorization: Bearer ***`; partial tails and dirty chains fail
  closed at the outer lane (`x-api-key: access_token=prefix secret123` and
  `x-api-key: Cookie: "sid=tok1" secret2` become `x-api-key: ***`). Nested
  own-lane API-key headers remain iterative (`x-api-key: k1, x-api-key: k2`
  becomes `x-api-key: ***, x-api-key: ***`). `auth_headers_strict` keeps its
  own comma rule, so `Authorization: Bearer k1, k2` still becomes
  `Authorization: Bearer ***, k2`, and `LOG_RULES_DEFAULT` still leaves
  the lane untouched. The same structural punctuation rules apply to a bare
  API-key value: `x-api-key: &mac=TOPSECRET123`, `x-api-key: ]
  mac=TOPSECRET123`, `x-api-key: ) "" status=200`, and `x-api-key:
  ""&mac=TOPSECRET123` become `x-api-key: ***`, while `x-api-key: ;;` stays
  unchanged and `x-api-key: ;&next=1` becomes `x-api-key: ***&next=1`.

  Disclosed lexical boundaries: after an explicit header separator, an
  ordinary word followed by `, ` and more prose masks as credential
  material; a nonempty generic `name=value` element after comma-OWS is
  treated as a trailing field and preserved (`x-api-key: k1, k2=pad`); and
  whitespace that is not RFC 9110 OWS (a non-breaking space, for example)
  ends the list. Quoted and mixed comma-OWS lists mask atomically:
  `x-api-key: "KEY_ONE", "KEY_TWO"`, `x-api-key: k1, "k2"`,
  `x-api-key: k1, "k2", k3`, `x-api-key: k1, " secret"`, and
  `x-goog-api-key: k1,k1; "k2","k2"` become `x-api-key: ***` /
  `x-goog-api-key: ***`. A preserved `***` or correlation-token first element
  keeps traversing the list (`x-api-key: "***", "KEY_TWO"` becomes
  `x-api-key: "***", ***` and `x-api-key: "***", "***"` stays unchanged),
  and a quoted element with trailing credential material or a glued tail fails
  closed over the rest (`x-api-key: "KEY_ONE"extra` and
  `x-api-key: "KEY_ONE"extra, "KEY_TWO"` become `x-api-key: ***`). In a wrapper-quoted
  header the outer wrapper is respected:
  `curl -H 'x-api-key: "KEY_ONE"' https://x` becomes
  `curl -H 'x-api-key: "***"' https://x`,
  `curl -H 'x-api-key: "KEY_ONE", status=500' https://x` becomes
  `curl -H 'x-api-key: "***", status=500' https://x`, and
  `curl -H 'x-api-key: "KEY_ONE", "KEY_TWO"' https://x` and
  `curl -H 'x-api-key: "KEY_ONE"extra' https://x` become
  `curl -H 'x-api-key: ***' https://x`. Escaped repr-quoted elements mask the
  same way (`r'x-api-key: k1, \"k2\"'` becomes `r'x-api-key: ***'`), while
  a trailing escaped opener stays preserved in bare and raw-string-wrapped
  headers (`x-api-key: k1, \"` and `r'x-api-key: k1, \"'` become
  `x-api-key: ***, \"` and `r'x-api-key: ***, \"'`), and an unterminated
  escaped element keeps its closing wrapper (`r'x-api-key: k1, \"secret'`
  becomes `r'x-api-key: ***'`). Closer-led lists remain a preserved control
  (`x-api-key: k1, (k2), k3` becomes `x-api-key: ***), k3`). A serialized
  multi-value header array (`{"x-api-key": ["a", "b"]}`) is handled per
  element instead of this scalar comma-list grammar; see
  [Serialized multi-value header arrays](#serialized-multi-value-header-arrays).

  The pass runs immediately after `cookie_headers` and before
  `oauth_tokens`, so `Cookie: sid=1; x-api-key=secret` masks its whole
  cookie value and never rescans the masked text. Part of `LOG_RULES_ALL`,
  never the default.
- `cookie_headers` — HTTP `Cookie` and `Set-Cookie` headers (ASCII
  case-insensitive, bounded away from identifier words and `-` so
  `my-cookie:`, `X-Cookie:`, and `accept_cookie:` stay untouched), across
  raw HTTP (`Cookie: sid=abc; theme=dark`,
  `Set-Cookie: sid="abc"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly`),
  JSON/repr quoted (`{"Cookie": "sid=abc"}`, `'Cookie': 'sid=abc'`),
  escaped (`\"Cookie\": \"sid=abc\"`), wrapper-quoted
  (`curl -H 'Cookie: sid="abc"; b=2' https://...`, `Error('Cookie: sid=abc')`),
  and JSON/Python-repr structured log records
  (`{"msg":"request had cookie: sid=abc","level":"INFO"}`) framings. The
  header frame is preserved verbatim and the entire cookie value masks to
  `***` without crossing real `\r`/`\n`. Bare and escaped-quoted frames also
  stop before literal `\r\n`/`\n`/`\r` in flattened dumps so subsequent
  headers survive. In bare frames embedded inside a JSON or Python-repr
  string, the scan consumes
  backslash runs as value content and terminates before an unescaped `"` or
  `'` followed (with optional horizontal spaces/tabs) by `,`, `}`, `]`, or a
  real newline so the enclosing record and sibling fields remain valid. An
  even repr-escaped run before a quote is classified as inner content or a
  real outer closer, so
  `repr({'payload': json.dumps({'msg': 'hdr Cookie: sid="a", b="raw-secret"', 'next': 'safe'})})`
  masks the value and preserves the sibling field, while
  `{"msg":"hdr Cookie: sid=abc\\\\","level":"INFO"}` closes at the
  outer quote. Commas after a quoted cookie value continue the mask across a
  comma-joined quoted cookie list (`Cookie: theme="dark", session=SECRETVALUE`,
  `Cookie: a="1", b="SECRET", c=SECRET2`,
  `Cookie: a="foo', bar", b=SECRET`, and
  `Cookie: prefs="v1", "opaque_cookie_val", session=SECRETVALUE` all become
  `Cookie: ***`), while a quoted-key record boundary keeps its sibling
  (`Cookie: theme="dark", "user": "ada"` becomes
  `Cookie: ***, "user": "ada"`), and a real or literal newline ends the
  mask cleanly (`Cookie: theme="dark"\r\nHost: example.com` becomes
  `Cookie: ***\r\nHost: example.com`). The quoted-cookie contract is
  fail-closed when a suffix cannot be proved a continuation or record
  boundary, so `Cookie: theme="dark", status=500` becomes `Cookie: ***`.
  Unclosed quoted frames, single-backslash escaped bare headers without a
  plain outer closer, and space-separated logfmt fields still fail closed to
  EOL/EOF. To prevent prose false positives (`cookie: chocolate chip`,
  `{"cookie": "enabled"}`) and keep masked output a strict 1-round fixed
  point (`Cookie: ***`), the value must begin with an RFC 6265
  `<cookie-name>=` token (`[A-Za-z0-9_.\-$~+]+=`). A serialized multi-value
  header array (`{"set-cookie": ["session=abc; Path=/"]}`) is handled per
  element instead of this scalar cookie grammar; see
  [Serialized multi-value header arrays](#serialized-multi-value-header-arrays).
  Runs immediately after `auth_headers` so cookie values mask whole before
  `api_key_headers`, `oauth_tokens`, `jwt_tokens`, conninfo, and
  `secret_tokens`.
- `oauth_tokens` — RFC 6749's `access_token` and `refresh_token`, OpenID
  Connect's `id_token`, RFC 6749 §2.3.1's `client_secret`, RFC 7523 §2.2's
  `client_assertion`, and the camelCase JSON spellings of each
  (`accessToken`, `refreshToken`, `idToken`, `clientSecret`,
  `clientAssertion`), case-insensitively, behind a `=` (query or bare) or
  a `:` (bare, JSON, repr, or escaped) — key and delimiter preserved,
  value `***`. The value runs to whitespace, `,`, `;`, `&`, or its
  frame's closing quote. The value scan consumes backslash escapes
  (`\u005a`, `\/`, `\\`) as credential content, so a JSON, repr, or
  escaped value masks whole instead of stopping at its first backslash. Normal quoted
  values consume quote-bearing escapes as content too. In escaped JSON,
  a quote-bearing escape followed by credential content is content; one
  followed by the end or a delimiter ends the mask before its backslash.
  A quote before a structural closer is content when a later escaped quote
  arrives before the next delimiter; otherwise it closes the value, so the
  framing survives. Unquoted values stop before quote-bearing escapes. An
  escaped backslash before a real closing quote still closes there. A
  double-escaped parameter value (`access_token=\\"raw-secret\\"`, the
  repr-of-JSON spelling) masks whole from its opening `\\"` through its closing
  `\\"`, leaving any outer JSON quote intact; nested escaped quotes inside that
  value (`2 mod 8` closer runs and `6 mod 8` inner quote runs) are credential
  bytes and mask with it. An OAuth quoted subframe inside an escaped outer
  JSON string (`3 mod 8` delimiter runs and `7 mod 8` inner escaped quote
  runs) masks only its interior, preserving the subframe delimiter quotes and
  leaving the outer `1 mod 4` closer and sibling fields intact.
- `jwt_tokens` — a bare JWS compact token (`eyJ…​.eyJ…​.…`, three
  base64url segments at word boundaries) becomes `***`. The strict
  segment grammar is what keeps a three-label hostname from matching
  (`a.eyJhbGciOiJIUzI1NiJ9.c.example` is untouched).
- `presigned_url_sigs` — `X-Amz-Signature`, `X-Amz-Security-Token`,
  `X-Goog-Signature`, `signature` and `sig` values, case-insensitively,
  behind a `=` at an anchor (`?`, `&`, `;`, start of text, or any
  non-identifier char); name and `=` preserved, value `***`. The value
  class covers both URL-encoded and raw standard base64 credentials:
  `[0-9A-Za-z_%-+/][0-9A-Za-z_%-+/=]*`, masking raw `+`, `/`, and
  interior or trailing `=` padding whole up to structural delimiters
  (`&`, `#`, quotes, whitespace, other punctuation, and non-ASCII bytes) while
  rejecting a leading `=` so comparisons such as `if sig==1:` and
  `signature==None` stay untouched. A value
  that is exactly one `scrub_secrets` correlation token is preserved whole,
  so `?sig=AKIA~d46f248e6407` is never corrupted to `?sig=***~d46f248e6407`.
- `secret_tokens` — the high-precision secret-token grammars of
  [`tors.SECRET_RULES_DEFAULT`](#torsscrub_secrets) (every
  prefixed/marker vendor rule plus complete PEM blocks — no bare 40-hex
  git SHAs), each span spliced to `***` (this family's mask convention;
  run `scrub_secrets` when the token digests are wanted instead). It runs
  LAST in the chain, after the conninfo pass: its spans ride no other
  rule's anchors and no established rule sees its masks.
- `pem_key_truncated` — the opt-in, fail-closed lane: a PEM private-key
  BEGIN header whose matching END never arrives redacts through end of
  text (`***`), so a cut-off log line cannot leave key bytes behind. It
  joins `secret_tokens` in ONE unified scan when both are selected, and
  is part of `LOG_RULES_ALL`, never the default.

`rules=None` (the default) and `rules="default"` both run
`tors.LOG_RULES_DEFAULT` in canonical
order: `uri_userinfo` (the widest mode `uri_userinfo_full` when that opt-in
lane is selected; `uri_userinfo` and `uri_userinfo_passwordless` fused into
one stage when both are selected) → `pg_detail_lines` → the protocol rules
with the auth-header family resolved as one stage: `auth_headers_strict`
subsumes `auth_headers_extended` and pairs with `auth_headers`' legacy
complement outside strict-owned header frames, while `bare_bearer` and
`bare_bearer_strict` stay independent overlap-union lanes when selected →
`cookie_headers` → `api_key_headers` → `oauth_tokens` → `jwt_tokens` →
`presigned_url_sigs` →
the conninfo credential pass → the unified secret pass, each
rule a whole pass over the current text before the next begins (`uri_userinfo`
runs before `pg_detail_lines` with an unconditional fail-closed boundary for
authority-inline escaped `DETAIL:` markers recognizing the same
`(?:\\r)?\\n[ \t|+]*DETAIL:` prefix as `pg_detail_lines`, so neither an
authority-inline password nor a `DETAIL:` payload survives when both appear on
one line:
`scrub("pg://u:p\\nDETAIL:x@h')")`,
`scrub("pg://u:hunter2\\n    +   | DETAIL:x@h')")`,
`scrub("pg://u:hunter2\\nDETAIL:no-at')")`, and
`scrub("pg://u:pw@h\\nDETAIL:  Key (email)=(a@b)')")` all return
`"pg://u:***')"`; as a deliberate fail-closed trade-off, a pathless
`host:port` or `@host` glued directly to an escaped `DETAIL:` marker
over-redacts to `***` —
`scrub("https://example.com:8080\\nDETAIL:connection refused')")` returns
`"https://example.com:***')"`. Authority hard terminators (`/`, `?`, `#`,
whitespace, and the unencoded framing characters) and pre-colon log
delimiters (`&`, `;`, `,`, `'`, `(`, `)`) end the authority scan before any
later escaped `DETAIL:` marker is reached,
so masking before a terminator still requires a genuine `@` before that
terminator (preserving host and port):
`scrub("pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')")` returns
`"pg://u:***@db:5432/app')"`,
`scrub("pg://u:pw@db?x=1\\nDETAIL:x@h')")` returns `"pg://u:***@db?x=1')"`,
`scrub("pg://u:pw@db#f\\nDETAIL:x@h')")` returns `"pg://u:***@db#f')"`, and
`scrub("pg://u:pw@h \\nDETAIL:x@h')")` returns `"pg://u:***@h ')"`. Without
an `@` before a hard terminator or pre-colon log delimiter, the authority
ends there and is not masked by the authority-inline boundary:
`scrub("https://example.com:8080/api\\nDETAIL:connection refused')")` returns
`"https://example.com:8080/api')"`,
`scrub("pg://u:pw/app\\nDETAIL:x@h')")` returns `"pg://u:pw/app')"`,
`scrub("pg://u:pw?x=1\\nDETAIL:x@h')")` returns `"pg://u:pw?x=1')"`,
`scrub("pg://u:pw#f\\nDETAIL:x@h')")` returns `"pg://u:pw#f')"`,
`scrub("pg://u:s3cret \\nDETAIL:x@h')")` returns `"pg://u:s3cret ')"`, and
`scrub("pg://u&x:hunter2\\nDETAIL:y@h")` returns `"pg://u&x:hunter2"`.
Post-colon log delimiters stay inside the password scan and do not preempt
the escaped `DETAIL:` boundary: `scrub("pg://u:hunter2&x\\nDETAIL:y@h")`
returns `"pg://u:***"`.
Because `LOG_RULES_DEFAULT` includes `auth_headers`, `cookie_headers`,
`oauth_tokens`, and `secret_tokens`, the default chain preserves those lanes'
valid anchors under non-strict auth scans:
`Authorization: Bearer Cookie: sid=secret123` becomes
`Authorization: Bearer Cookie: ***` and
`Authorization: Bearer access_token : secret123` becomes
`Authorization: Bearer access_token : ***`. `api_key_headers` is opt-in, so
`Authorization: Bearer x-api-key:secret123`,
`Authorization: Bearer x-api-key=secret123`, and
`Authorization: Bearer Authorization=opaque_tok` stay
`Authorization: Bearer ***` under the default preset.
And `auth_headers` runs before `jwt_tokens` so
`Authorization: Bearer eyJ…` keeps its frame — rule interaction is
why the order is a contract, not a caller choice). The conninfo pass
answers to FOUR names (`uri_query_creds` the `[?&]` anchor over the
shared six, `uri_query_creds_extended` the same anchor over the extended
set, `uri_query_creds_bare` that extended set with byte 0 admitted as an
anchor, `libpq_conninfo_creds` the libpq/env keyword lookbehind over the shared
six); any selection of them — including the default chain — runs the
combined pass ONCE, each `=` matched against the widest key set its
anchor selects, never two sequential substitutions. `tors.LOG_RULES_ALL`
and its string spelling `rules="all"` add the nine opt-in lanes:
`pem_key_truncated`, `uri_userinfo_full`, `bare_bearer`,
`bare_bearer_strict`, `uri_query_creds_bare`, `auth_headers_extended`,
`auth_headers_strict`, `api_key_headers`, and
`uri_userinfo_passwordless`; `rules=[]` applies no rules (the original
object for
surrogate-free input).

> [!NOTE]
> A digit-leading scheme defeats the
> userinfo anchor everywhere in the family — `scrub_log_text`,
> `scrub_log_text(text, ["uri_userinfo"])`, and `scrub_pii` all leave
> `1postgres://user:pass@host` whole (the shared scheme anchor is
> `\b[a-zA-Z]`, so `1postgres` is not a scheme to it; verified against
> all three spellings). This is the grammar's pinned shape, not a defect;
> there is currently no tors surface that redacts a digit-prefixed scheme
> URI — a caller seeing that shape needs its own pre-pass.

`rules=[]` is the identity; duplicates
dedupe and caller order is irrelevant; an unknown name raises `ValueError`
naming the accepted set, and an unknown string preset raises `ValueError`
naming the two presets (`"default"`, `"all"`). A pass never rescans its own
output; the whole
chain, however, repeats over its own output until the value stops changing.

`tors.scrub_log_text(s, rules) is s` exactly when `s` is surrogate-free and no
rule fires in any round — including the `***` fixed points, where a rule fires
and splices to an equal value:
those return a fresh, equal string. `?api_key=***` is the documented boundary
case: when `api_key_headers` is active, standalone or composed or under
`LOG_RULES_ALL`, that lane owns `[?&]api_key=` and no rule fires, so the
original object comes back (`out is s`) with zero `CompiledRedactor` spans;
`LOG_RULES_DEFAULT`, standalone `uri_query_creds_extended`, and standalone
`uri_query_creds_bare` retain the owned one-span behavior on `?api_key=***`
(the shared-six `uri_query_creds` selection does not match `api_key`), and
other fixed points such as `?password=***` keep theirs under
`LOG_RULES_ALL`. The URI-query boundary walk and the narrow
whitespace-flanked `:: <HTTP status 100..=599>` diagnostic walk are
forward-only linear scans with bounded stack state; active-owner
`[?&]api_key=` conninfo delegation is a single monotonic cursor advance.
Clean no-edit fixed points allocate nothing on a rule-free `Cow::Borrowed`
path: standalone `auth_headers_strict`, `api_key_headers`, clean
`[?&]api_key=***`, these boundary/status walks, active-owner `[?&]api_key=`
cursor advances, and unbracketed conninfo scans. Companion strict+legacy scans
keep their strict frames inline through eight frames and spill linearly above
that, while plain bracketed conninfo lines allocate linearly through the
line-scoped bracket index (including equal-splice fixed points such as
`{"url":"https://x?password=***"}`), and multi-opener/nested conninfo lines
additionally retain bounded line container views for escape arities `0..=8`
(at most 9 `O(N)` builds per line, keeping total work and memory `O(N)`, and
failing closed above arity 8) with `O(log K)` active-container lookups and
line-scoped sibling-sequence memoization. Trailing text
preserved after a
bare scheme-collapsed correlation token is a lexical boundary, not a
certification that the trailing content is benign.

A lone surrogate in `text` is neutralized 1:1 to `U+FFFD` at the argument
boundary, so the scrub is total: the rules still run over the replacement as
the printable character it is, and the output is always valid UTF-8 (see
[Lone surrogates](#lone-surrogates)). `rules=` entries stay strict.

One call returns the stable, fully redacted value: the chain's rounds can arm
one another (a password-param replacement can delete a `/` that was capping
a userinfo password run), so the call repeats the whole chain until a round
leaves the value unchanged. The bounded iteration is internal to the same
single detached transform — no binding-side loop, no caller-side loop. The corner
`x://u:p&pwd=a/b&x@h` comes back as `x://u:***@h` on the first
call, and scrubbing that result again returns it unchanged. The round count
is capped (32 whole chains); a value still changing at the cap fails closed
to `"***"` rather than returning an unstable, partly redacted string.
Callers never reapply the scrub. Cost is linear in input size for a fixed
round count on non-memo paths (O(N log N) where the per-lane anchor-handoff
memo populates its `BTreeMap`s, conninfo's line-scoped sibling-sequence memo
populates its `BTreeMap`, inline memo span/range/map storage spills to sorted
storage, or deferred `api_key` owner/fallback suppression
partitions its candidates, and conninfo's bounded line container views cover
at most arities `0..=8` in `O(N)` work/memory plus `O(log K)` active lookup):
a clean input keeps the one-round zero-copy path, while a firing input can
cost several complete chains. Punctuation, container-bracket, and empty-quote
handling in the strict lanes is linear in the input outside the certified-tail
memo sorted-spill lookup factor, the cookie wrapper line index sorted-spill
lookup factor (`WrapperLineIndex` spills `plain_spans` to a sorted `Vec` and
`encoded` to a `BTreeMap`, with logarithmic lookups past inline capacity), and
the four-key strict-tail bank fallback,
with container-frame work on an active line built lazily
when an initial frame-punctuation run meets a bracket closer and bounded by the
furthest queried offset on that line; cold multi-anchor handoff chains remain O(N log N), deferred `api_key`
owner/fallback suppression adds its sort/partition factor, conninfo's
line-scoped sibling-sequence memo adds its `BTreeMap` log factor, and
conninfo's line container views add at most 9 `O(N)` builds plus `O(log K)`
active lookup (arity above 8 fails closed).

```python
tors.scrub_log_text(
    "JobError: duplicate key\n"
    "DETAIL:  Key (idempotency_key)=(customer-4417-a3f2) already exists.\n"
    "HINT: unchanged"
)
# "JobError: duplicate key\n\nHINT: unchanged"  (blank line left behind)
tors.scrub_log_text(
    "connect dsn=postgresql://worker:S3cr3t-x9@db.internal:5432/prod?password=fallback"
)
# "connect dsn=postgresql://worker:***@db.internal:5432/prod?password=***"
tors.scrub_log_text("JobError('duplicate key\\nDETAIL:  Key (idempotency_key)=(customer-4417) exists.')")
# "JobError('duplicate key')"  (closing quote preserved)
tors.scrub_log_text(
    "connect dsn=postgresql://worker:S3cr3t-x9@db.internal:5432/prod",
    ["uri_userinfo"],
)
# "connect dsn=postgresql://worker:***@db.internal:5432/prod"  (one rule alone)
tors.scrub_log_text(
    "GET https://api.internal/v1?sv=2020&sig=sha%3Dabc&api_key=kk123&sas_token=tok&x=1"
)
# "GET https://api.internal/v1?sv=2020&sig=***&api_key=***&sas_token=***&x=1"
# (the extended key set: the full chain runs it by default)
tors.scrub_log_text(
    "GET https://api.internal/v1?sig=sha%3Dabc&api_key=kk123",
    ["uri_query_creds"],
)
# "GET https://api.internal/v1?sig=sha%3Dabc&api_key=kk123"  (the base rule
# answers only the shared six; the extended names ride with
# "uri_query_creds_extended")
tors.scrub_log_text("Cookie: sid=abc; theme=dark")
# "Cookie: ***"
tors.scrub_log_text("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
# "AWS_SECRET_ACCESS_KEY=***"
tors.scrub_log_text("x://u:p&pwd=a/b&x@h")
# "x://u:***@h"  (one call: the internal rounds claim the password too)
tors.scrub_log_text(
    "connect postgres://worker@db.internal:5432/prod",
    ["uri_userinfo_full"],
)
# "connect postgres://***@db.internal:5432/prod"  (the opt-in widest mode)
tors.scrub_log_text("retry with Bearer status-secret", ["bare_bearer"])
# "retry with Bearer ***"  (the opt-in bare-token lane)
tors.scrub_log_text("upstream said Bearer abc123secret: token expired", ["bare_bearer"])
# "upstream said Bearer ***: token expired"  (a phrase-closing colon ends the
# token; a reserved `key:` anchor such as `access_token:` keeps its name)
tors.scrub_log_text("retry with Bearer abc123secret!", ["bare_bearer"])
# "retry with Bearer ***!"  (prose punctuation terminates the credential)
tors.scrub_log_text("Bearer abc123secret:expired", ["bare_bearer"])
# "Bearer abc123secret:expired"  (a colon followed by token material is value
# content: a disclosed residual)
tors.scrub_log_text("Bearer 1234567890", ["bare_bearer_strict"])
# "Bearer ***"  (the opt-in strict bare-token lane)
tors.scrub_log_text("Authorization: opaque_tok", ["auth_headers_strict"])
# "Authorization: ***"  (an unknown scheme fails closed)
tors.scrub_log_text("x-api-key: sk-live-1", ["api_key_headers"])
# "x-api-key: ***"  (the opt-in API-key header lane)
tors.scrub_log_text("GET https://x/v1?api_key=tok_secret rejected", ["api_key_headers"])
# "GET https://x/v1?api_key=*** rejected"  (URI-query parameter boundary)
tors.scrub_log_text(
    '{"url":"https://x?api_key=abc;password=secret", "status": 401}', "all"
)
# '{"url":"https://x?api_key=***", "status": 401}'  (valid JSON; api_key_headers owns the value)
tors.scrub_log_text("Authorization: Bearer super_secret_token_987654321 :: 401", "all")
# "Authorization: Bearer *** :: 401"  (narrow HTTP status diagnostic preserved)
tors.scrub_log_text("Authorization: Bearer~2cfeea2142b1 :: 401", ["auth_headers_strict"])
# "Authorization: Bearer~2cfeea2142b1 :: 401"  (correlation token stays verbatim)
tors.scrub_log_text("Bearer status-secret", "all")
# "Bearer ***"  (the string preset spelling of tors.LOG_RULES_ALL)
tors.scrub_log_text('Bearer access_token="my-real-oauth-secret-value"', "all")
# 'Bearer access_token="***"'  (the KV anchor survives: the token lane never
# overwrites a reserved key, so the default chain still masks its value)
tors.scrub_log_text(
    'WWW-Authenticate: Bearer realm="admin", error="invalid_token"',
    ["bare_bearer"],
)
# 'WWW-Authenticate: Bearer realm="admin", error="invalid_token"'  (a quoted
# challenge parameter is not a bare credential value)
tors.scrub_log_text(r'\"Bearer dG9rZW4=\"', ["bare_bearer"])
# '\\"Bearer ***\\"'  (a singly escaped repr frame masks its token)
tors.scrub_log_text("Authorization: Bearer x-api-key: secret123", "all")
# "Authorization: Bearer x-api-key: ***"  (auth_headers_strict subsumes the
# extended lane and api_key_headers masks the preserved anchor's credential)
tors.scrub_log_text("Authorization: Bearer Cookie: sid=secret123")
# "Authorization: Bearer Cookie: ***"  (LOG_RULES_DEFAULT closes the Cookie leak)
tors.scrub_log_text("Authorization: Bearer ***Cookie: sid=secret123")
# "Authorization: Bearer ***Cookie: ***"  (one-round fixed point: exact *** prefix)
tors.scrub_log_text("Authorization: Bearer Cookie:sid=secret123", ["auth_headers"])
# "Authorization: Bearer ***"  (standalone auth_headers non-regression)
tors.scrub_log_text(
    "Authorization: Bearer Cookie:sid=secret123",
    ["auth_headers", "cookie_headers"],
)
# "Authorization: Bearer Cookie:***"  (active owner preserves the anchor)
tors.scrub_log_text(
    "Authorization: Bearer tok/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----"
)
# "Authorization: Bearer ***"  (auth delegates the mid-value PEM block to
# secret_tokens, which masks it)
tors.scrub_log_text("(Authorization: Bearer abcdef123456)", "all")
# "(Authorization: Bearer ***)"  (outer structural closer preserved)
tors.scrub_log_text("bearer foo-bearer ab1234", "all")
# "bearer *** ***"  (independent bare_bearer and bare_bearer_strict lanes)
```

### Serialized multi-value header arrays

A quoted header key followed by `:` and `[` is parsed as a serialized
multi-value header array and masked in place per string element, preserving
valid JSON and Python `repr` syntax. The path covers all eleven HTTP
credential header names across the five header lanes above with colon-only
quoted keys (`:` followed by `[`):

- `cookie_headers` (`set-cookie`, `cookie`): a string element holding a valid
  RFC 6265 `<cookie-name>=` pair masks whole, a non-cookie prose element is
  re-scanned so embedded headers still mask, and a prose array such as
  `{"cookie": ["analytics", "functional"]}` stays unchanged.
- `api_key_headers` (all six spellings): each non-preserved string element
  masks whole.
- `auth_headers` (also the default preset's basic auth lane; `authorization`,
  `proxy-authorization`, `proxy_authorization`): a known-scheme credential
  resolves at its single-credential boundary, an eligible non-ambiguous
  unknown-scheme element
  masks its credential in place (`SSWS tok123` -> `SSWS ***`, listed credential
  lists atomically), an ambiguous opaque-shaped element fails closed whole
  (`["AbcdefGhijKlmnop status=200"]` -> `["***"]`), and a prose element is
  re-scanned so an embedded header masks.
- `auth_headers_extended`: a known-scheme or opaque credential element masks
  its credential (`{"authorization": ["DPoP t1", "prose"]}` becomes
  `{"authorization": ["DPoP ***", "prose"]}`), an eligible non-ambiguous
  unknown-scheme element masks its credential in place (`SSWS tok123` ->
  `SSWS ***`, listed credential lists atomically), an ambiguous opaque-shaped
  element fails closed whole (`["AbcdefGhijKlmnop status=200"]` -> `["***"]`),
  and nonmatching prose elements are re-scanned for embedded headers.
- `auth_headers_strict`: a known scheme keeps its prefix and any element no
  scheme vouches for masks whole.

Compact JSON, pretty JSON (LF or CRLF), Python `repr` (single or double
quotes), JSON-in-JSON depth 1, `repr(json.dumps(...))`, mixed
`json.dumps(repr(json.dumps(...)))`, and depth-2
`repr({"payload": json.dumps(..., indent=2)})` all round-trip. Non-string
JSON/Python scalars (`null`, `true`, `false`, `None`, `True`, `False`,
numbers) stay verbatim, and malformed recovery keeps the record shape:
`{"x-api-key": ["A", "B"` becomes `{"x-api-key": ["***", "***"`,
`{"x-api-key": ["A", "user": "ada"}` becomes
`{"x-api-key": ["***", "user": "ada"}`, and
`{"x-api-key": ["A",}` becomes `{"x-api-key": ["***",}`. Strings inside
nested objects/arrays mask per string in `api_key_headers`, `auth_headers`,
`auth_headers_extended`, and `auth_headers_strict`; `cookie_headers` treats a
non-cookie nested string as prose and re-scans it for embedded headers, so
`{"cookie": [{"a": "SECRET"}]}` stays unchanged. Empty
strings, whitespace-only strings, exact `"***"`, `scrub_secrets`
correlation tokens, valid PEM private-key headers, and JSON/Python scalars
stay unchanged; other unquoted bare tokens fail closed to `***`. Unedited
inputs return the original object, including `{"x-api-key": []}`,
`{"x-api-key": ["***", ""]}`, and `{"authorization": ["Bearer ***"]}`.

On `log:*` builtin lanes, `allow_exact` and `allow_prefixes` judge each
emitted candidate span rather than each array element, and every emitted mask
span is a separate edit. Non-strict `auth_headers` and `auth_headers_extended`
emit a credential-only span after the scheme prefix for a known-scheme or
unambiguous unknown-scheme candidate and stay atomic (so
`allow_exact=["tok123"]` preserves `Authorization: CustomScheme tok123` while
`allow_exact=["CustomScheme tok123"]` does not), while an ambiguous
opaque-shaped unknown-scheme candidate emits one atomic whole-value span from
the scheme word through the credential (for `Authorization: AbcdefGhijKlmnop
token=SECRET` only the whole value `AbcdefGhijKlmnop token=SECRET` is the
allowlist subject; non-strict list spans are not split into prefix-exempt
elements, and for a single non-strict lane an exempt element is preserved while
any remaining non-exempt credential still masks; in a fused preset such as
`log:all`, a strict whole-element exemption may still be masked by a non-strict
companion credential-only span). `auth_headers_strict` emits a
credential-only span for a known scheme but one whole-value span for an
unknown-scheme element (so
`allow_exact=["tok123"]` does not preserve `Authorization: CustomScheme
tok123` there while `allow_exact=["CustomScheme tok123"]` does), and a
whole-element lane's span covers the element content. A prose element or
bare-led comma list can emit more than one span. A custom literal, template, or
`token` `replace` applies per emitted span, so a `token` replacement digests
each matched credential independently, and `max_spans` charges one edit per
emitted span, so `max_spans=1` refuses a two-element array such as
`{"x-api-key": ["a", "b"]}` with `span_limit_exceeded`. `scrub_report` and
`find_spans` report those spans; `contains` and `matched_labels` classify the
same candidates. On the Node/Bun surface every offset is a UTF-16 code unit, so
`text.slice(span.start, span.end)` recovers the exact masked span (the whole
element content for whole-element lanes, the credential for known-scheme auth
lanes and unambiguous unknown-scheme non-strict candidates, the whole value for
ambiguous or strict unknown-scheme candidates) even after an astral prefix.

```python
tors.scrub_log_text(
    '{"x-api-key": ["TOPSECRET1231", "TOPSECRET1232"], "user": "ada"}',
    ["api_key_headers"],
)
# '{"x-api-key": ["***", "***"], "user": "ada"}'
tors.scrub_log_text(
    '{"set-cookie": ["session=TOPSECRET123; Path=/"], "user": "ada"}',
    ["cookie_headers"],
)
# '{"set-cookie": ["***"], "user": "ada"}'
tors.scrub_log_text(
    '{"authorization": ["Bearer A", "Bearer B"], "user": "ada"}',
)
# '{"authorization": ["Bearer ***", "Bearer ***"], "user": "ada"}'
tors.scrub_log_text(
    '{"cookie": ["analytics", "session=SECRET"], "user": "ada"}',
    ["cookie_headers"],
)
# '{"cookie": ["analytics", "***"], "user": "ada"}'
```

Explicit out-of-scope deferrals (not supported by this per-element path, and
never claimed as fixed):

1. `oauth_tokens` arrays (`{"access_token": ["t1", "t2"]}`).
2. Go `fmt.Printf` unquoted bracket syntax (`map[Set-Cookie:[...]]`) and bare
   unquoted `[` values (`x-api-key: [k1]`).
3. Python tuple serialization (`{'x-api-key': ('k1', 'k2')}`).
4. Closer-led comma lists (`x-api-key: k1, (k2), k3`).
5. The pre-existing scalar Basic `auth_headers` no-op span on
   `Authorization: Bearer ***` (including nested scalar headers reached via
   prose reentry).
6. Arbitrary self-matching custom-replacement idempotence and caller
   replacement JSON-escaping (the engine masks with a destination-safe
   built-in and does not JSON-escape arbitrary caller replacement text).

**Async**: `await tors.aio.scrub_log_text(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.scrub_secrets`

```python
def scrub_secrets(
    text: str,
    rules: Literal["default", "all"]
    | Sequence[
        Literal[
            "aws_access_key",
            "slack_token",
            "stripe_key",
            "github_token",
            "pem_key",
            "github_pat",
            "github_legacy_token",
            "pem_key_truncated",
            "airtable_token",
            "sendgrid_key",
            "webhook_secret",
            "huggingface_token",
            "groq_key",
            "npm_token",
            "pypi_token",
            "openai_key",
            "anthropic_key",
            "google_api_key",
            "xai_key",
            "gcp_oauth_token",
            "azure_account_key",
            "gitlab_token",
            "modal_token",
            "fireworks_key",
            "minted_token",
            "jwt_token",
        ]
    ]
    | None = None,
    *,
    salt: str | None = None,
    max_input_chars: int | None = None,
    on_limit_exceeded: LimitExceededAction = "throw",
    overflow_replacement: str | None = None,
) -> str: ...
```

Replace secret-token material — the credential shapes operators hit in
logs, including the major-service shapes shared with `scrub_pii`'s
evidence-backed keys rule — with correlation tokens, in one
GIL-released pass. Each span
becomes `<head>~<digest>`: the head is the match's own non-secret prefix
verbatim (`AKIA`, `xoxb`, `sk_live_`, `ghp_` — the half that tells the
operator WHICH credential to rotate), or a constant when the grammar has
none (`github` for the legacy hex class, `PEM` for the block span), and
`<digest>` is the first 12 hex chars of `sha256(salt + match)` over the
full match. `salt=None` resolves to tors's documented default
`"tors/scrub_secrets/v1"` tag — a third domain-separation tag, so a
secret digest never aliases a `scrub_pii` digest at the default
settings; a KNOWN salt still leaves candidate-list confirmation
possible: the tokens are redaction, not pseudonymization crypto.

```python
# The full shape is assembled at runtime: push protection scans the
# pushed blobs for the contiguous token; the example's key is Amazon's
# own documented spelling (IAM's "Manage access keys" page).
key = "AKIA" + "IOSFODNN7EXAMPLE"
tors.scrub_secrets(f"deploy used {key} and nothing else")
# "deploy used AKIA~d46f248e6407 and nothing else"

token = "xox" + "b-123456789012-1234567890123-abcdefghijklmnop"
tors.scrub_secrets(f"bot token {token} in the log")
# "bot token xoxb~10708077e3b8 in the log"
```

The core grammars below plus the major-service grammars whose canonical
spelling the keys rule shares (one source: `scrub_secrets` and
`scrub_pii` can never drift apart). Every grammar is a hand-rolled
single-pass scanner with anchored boundaries, the same architecture as
`scrub_pii`: a prefix (or hex-run head) glued to a preceding word char
`[A-Za-z0-9_]` is mid-token and never fires (`XAKIA…`, `my_AKIA…`),
unless that char ends a complete escape sequence (`%XX`, `\uXXXX`, …) or
an ANSI CSI sequence (formatting material, not a word), or the position
opens a PEM BEGIN head (a head is never a word's fragment). A literal
ASCII `-` directly before the head is accepted by unambiguous vendor
prefixes (AWS `AKIA`/`ASIA`, `hf_`, `gsk_`, `ghp_`/`gho_`/`ghu_`/`ghs_`/
`ghr_`, `github_pat_`, Stripe `sk_live_`/`sk_test_`/`pk_live_`/
`pk_test_`/`rk_live_`/`rk_test_`, `npm_`, `whsec_`/`whsk_`, `pypi-AgE`,
`AIza`, `SG.`, Airtable `pat`, `ya29.`, `AccountKey=`, GitLab prefixes
and `_gitlab_session=`, `sk-proj-`, `sk-svcacct-`, `sk-ant-`, `fw_`,
`azxdev_`, and Slack `xox[abprso]-`), so hyphen-joined credentials
(`-AKIA…`, `build-hf_…`) redact cleanly with the span starting after the
hyphen. Short 1–3 lowercase hyphenated heads (`sk-`, `xai-`, `ak-`,
`wk-`, `fw-`, `cn-`, `wd-`, `w-`, `wa-`), `Bearer` JWTs, and bare 40-hex
legacy tokens still require a non-hyphen clean boundary so kebab-case
identifiers and `-<commit-sha>` runs stay untouched. The prefixed
grammars consume their tails
MAXIMALLY at the pinned minimum width: a SHORTER run is the near-miss
refusal (a longer word's fragment, never a match), and a LONGER run is
ONE LONG key — the keys rule's own doctrine, over-redaction in the safe
direction, and what keeps the pass strictly idempotent (a width-cut
residue glued behind the token's own 12-hex digest composes the
prefixless legacy class's 40-hex shape — fuzz-proven). The prefixless
legacy hex class keeps the full exact-width refusal (no prefix to
anchor a minimum on; a 41-plus hex run is a longer word — a SHA-256, an
identifier).

- `aws_access_key` — `AKIA`/`ASIA` + at least 16 chars of `[0-9A-Z]`,
  the tail consumed maximally (a key glued to further tail-class
  material is one long key); a shorter run is the near-miss refusal.
  The prefixes are the
  access-key-ID heads AWS's own docs spell
  (the `AKIA` + `IOSFODNN7EXAMPLE` example, IAM's "Manage access keys"
  page); the tail
  alphabet is uppercase letters and digits — Amazon's example carries
  both `I` and `O`, so there is no I/O exclusion to implement. The
  class redacts a superset of detect-secrets' AWS detector (whose
  pattern `(?:A3T[A-Z0-9]|ABIA|ACCA|AKIA|ASIA)[0-9A-Z]{16}` has no
  trailing boundary) and of trufflehog's exact-width spelling
  (`\b(?:AKIA|ABIA|ACCA)[A-Z0-9]{16}\b`); tors pins the two
  live/temporary credential prefixes. AWS documents no checksum for
  access key IDs, so none is validated and none is claimed. False
  positives: `[0-9A-Z]` strings at least 20 chars with an `AKIA`/`ASIA`
  head at a clean or hyphen boundary — rare outside real key material.
- `slack_token` — case-insensitive `xox[abprso]-` + one or more
  digit-run/dash sections + a final alphanumeric run: detect-secrets'
  Slack detector (`xox(?:a|b|p|o|s|r)-(?:\d+-)+[a-z0-9]+` under
  IGNORECASE), pinned verbatim, including the head's Unicode simple case
  folds. The digit and final-run classes are ASCII only: Python's `\d`
  under the cited pattern would also match
  Unicode digits (`xoxb-١٢٣-…`), which the scanner refuses — a
  documented scanner/oracle divergence. Slack's docs pin the prefixes it
  documents today (`xoxb-` bot, `xoxp-` user) and the dash-separated
  section structure whose final section is the secret (32 chars now, 6
  or 10 before August 2016); trufflehog's stricter two-numeric-sections
  spelling is a subset, and the looser cited grammar is the one pinned
  (a redactor's misses are the dangerous direction). Slack's `xapp-`
  app-level prefix is a different head and stays out. False positives:
  non-Slack strings shaped `xox?-digits-digits-alnum`, rare outside
  token-shaped fixtures.
- `stripe_key` — `(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{24,}`, the
  tail consumed maximally. Stripe's docs pin the six prefixes
  (`pk_live_`/`rk_live_`/`sk_live_` and the `_test_` spellings) and no
  length; trufflehog's detector (`[rs]k_live_[a-zA-Z0-9]{20,247}`)
  brackets the documented example key spelling (`sk_live_` + 24), and
  24+ keeps newer longer keys matching. No checksum is documented by
  Stripe; none is validated or claimed. `pk_` keys are not secrets by
  Stripe's own table and scrub anyway (over-redaction, safe direction);
  the organization prefix `sk_org_` (no live/test half in Stripe's
  docs) stays a documented exclusion. The REPORT says which environment
  a key belongs to (`stripe_live`/`stripe_test`).
- `github_token` — `(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}` — at
  least 36, the tail consumed maximally (the aws grammar's own posture;
  a shorter run is the near-miss refusal). GitHub's token-format post
  pins the five prefixes, the `_` separator, and the base62 body (30
  random chars plus a 6-char checksum tail). GitHub DEFINES that
  checksum (a 32-bit CRC32 base62-encoded) but does not publish its
  exact construction, so tors validates no checksum and claims none:
  recall-biased by design. The prefixed lane ONLY: the pre-2021 legacy
  class — a maximal hex run of exactly 40 chars at a word boundary,
  which GitHub's post describes as "hex-encoded 40 character strings
  that are indistinguishable from other encoded data like SHA hashes" —
  is the separate opt-in `github_legacy_token` rule, because it is the
  maximally recall-biased rule in this family (EVERY clean 40-char hex
  run matches, SHA-1 digests and git commit ids included).
- `github_pat` — `github_pat_[A-Za-z0-9_-]{22,}`, the fine-grained PAT
  head. An OBSERVED/CONSUMER grammar: GitHub publishes the prefix and
  no fixed length, so the 22+ floor is a deliberate recall broadening on
  the shared key charset (the documented class is `[A-Za-z0-9_]`).
- `github_legacy_token` — the bare 40-hex class alone (opt-in: it is
  part of `"all"` / `SECRET_RULES_ALL`, never the default).
- `airtable_token` — `pat` + 14 alphanumerics + `.` + 64+ hex chars
  (Airtable's 17-character ID, a period, then the secret; the `64+`
  tail is the maximal-tail broadening of the documented width).
- `sendgrid_key` — `SG.` + 22 + `.` + 43+ (SendGrid's fixed
  69-character key; `43+` maximal tail).
- `webhook_secret` — `whsec_[A-Za-z0-9+/=_-]{24,}` and
  `whsk_[A-Za-z0-9+/=]{24,}`: Standard Webhooks' v1/v2a secrets AND
  Stripe's `whsec_` (which is not always padded base64), caught without
  false misses by a deliberately loosened `whsec_` tail.
- `huggingface_token` — `hf_[A-Za-z0-9]{20,}` (OBSERVED/CONSUMER; the
  alnum-only tail keeps identifiers like `hf_model_name` out).
- `groq_key` — `gsk_[A-Za-z0-9]{20,}` (OBSERVED/CONSUMER; alnum-only so
  `gsk_api_key_value` never matches).
- `npm_token` — `npm_[A-Za-z0-9]{36,}` (OBSERVED/CONSUMER, maximal
  tail).
- `pypi_token` — `pypi-AgE[A-Za-z0-9_-]{50,}` (OBSERVED/CONSUMER over
  the PyPI macaroon shape; the shared head catches both `pypi.org` and
  `test.pypi.org`).
- `openai_key` — `sk-`/`sk-proj-`/`sk-svcacct-` + `[A-Za-z0-9_-]{20,}`.
- `anthropic_key` — `sk-ant-` + `[A-Za-z0-9_-]{20,}`.
- `google_api_key` — `AIza` + `[A-Za-z0-9_-]{35,}`.
- `xai_key` — `xai-` + `[A-Za-z0-9_-]{20,}`.
- `gcp_oauth_token` — `ya29.` + `[A-Za-z0-9_-]{20,}`.
- `azure_account_key` — `AccountKey=` + `[A-Za-z0-9+/=]{40,}`.
- `gitlab_token` — GitLab prefixed tokens (`glpat-`, `glagent-`, …) +
  `[A-Za-z0-9_-]{20,}` and `_gitlab_session=` + `[A-Za-z0-9+/=]{40,}`.
- `modal_token` — `ak-`/`wk-` + `[A-Za-z0-9_-]{20,}`.
- `fireworks_key` — `fw-`/`fw_` + `[A-Za-z0-9_-]{20,}`.
- `minted_token` — `azxdev_`/`wd-`/`w-`/`wa-`/`cn-` vendor token grammars
  (`w-` `32..=42` and `wa-` `32+` urlsafe-guarded; legacy `w-` `43+`
  unconditional).
- `jwt_token` — marker-scoped case-insensitive `Bearer` + ASCII
  whitespace (`[ \t\r\n]+`) + `eyJ` three-segment JWT.
- `pem_key_truncated` — the fused superset lane of `pem_key`: a
  complete block keeps its normal span, an unterminated
  `-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----` redacts through end of text
  (a truncated key dump never leaves raw key bytes behind). Selecting
  both PEM names runs ONE fused scan.
- `pem_key` — the `-----BEGIN [words] PRIVATE KEY-----` …
  `-----END [same words] PRIVATE KEY-----` block span (RFC 7468's
  framing), the WHOLE block the redacted span. Both markers required,
  the label's words equal, the PGP ` PRIVATE KEY BLOCK-----` close
  accepted the same way with at least one label word — the keys rule's
  own marker machinery, reused rather than reimplemented. ZERO algorithm
  words is RFC 7468 §4's
  PKCS#8 `PRIVATE KEY` label, so the bare block redacts too. An
  unterminated BEGIN is a documented non-match here (the
  `pem_key_truncated` lane is its opt-in superset). The false-positive
  rate is negligible: the grammar is self-validating.

### The rule presets

```python
tors.SECRET_RULES_DEFAULT: tuple[str, ...]
# the high-precision lane: aws_access_key, slack_token, stripe_key,
# github_token, pem_key, github_pat, airtable_token, sendgrid_key,
# webhook_secret, huggingface_token, groq_key, npm_token, pypi_token,
# openai_key, anthropic_key, google_api_key, xai_key, gcp_oauth_token,
# azure_account_key, gitlab_token, modal_token, fireworks_key,
# minted_token, jwt_token
# (NO bare 40-hex, NO truncated PEM)
tors.SECRET_RULES_ALL: tuple[str, ...]
# every grammar: the default plus github_legacy_token and
# pem_key_truncated
```

`rules=None` and `"default"` BOTH select `SECRET_RULES_DEFAULT`, the
high-precision lane that avoids git-SHA false positives; `"all"` adds
the two opt-in lanes (`github_legacy_token`, `pem_key_truncated`). A
sequence of names selects exactly those (duplicates deduped,
order irrelevant), and passing one of the exported tuples back as
`rules=` selects the same set. `rules=[]` is the identity; an unknown
name is a `ValueError` naming the accepted set, and an unknown preset
name is a `ValueError` naming the presets (`"default"`/`"all"`; the
`"legacy"` preset and the `github_prefixed` alias are gone from the
sub-1.0 surface).

`tors.scrub_secrets(s, rules) is s` exactly when `s` is surrogate-free and no
grammar matched. A lone
surrogate in `text` is neutralized 1:1 to `U+FFFD` at the argument boundary,
so the scan is total and its output is always valid UTF-8, with the grammars
around the replacement still running (see
[Lone surrogates](#lone-surrogates)); `salt=` and `rules=` stay strict.

### The report twin: `tors.scrub_secrets_report`

```python
def scrub_secrets_report(
    text: str,
    rules: SecretRulePreset | Sequence[SecretRuleName] | None = None,
    *,
    salt: str | None = None,
    max_input_chars: int | None = None,
) -> ScrubSecretsReport: ...
```

The same scrub for the
same arguments (`report["text"] == scrub_secrets(...)` byte-exact) plus
the accounting, `scrub_pii_report`'s shape with all three keys present
every time: `redacted` (per-kind counts, lowercase names, absent kinds
omitted) and `spans` (ordered by start, codepoint indices into the
INPUT text, each `{"type": ..., "start": ..., "end": ...}`). The scan
is one pass, so the spans are input coordinates with no offset mapping:
`text[span["start"]:span["end"]]` re-derives the matched credential
shape from the input directly. Empty input is the empty accounting. When
`max_input_chars` is set and the text holds more Unicode scalar values than
the cap, `scrub_secrets_report` always refuses with `ValueError` carrying
`.kind == "input_limit_exceeded"` (see
[Input limits on the scrubbers](#input-limits-on-the-scrubbers)).

```python
# The full shapes are assembled at runtime: push protection scans the
# pushed blobs for the contiguous token (the vendors' documented
# example spellings).
live = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
test = "sk_test_" + "51AbCdEfGhIjKlMnOpQrStUvw"
tors.scrub_secrets_report(f"live {live} test {test}")
# {"text": "live sk_live_~ef9505bb1efc test sk_test_~7e3d266c1b3e",
#  "redacted": {"stripe_live": 1, "stripe_test": 1},
#  "spans": [{"type": "stripe_live", "start": 5, "end": 37},
#            {"type": "stripe_test", "start": 43, "end": 76}]}
```

In `scrub_log_text`, the rule name `secret_tokens` runs the
high-precision `SECRET_RULES_DEFAULT` set (no bare 40-hex) over a log
line and
splices `***` over each span (this family's mask convention, no
digests), last in the chain; `pem_key_truncated` joins that one unified
scan when selected:

```python
token = "xox" + "b-123456789012-1234567890123-abcdefghijklmnop"
tors.scrub_log_text(f"auth {token} ok", ["secret_tokens"])
# "auth *** ok"
```

**Async**: `await tors.aio.scrub_secrets(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). `await tors.aio.scrub_secrets_report(...)` is the report twin under the same hop.

## `tors.has_visible_ink`

```python

def has_visible_ink(text: str) -> bool: ...
```

Does the text hold a scalar that renders as something other than
whitespace? `True` iff some scalar `c` satisfies
`!is_renderless(c) && !c.is_whitespace()` — the ask-before-acting
predicate ("is there anything here a human would see?") a message gate
runs before it treats a payload as content. Empty text, whitespace-only
text, and text made entirely of renderless characters all answer
`False`; a non-breaking space (`U+00A0`) is whitespace, so it answers
`False` too. "Renderless" is the same set `strip_invisible(mode="renderless")`
drops: every non-printable scalar (Unicode 16.0.0 `str.isprintable()`
semantics, so C0/C1 controls included), every `Default_Ignorable_Code_Point`,
the blank-width fillers (`U+2800`, `U+16FE4`, `U+13441`, `U+13442`, plus
the Hangul fillers already default-ignorable), and the seven combining
joiners UCD calls printable (`U+2D7F`, `U+1107F`, `U+113D0`, `U+11A47`,
`U+11A99`, `U+11F42`, `U+1BC9D`).

One detached scan that stops at the first visible scalar, so a normal
text answers after one character and the scan itself allocates nothing (the
surrogate extraction cost is described above). No `tors.aio` twin: the common
case has no whole-text pass for a thread hop to hide.

A lone surrogate (a code point a Python `str` can hold but UTF-8 cannot
encode) is not ink: the argument boundary neutralizes each one 1:1 to
`U+FFFD` and classifies its *original* position as non-printable, so
`has_visible_ink("\ud800")` is `False` while a literal `U+FFFD` in the same
string stays printable. See [Lone surrogates](#lone-surrogates) for the
shared contract.

```python
import tors

tors.has_visible_ink("")
# False
tors.has_visible_ink("   \t\r\n")
# False
tors.has_visible_ink("\u3164\u2800\u200b\u034f")   # filler, blank, ZWSP, CGJ
# False
tors.has_visible_ink("\u00a0")                    # NBSP is whitespace
# False
tors.has_visible_ink(" \u3164my agent\u200b ")
# True
tors.has_visible_ink("日本語")
# True
```

## `tors.strip_invisible`

```python

def strip_invisible(
    text: str,
    *,
    mode: Literal["renderless", "default_ignorable", "minimal"] = "renderless",
) -> str: ...
```

Delete every scalar the mode's table marks as invisible, one detached
pass. Three modes, each a fixed table with no configuration:

- `renderless` (the default) — every scalar the `has_visible_ink`
  section's predicate above calls renderless. **This includes C0/C1
  controls**, so `\t`, `\n`, and `\r` are dropped: on multi-line prose
  you want to keep line-shaped, use `minimal` or `default_ignorable`.
- `default_ignorable` — exactly the 17 Unicode 16.0.0
  `Default_Ignorable_Code_Point` ranges (the soft hyphen, the
  Arabic/Kaithi letter marks, the Hangul fillers, the variation
  selectors, the bidi controls, the tag characters, and
  `U+E0000`–`U+E0FFF`).
- `minimal` — exactly eight codepoints: `U+200B`–`U+200F`, `U+2060`,
  `U+FEFF`, `U+00AD`. The tightest set, for text whose author may have
  pasted zero-width characters but whose formatting (tabs, newlines,
  variation selectors) must survive.

`tors.strip_invisible(s) is s` exactly when `s` is surrogate-free and nothing
was stripped, so a clean string costs one borrow and no copy.

A lone surrogate is dropped by `renderless` (it is not printable) and kept
as `U+FFFD` by `minimal` and `default_ignorable` (it is in neither set). An
input holding one therefore always returns a fresh valid-UTF-8 string,
never the surrogate-bearing original — see [Lone surrogates](#lone-surrogates).

```python
import tors

tors.strip_invisible("a\u200bb\u00adc")
# 'abc'
tors.strip_invisible("a\tb\nc")
# 'abc'      (renderless drops C0 controls too)
s = "plain ascii"
tors.strip_invisible(s) is s
# True
```

**Async**: `await tors.aio.strip_invisible(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.fold_with_offsets` / `tors.FoldedText`

```python

class FoldedText:
    @property
    def original(self) -> str: ...
    @property
    def text(self) -> str: ...
    @property
    def origins(self) -> list[int] | None: ...
    @property
    def origin_ends(self) -> list[int] | None: ...

def fold_with_offsets(
    text: str,
    mode: FoldWithOffsetsMode = "nfkc_invisible",
    *,
    fold_fullstop: bool | None = None,
    max_chars: int | None = None,
    with_offsets: bool = True,
    casefold: bool = False,
    collapse_whitespace: bool = False,
    fold_typographic: bool = False,
) -> FoldedText: ...
# FoldMode = Literal[
#     "nfkc_invisible", "nfkc_default_ignorable", "nfkc_renderless",
#     "renderless", "default_ignorable", "minimal", "ascii_printable",
# ]
# FoldWithOffsetsMode = FoldMode plus "compact_alnum"
```

Fold text so a detector sees what a reader sees, and report *where* every
folded character came from. This is the evasion-folding core for
text that must be scanned without trusting its bytes: zero-width
characters spliced into a token, fullwidth lookalikes, compatibility
ideographs, and an ideographic full stop where an ASCII one was
expected. A detector that scans the raw bytes is defeated by one
`U+200B`; a detector that folds and loses the offsets cannot redact (it
no longer knows which original span to mask). `fold_with_offsets` answers
both, and `unfold_spans` walks a folded hit back to the original.

Seven modes, each a fixed table or transformation, plus one search-only
mode, no configuration:

- `nfkc_invisible` (the default) — drop the `minimal` set, then apply
  per-scalar Unicode 17.0.0 NFKC (the `unicode-normalization` crate's
  tables), then (with `fold_fullstop`) map the ideographic full stop
  `U+3002` to `.`. This is the mode that folds widths and compatibility
  forms onto their canonical spellings. (The `nfkc_*` modes' NFKC is UCD
  17.0.0; the printable and `Default_Ignorable_Code_Point` sets below are
  `tors`'s own Unicode 16.0.0 tables, the printable one matching CPython
  3.14's `str.isprintable()`.)
- `nfkc_default_ignorable` — drop the 17 Unicode 16.0.0
  `Default_Ignorable_Code_Point` ranges (and any default-ignorable scalar an
  expansion produces), then apply per-scalar NFKC and (with `fold_fullstop`)
  map `U+3002` to `.`. ASCII whitespace (space, `\t`, `\n`, `\r`), other C0/C1
  controls, literal `U+FFFD`, neutralized lone surrogates, non-DI fillers
  (`U+2800`), and Turkish `İ`/`ı` stay intact, so multiline documents keep
  their whitespace boundaries while hidden format characters (`U+2063`,
  `U+034F`, `U+3164`, `U+FFA0`, Unicode Tags) and compatibility lookalikes
  fold away. Pure-ASCII text (including newlines, tabs, and controls) folds to
  itself: the argument is borrowed, with no text allocation.
- `nfkc_renderless` — the combined evasion fold: drop everything that renders
  nothing (`renderless`'s set) **and literal `U+FFFD`** (so replacement
  characters injected by attackers or lossy upstream decoders cannot split
  identifiers or secrets; `renderless`, `nfkc_invisible`,
  `nfkc_default_ignorable`, `has_visible_ink`,
  `strip_invisible`, and `strip_controls` keep literal `U+FFFD` strictly
  UCD-printable), then apply per-scalar NFKC and drop any
  renderless scalar an expansion produces, fold the Turkish dotted and
  dotless I (`U+0130`, `U+0131`) to ASCII `i`, and (with `fold_fullstop`)
  map `U+3002` to `.`. Printable NFKC expansions survive (`ﬁ` folds to
  `fi`); a non-printable separator such as `U+00A0` is dropped exactly as
  `renderless` drops it. This is the one mode that folds every
  renderless evasion together with literal `U+FFFD`, compatibility, and
  case-outlier lookalikes in a single pass.
- `renderless`, `default_ignorable`, `minimal` — the three
  `strip_invisible` modes, with the offset map.
- `ascii_printable` — keep only ASCII `0x20..=0x7E`, dropping every
  non-ASCII scalar and every ASCII control character. The skeleton mode
  for identifiers wrapped in decoration (the Cennan PAT shape: one
  zero-width or en-dash separator inside the token).
- `compact_alnum` — keep only Unicode letters (`Lu`, `Ll`, `Lt`, `Lm`, `Lo`)
  and decimal digits (`Nd`) in input order, dropping every mark, separator,
  punctuation character, and other number. This is a separate, non-normalizing
  search mode: it performs no NFKC or other base-mode normalization (so
  fullwidth letters like `ＡＢＣ` stay fullwidth and `Nl` Roman numerals like
  `Ⅰ` are dropped rather than normalized), and it compacts punctuation-spliced
  tokens (`ABC-12\u200b34` becomes `ABC1234`). Because deleting whitespace and
  punctuation is meaningless for the redactor's folded lanes, it is advertised
  by `FoldWithOffsetsMode` and not by `FoldMode`.

Three optional stage flags run after a base mode's own filtering and (for the
NFKC modes) normalization, in this fixed order:

1. `fold_typographic=True` maps the 15 unambiguous typographic scalars to
   their ASCII spelling: `U+2010..=U+2015` and `U+2212` to `-`,
   `U+2018..=U+201B` to `'`, and `U+201C..=U+201F` to `"`. The primes
   `U+2032`/`U+2033` are deliberately left alone: they carry measurement
   meaning, and NFKC expands `U+2033` to two primes.
2. `casefold=True` applies Unicode 17.0.0 default full case folding (`C + F`
   rows, no Turkic rows): `Straße` becomes `strasse` and `İ` becomes `i`
   followed by `U+0307`, while the dotless `ı` folds to itself. This is not
   the CPython `re.IGNORECASE` tailoring the key matcher uses.
3. `collapse_whitespace=True` collapses each maximal run of Python
   whitespace (`str.isspace()`) to one ASCII space, without trimming the
   ends — the same stage `apply_pipeline` runs.

`compact_alnum` is a separate non-normalizing search mode rather than a fourth
composable stage, so it does not combine with the NFKC modes (it does not
NFKC-normalize fullwidth `ＡＢＣ` or Roman numerals like `Ⅰ`). It allows
`casefold=True`, and runs its letter-and-digit filter *after* `casefold` on
purpose: folding `İ` first and then dropping the combining dot yields `i`,
never `i` followed by a stray dot.

An option the mode cannot carry is `ValueError` with `.kind == "refused"`,
checked before any text is folded: `compact_alnum` refuses `fold_fullstop`,
`collapse_whitespace`, and `fold_typographic` (it allows `casefold`), and
`ascii_printable` refuses `fold_typographic`.

The fold is the identity when nothing changes, and there the same object is
returned with `origins is None`: folded indices *are* original indices, so
the O(text) index vector would carry no information. A pure-ASCII text the
mode drops nothing from therefore costs one borrow, no text allocation, and
no offset vector; the fold stops diverging at the first scalar that does not
fold to itself, and `max_chars` is checked as each output scalar is emitted.

A lone surrogate is neutralized 1:1 to `U+FFFD` before the fold and its
position classified non-printable: `renderless`, `nfkc_renderless`, and
`ascii_printable` drop it, while `nfkc_invisible`, `nfkc_default_ignorable`,
`minimal`, and `default_ignorable` keep the replacement. Such an input is
never the true identity — `.text` is a fresh valid-UTF-8 string and, when
offsets are requested, `origins` carries the exact 1:1 map (an adjacent
high+low pair stays two indices) — see
[Lone surrogates](#lone-surrogates).

`origins[i]` is the index, in `original`, of the character that produced
`text[i]`; the vector is non-decreasing because the fold is a stable
left-to-right rewrite.

`origin_ends` is the collapse companion of `origins`: one entry per folded
character, one past the last original character it covers. It is `None`
whenever every entry is already `origins[i] + 1` (every fold without
`collapse_whitespace`, and every collapsed fold whose whitespace runs were
single scalars), so it only ever carries what a collapsed run adds: the
retained space's entry covers the whole source run.

`fold_fullstop=None` resolves to `True` for the NFKC modes
(`nfkc_invisible`, `nfkc_default_ignorable`, `nfkc_renderless`) and `False`
for every other mode; passing `True` explicitly with a non-NFKC mode is a
`ValueError` rather than a silently ignored argument.

`max_chars` bounds the folded output's length and raises `ValueError` at
the cap instead of materializing past it: NFKC is not length-preserving
(`U+FDFA` expands to 18 scalars), so the cap is checked before every
emitted scalar, inside the per-scalar expansion loop. An expansion bomb
therefore aborts at the cap, not at the bomb's full size. The cap counts the
final output, after the optional stages: `compact_alnum` can bring an
over-long input under it, and `casefold` can push a short one over it.
`max_chars` accepts `None` or an `__index__` int-like, rejects `bool` with
`TypeError`, and raises `ValueError` for negative or out-of-range values.

The fold's own argument and output refusals carry the shared `.kind` attribute
on `ValueError` (wrong Python argument types remain `TypeError`):

- `char_limit_exceeded` — the folded output would exceed `max_chars`.
- `refused` — an unknown mode, a negative or out-of-range `max_chars`, a
  `fold_fullstop` the mode does not own, or an option the mode cannot carry.

`tors.aio.fold_with_offsets` raises the same kinds: the coroutine only moves
the same call to a thread.

```python
import tors

folded = tors.fold_with_offsets("Ｆｕｌｌ\u200bwidth。")
folded.original
# 'Ｆｕｌｌ\u200bwidth。'
folded.text
# 'Fullwidth.'
folded.origins
# [0, 1, 2, 3, 5, 6, 7, 8, 9, 10]   (index 4 is the dropped ZWSP)
tors.fold_with_offsets("plain text", mode="ascii_printable").origins is None
# True: that fold is the identity
tors.fold_with_offsets("Ｆｕｌｌ\u200bwidth。", mode="ascii_printable").text
# 'width'   (ascii_printable keeps only 0x20..=0x7E)
tors.fold_with_offsets("4111\u20631111\n\uff21", mode="nfkc_default_ignorable").text
# '41111111\nA'   (U+2063 dropped, fullwidth folded, newline preserved)
tors.fold_with_offsets("admİn\u3164\u200b。", mode="nfkc_renderless").text
# 'admin.'   (Turkish dotted I, blank filler, and ZWSP all folded away)
tors.fold_with_offsets("\ufdfa" * 100, max_chars=1024)
# ValueError: folded output exceeds max_chars (1024)
tors.fold_with_offsets("x", mode="ascii_printable", fold_fullstop=True)
# ValueError: fold_fullstop=True requires mode='nfkc_invisible', mode='nfkc_default_ignorable', or mode='nfkc_renderless'
tors.fold_with_offsets(
    "ref Straße‐1234", mode="minimal", fold_typographic=True, casefold=True
).text
# 'ref strasse-1234'
tors.fold_with_offsets("admİn", mode="compact_alnum", casefold=True).text
# 'admin'   (the combining dot İ folds into is not a letter)
short = tors.fold_with_offsets("a  b", mode="minimal", collapse_whitespace=True)
short.text, short.origins, short.origin_ends
# ('a b', [0, 1, 3], [1, 3, 4])   (the retained space covers both spaces)
```

`FoldedText` is frozen and not constructible from Python: the only
producer is `fold_with_offsets`. `.origins` is a fresh list on every
access (built directly from the native map in GIL-yielding chunks on
multi-million-entry maps so concurrent threads stay responsive), and it is `None` when the fold reused
the argument object (`.text is .original`, so folded indices *are* source
indices) *or* `with_offsets=False` was requested — so a source-coordinate
caller must ask for offsets. With offsets requested, a surrogate-bearing input
carries the 1:1 map because its text is a fresh string and not the argument.
`.origin_ends` is likewise a fresh list on each access, and the property is
read-only; it is `None` unless a collapsed whitespace run spanned several
scalars.

**Async**: `await tors.aio.fold_with_offsets(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.unfold_spans`

```python

def unfold_spans(folded: FoldedText, spans: Sequence[Any]) -> list[Any]: ...
```

Map spans found in `folded.text` back to spans in `folded.original`:
`(start, end)` becomes
`(origins[start], origin_ends[end - 1] if origin_ends else origins[end - 1] + 1)`.
Input
spans may be `(start, end)` tuples or `{"start": int, "end": int, ...}`
dicts; a dict's extra keys (`type`, `rule`, `label`) are preserved, so a
detector's own span records round-trip untouched. Every span must be
non-empty (`start < end`) and inside the folded text, with integer
coordinates (`bool` is a `TypeError`, since Python's `True` is an `int` and
would silently become offset 1), else `ValueError`;
anything else in the sequence is a `TypeError`. Input batches are capped at
2,000,000 spans (`ValueError` past the ceiling, refusing unbounded iterators
catchably).

Spans pass through unchanged when the fold is the identity (or a 1:1
neutralized-surrogate copy that kept every scalar unchanged). A fold made
with `with_offsets=False` that changed the text has no map, so this raises
`ValueError` with `.kind == "refused"` rather than returning coordinates that
silently point at the wrong source text; source-coordinate callers must
request offsets.

```python
import tors

folded = tors.fold_with_offsets("Ｆｕｌｌ\u200bwidth。")
tors.unfold_spans(folded, [{"start": 0, "end": 4, "type": "word"}])
# [{'start': 0, 'end': 4, 'type': 'word'}]
```

No `tors.aio` twin: the walk is O(spans) index arithmetic over a span
list the caller already built, with no whole-text pass to hide.

**GIL behavior**: `unfold_spans` validates and extracts spans under the
2,000,000-span ceiling, runs the span mapping detached under `py.detach`,
and releases the GIL once per ~7ms (sampled at 4,096-item boundaries) while
extracting large input batches and constructing the output list of tuples or
dicts so concurrent threads stay responsive. Because marshalling a very large
span list still occupies the calling coroutine's turn on an event loop, hop to
a thread (`asyncio.to_thread`) the way [Async use](async.md) describes when a
large span list must not block the loop, or keep inline span lists modest.

## `tors.nfc` / `tors.nfd` / `tors.nfkc` / `tors.nfkd`

```python
def nfc(text: str) -> str: ...
def nfd(text: str) -> str: ...
def nfkc(text: str) -> str: ...
def nfkd(text: str) -> str: ...
```

`unicodedata.normalize(form, text)` for each form, in one GIL-released pass each: the
standalone normalization forms without normalize's folding/collapsing/strip
stages. Compatibility decompositions fire under the K-forms and only under them
(`"\ufb01"` stays `"\ufb01"` for nfc/nfd, becomes `"fi"` for nfkc/nfkd). Same
identity-return contract as `normalize` (`tors.nfc(s) is s` whenever `tors.nfc(s) ==
s`). tors ships its own Unicode tables (normalization forms at Unicode 17.0.0,
`unicode-normalization` 0.1.25), so the same input produces the same output on
every supported Python: on older interpreters (including CPython 3.14 at UCD
16.0.0) the only divergences from that interpreter's own `unicodedata` are on
codepoints it leaves unassigned; no assigned codepoint diverges in any form
(pinned exhaustively per interpreter by `tests/test_parity.py`).

## `tors.strip_accents`

```python
def strip_accents(text: str) -> str: ...
```

Accent folding: the canonical decomposition with every combining mark removed,
recomposed. `"café"` and `"cafe"` fold to the same `"cafe"`, and an input
that already arrives decomposed (`"e"` + `U+0301`) folds the same way.

- Every mark category is dropped: `Mn` non-spacing marks (Latin and Greek
  accents), `Mc` spacing marks (Indic vowel signs), and `Me` enclosing marks (a
  keycap's `U+20E3`).
- Canonical decomposition only (NFD, not NFKD), so compatibility mappings stay
  put: `"ﬁ"` stays `"ﬁ"` and a fullwidth digit stays fullwidth. Folding accents
  is not visual folding.
- The result is recomposed to NFC, so Hangul syllables survive as syllables:
  `"한글 café"` becomes `"한글 cafe"`, never jamo.
- Strict UTF-8, like the four forms: a `str` holding a lone surrogate raises
  `UnicodeEncodeError`.

A string made only of combining marks folds to `""`.

One GIL-released pass, with the identity contract the forms share: when the
fold changes nothing the original `str` comes back (`tors.strip_accents(s) is
s`), which covers ASCII, already-composed mark-free Latin, CJK, and Hangul
syllables.

The same core is what `tf_idf` / `bm25_rank`'s `strip_accents=True` and the
`apply_pipeline` step of the same name run, so a token folds here exactly the
way it folds in their vocabularies.

**Async**: `await tors.aio.strip_accents(...)` runs this under
`asyncio.to_thread` (see [Async use](async.md); the facade is a submodule, so
`import tors.aio` once rather than reaching for an attribute of `import tors`).

```python
tors.strip_accents("한글 café")
# '한글 cafe'

tors.strip_accents("e" + chr(0x0301))
# 'e'
```

## `tors.html_unescape`

```python
def html_unescape(text: str) -> str: ...
```

`html.unescape(text)` over the full HTML5 named-entity table (all 2231 entries of
`html.entities.html5`, with- and without-semicolon spellings) plus CPython's exact
numeric-reference classification (the Windows-1252 remap, the 126
invalid-codepoints-to-empty quirk, out-of-range to U+FFFD, the greedy-decimal
`&#10FFFF;` → `"\nFFFF;"` behavior, the longest-matching-prefix fallback with verbatim
remainder). On text the unescape leaves unchanged it returns the input object itself
(CPython's own no-`&` fast-path idiom).

**Raises `ValueError`** when a decimal numeric reference's digit run
exceeds `sys.get_int_max_str_digits()` (default 4300): the stdlib's own integer string
conversion limit, with its exact message (`"Exceeds the limit (4300 digits) for integer
string conversion: value has 4301 digits; use sys.set_int_max_str_digits() to increase
the limit"`). Leading zeros count toward the run; the raise precedes every
classification; the limit is read from the running interpreter once per call, so
`sys.set_int_max_str_digits()` changes are honored on the next call. Hex references are
exempt (base 16 is a power of two: the limit applies only to non-power-of-two bases).

```python
tors.html_unescape("Tom &amp; Jerry &#233;")
# "Tom & Jerry é"
```

## `tors.strip_html_tags`

```python
def strip_html_tags(
    text: str,
    *,
    drop_elements: Sequence[str] | None = None,
    unescape: bool = True,
    collapse_whitespace: bool = False,
    tag_separator: Literal["", " ", "\n"] = "",
) -> str: ...
```

Plain-text extraction from HTML in one fixed three-stage pass. Tags, comments,
declarations, and the subtrees of `drop_elements` are deleted; the surviving text is
then entity-decoded once (when `unescape` is true); and, when `collapse_whitespace`
is true, every run of CPython whitespace (`str.isspace()`) becomes one ASCII space.

**This is not a sanitizer.** It does not defend against XSS, it does not balance
malformed markup, and it does not render or preserve layout. Critically, the tag scan
runs before the entity decode, so entity-encoded markup in the input survives as
literal text in the output: `tors.strip_html_tags("&lt;script&gt;")` returns
`"<script>"`. Never hand the result to a browser as HTML. For layout-aware extraction
of HTML documents (headings, lists, tables, links, and boilerplate removal), use
`tors.documents.html_extract`, or `tors.documents.to_text` when plain text is what
you need.

Every recognized deletion is the empty string by default: `tors.strip_html_tags("<b>Hel</b>lo")`
is `"Hello"`, and adjacent block elements concatenate (`"<div>a</div><div>b</div>"` becomes
`"ab"`). A `<` that starts no tag stays text, and an ordinary tag left unterminated at end of
input is emitted literally (`"a <b"` is unchanged).

`tag_separator: Literal["", " ", "\n"] = ""` inserts one separator between two surviving
text spans that a deleted tag, comment, declaration, or dropped subtree separates. It is never
leading or trailing, adjacent deletions coalesce into one separator, and inline boundaries
separate too: with `tag_separator=" "`, `"<b>Hel</b>lo"` becomes `"Hel lo"` and
`"<div>a</div><div>b</div>"` becomes `"a b"`. A `"\n"` separator becomes a space under
`collapse_whitespace=True`, because the separator is inserted before that stage. Validation:
`TypeError` for a non-`str`, `UnicodeEncodeError` for a lone surrogate, and `ValueError` for
any other value. `tag_separator` is validated after `drop_elements`, so a bad `drop_elements`
wins when both are invalid.

`drop_elements`:

- `None` (the default) drops `noscript`, `script`, `style`, `svg`, and `template`.
- `()` or `[]` disables subtree dropping: tags and comments are still stripped, and
  the element bodies remain as text.
- A non-empty sequence replaces (never extends) the default set. Names are ASCII
  case-insensitive and must match `^[A-Za-z][A-Za-z0-9-]*$`; custom element names
  (`my-widget`) are accepted. `TypeError` is raised for a bare `str`, `bytes`,
  `bytearray`, a non-sequence, or a non-`str` entry. `ValueError` is raised for more
  than 256 names, a lone-surrogate name, or a malformed name. The sequence is walked
  without reading `__len__`, and a void element (`br`, `img`, `hr`, and the rest)
  never opens a subtree.
- An unclosed element named in `drop_elements` consumes the remainder of the input,
  matching a browser's open element rather than staying literal like an ordinary
  unterminated tag.

`unescape: bool = True` runs the `html.unescape` pass (see `tors.html_unescape`) over
the surviving text only. A decimal reference inside a dropped element or an attribute
therefore never raises, and an over-limit surviving decimal reference raises exactly
the `ValueError` `html_unescape` raises. With `unescape=False`, that pass and its
`sys.get_int_max_str_digits()` read are skipped.

`collapse_whitespace: bool = False` collapses every maximal run of `str.isspace()`
characters to one ASCII `' '` with no implicit trim: `" a  b "` becomes `" a b "`.
Call `.strip()` yourself if you want the edges trimmed; `tors.normalize` remains the
trimming, NFC, blank-line pipeline.

On text the three stages leave byte-identical (`"plain prose"`, `"x < y"`, `"a <b"`,
a non-decoding `&`), the input object itself is returned, exactly like
`html_unescape`. A lone surrogate is neutralized 1:1 to `U+FFFD` at the argument
boundary and always returns a fresh valid-UTF-8 string.

```python
tors.strip_html_tags("<p>Tom &amp; <b>Jerry</b></p>")
# "Tom & Jerry"
tors.strip_html_tags("<div>a</div>   <div>b</div>", collapse_whitespace=True)
# "a b"
tors.strip_html_tags("<p>Hello</p><p>World</p>", tag_separator=" ")
# "Hello World"
tors.strip_html_tags("<p>Hello</p><p>World</p>", tag_separator="\n")
# "Hello\nWorld"
```

**Async**: `await tors.aio.strip_html_tags(...)` runs this under `asyncio.to_thread`
(see [Async use](async.md)).

## `tors.grapheme_count`

```python
def grapheme_count(text: str) -> int: ...
```

The number of UAX #29 extended grapheme clusters (ZWJ emoji sequences are one cluster,
combining-mark chains join their base, CRLF is one cluster, regional-indicator pairs
join). The stdlib has no segmenter at all: the gap this exists to fill. The return is
a single `int`: no list marshalling class at all, the cleanest GIL cell in the suite.
Pinned by a hand-derived UAX #29 table plus structural properties
(`tests/test_segmentation.py`).

```python
tors.grapheme_count("a\r\n\U0001f469\u200d\U0001f52c")  # 3
```

To locate the clusters instead of counting them, use `tors.grapheme_bounds` below.

## `tors.grapheme_bounds`

```python
def grapheme_bounds(text: str) -> list[tuple[int, int]]: ...
```

The UAX #29 extended grapheme clusters as `(start, end)` pairs in Python `str`
index (codepoint) units, so `text[start:end]` is the cluster; the bounds cover
`[0, len(text))` contiguously and joining the slices reproduces the input, with
one span per cluster (`len(grapheme_bounds(text)) == grapheme_count(text)`).
These are the extended grapheme clusters defined by `unicode-segmentation` under
its pinned Unicode 18.0.0 tables (see [Dependencies and licensing](dependencies.md)),
including the GB9c Indic conjunct segmentation rule. Regex engines whose `\X`
does not implement GB9c (such as PCRE2) or that ship older Unicode tables split
Indic conjunct clusters that this function keeps whole. The stdlib has no
segmenter at all: the gap this family fills.

Offsets are indices into the string you pass in, with nothing applied first: no
normalization, case folding, or HTML processing, so the spans compose directly
with the other span-returning functions called on the same text. Clusters are
denser than word segments, 3.433x on the reference prose corpus (12.58M spans
against `word_bounds`' 3.67M at 12 MiB), which is why this return is the
segmentation family's largest. Large lists are built in chunks that periodically
release the GIL (roughly every 7 ms) and keep it released long enough for a
waiting thread to take it, so a concurrent event loop stays responsive (pinned
in `tests/test_gil_release.py`). The one cost no chunking
can spread is the caller's own teardown: CPython frees a dropped
multi-million-span list in a single GIL-held pass whichever thread drops it.
The iterator below never builds that list.

The whole-input ASCII case takes a fast path in the Rust core (a per-byte GB3
boundary check instead of the general Unicode walk). That is a core-pass win
only: on dense ASCII the O(spans) tuple construction at the Python boundary
dominates the native pass by an order of magnitude, so the call's
Python-visible wall time does not move with it.

```python
tors.grapheme_bounds("a\r\n\U0001f469\u200d\U0001f52c")
# [(0, 1), (1, 3), (3, 6)]

text = "cafe\u0301"
[text[start:end] for start, end in tors.grapheme_bounds(text)]
# ['c', 'a', 'f', 'e\u0301']
```

**Async**: `await tors.aio.grapheme_bounds(...)` runs this under
`asyncio.to_thread` (see [Async use](async.md)).

## `tors.grapheme_bounds_iter`

```python
def grapheme_bounds_iter(text: str) -> Iterator[tuple[int, int]]: ...
```

The streaming spelling of `grapheme_bounds`: the same `(start, end)` sequence
(pinned to sequence parity with the list API), yielded one 2-tuple per
`__next__`. Construction computes the whole native bounds vector in one
GIL-released pass and keeps it at 16 bytes per cluster, avoiding the list API's
per-cluster Python tuples and `int` objects. It is eager at construction on
purpose: an arbitrary chunk boundary is not a fresh UAX #29 text start. The
GB9c, GB11, and GB12/GB13 lookback classes can span arbitrary distances, so this
iterator runs one whole-text pass up front with the GIL released rather than
carrying resume context between chunks. `__length_hint__` reports the remaining
cluster count and tracks partial consumption.

```python
list(tors.grapheme_bounds_iter("a\r\nb"))
# [(0, 1), (1, 3), (3, 4)]
```

There is deliberately no `tors.aio.grapheme_bounds_iter`: an iterator is not an
awaitable shape. When a `list` is wanted off the event loop, call
`await tors.aio.grapheme_bounds(text)`, which uses chunked GIL-yielding
marshalling. For streaming consumption off the event loop without materializing
a list, run a Python-level loop over `tors.grapheme_bounds_iter(text)` inside
one `asyncio.to_thread(...)` call, and avoid C-level drains such as `list(...)`
or `tuple(...)`, which stay in C without re-entering bytecode and hold the GIL
for the entire drain.

## `tors.word_bounds`

```python
def word_bounds(text: str, *, filter: WordFilter = "all") -> list[tuple[int, int]]: ...
```

The UAX #29 word-boundary segments as `(start, end)` pairs in Python `str` index
(codepoint) units: `text[start:end]` is the segment, and the offsets always index
the `text` you passed in, never a trimmed copy. Every `filter` mode (typed as
`WordFilter`, re-exported as `tors.WordFilter`) runs the identical UAX #29
WB1-WB999 segmentation (`unicode-segmentation`'s Unicode 18.0.0 tables) and
differs only in which segments it keeps; the surviving spans keep their order,
never overlap, and in the filtered modes leave gaps where a segment was dropped,
so joining the slices reproduces only the kept content.

- `filter="all"` (the default) keeps every segment: the contiguous partition
  covering `[0, len(text))` that joins back to the input, exactly what this
  function has always returned.
- `filter="non_whitespace"` keeps every segment carrying at least one
  non-whitespace codepoint, the real-word rule the term-frequency surfaces
  (`tf_idf`, `bm25_rank`, `simhash`, `minhash`) apply to raw segments.
  "Whitespace" is Rust's `char::is_whitespace` (the Unicode `White_Space`
  property, 25 codepoints): punctuation, emoji, non-whitespace controls, ZWSP
  (`U+200B`), BOM (`U+FEFF`), and the ASCII information separators `U+001C..=U+001F`
  (FS/GS/RS/US) all count as real words. That last set is the one visible
  difference from Python's `str.isspace()`, which treats those four C0
  controls as space; `U+0085` (NEL) is whitespace in both.
- `filter="alphanumeric"` keeps every segment the segmentation crate's own
  `unicode_words` selection keeps: at least one codepoint with the Unicode
  18.0.0 `Alphabetic` property or `General_Category=Number` (`Nd`, `Nl`, or
  `No`), retained whole with the punctuation the WB rules join into it
  (internal apostrophes, decimal points) and the combining marks they attach
  (a hyphen is a WB boundary, so `well-known` is two words; conversely, WB4 can
  attach an `Other_Alphabetic` combining mark to a preceding space, so a kept
  span like `" \u05b0"` can start with whitespace). It is not
  Python's `str.isalnum()`: `Other_Alphabetic` marks (`U+0345`, `U+05B0`,
  `U+093A`) are words here that Python does not count as alphanumeric, and
  the `Nl`/`No` numerals (`Ⅳ`, `²`, `½`, `④`) are words in both spellings,
  while a bare `_`, punctuation-only segments, and emoji scalars carrying
  neither property are excluded by both. Emoji presentation alone does not settle the answer:
  `Ⓜ` is alphabetic, and a keycap sequence contains a digit, so both are kept.
  The crate's tables, not `str.isalnum()`'s `L*` categories or the toolchain's
  own `char::is_alphanumeric`, are the contract (see
  [Dependencies and licensing](dependencies.md)).

Any other `filter` string raises `ValueError` naming the accepted modes. The
modes nest: every `"alphanumeric"` span is also a `"non_whitespace"` span,
and every `"non_whitespace"` span is also an `"all"` span, at the same offsets.
`word_count` and `word_bounds_iter` take the same `filter` and agree with this
function for every mode.

```python
tors.word_bounds("Hello, world!")
# [(0, 5), (5, 6), (6, 7), (7, 12), (12, 13)]

text = "Hello, world!"
tors.word_bounds(text, filter="non_whitespace")
# [(0, 5), (5, 6), (7, 12), (12, 13)]: the space segment dropped, the rest kept
tors.word_bounds(text, filter="alphanumeric")
# [(0, 5), (7, 12)]: "Hello" and "world", punctuation gone
```

**GIL behavior**: the segmentation runs inside `py.detach` and the list is built
by the shared chunked marshalling, which releases the GIL roughly every 7 ms on
large results so a concurrent event loop stays responsive (the
`grapheme_bounds` shape, pinned in `tests/test_gil_release.py`). The one cost
no chunking can spread belongs to the caller: CPython frees a dropped
multi-million-span list in a single GIL-held pass whichever thread drops it.
When teardown pauses or peak memory matter, use `word_bounds_iter` below,
which never builds the list.

**Async**: `await tors.aio.word_bounds(...)` runs this under `asyncio.to_thread`
(see [Async use](async.md)), keeping both the segmentation and the O(segments)
list construction off the event loop.

## `tors.word_bounds_iter`

```python
def word_bounds_iter(text: str, *, filter: WordFilter = "all") -> Iterator[tuple[int, int]]: ...
```

The streaming spelling of `word_bounds`: the same `(start, end)` sequence for the
same `filter` (pinned to sequence-parity with the list API over every tricky row
and hypothesis text), yielded one 2-tuple per `__next__`. The segmentation runs
under one GIL-released pass when the iterator is constructed, and each `__next__`
holds the GIL only to construct one tuple (µs-scale; worst heartbeat gap
15.4 ms at 12 MiB). The list API releases the GIL during construction too, so
what the iterator removes is retention, not GIL release: it never materializes
the full tuple list (12 MiB of prose is 3.67M spans) and no multi-million-tuple
list is ever freed in a caller-side teardown pass. `__length_hint__` reports the
remaining bound count and tracks partial consumption. The list API stays the right shape for
small inputs and one-shot batch work.

```python
text = "Hello, world!"
list(tors.word_bounds_iter(text, filter="alphanumeric"))
# [(0, 5), (7, 12)]
```

There is deliberately no `tors.aio.word_bounds_iter`: an iterator is not an
awaitable shape. When a `list` is wanted off the event loop, call
`await tors.aio.word_bounds(text, filter=...)`, which uses chunked GIL-yielding
marshalling. For streaming consumption off the event loop without materializing
a list, run a Python-level loop over `tors.word_bounds_iter(text, filter=...)`
inside one `asyncio.to_thread(...)` call, and avoid C-level drains such as
`list(...)` or `tuple(...)`, which stay in C without re-entering bytecode and
hold the GIL for the entire drain.

## `tors.word_count`

```python
def word_count(text: str, *, filter: WordFilter = "all") -> int: ...
```

The `grapheme_count` precedent for the word segmenter: a single `int` return (no
marshalling class at all), the whole scan GIL-released, `O(1)` memory where
`len(word_bounds(text))` materializes the full tuple list. `filter` selects
which segments are counted (`"all"`, `"non_whitespace"`, or `"alphanumeric"`,
the same three modes `word_bounds` documents above), and
`word_count(t, filter=f) == len(word_bounds(t, filter=f))` for every mode,
pinned: the answer for a caller that only needs the count, not the bounds
themselves.

```python
tors.word_count("Hello, world!")
# 5

tors.word_count("Hello, world!", filter="alphanumeric")
# 2
```

**Async**: `await tors.aio.word_count(...)` runs this under `asyncio.to_thread`
(see [Async use](async.md)).

## `tors.decode_utf8`

```python
def decode_utf8(raw: bytes, *, errors: Literal["strict", "replace"] = "strict") -> str: ...
```

`raw.decode("utf-8", errors=...)` byte-exact over arbitrary bytes, including every
ill-formed class. Strict raises the very `UnicodeDecodeError` CPython's own decoder
raises (same type, `start`/`end`/`reason`, `object`, and message), and replace emits
CPython's exact U+FFFD placements (maximal-subpart substitution). An `errors` value
outside `{"strict", "replace"}` raises `ValueError` (the `unicodedata.normalize`
closed-set convention). The argument must be exactly `bytes` (`bytearray`/`memoryview`
raise `TypeError`): the pass reads a zero-copy borrow of the immutable buffer with the
GIL released, and a writable buffer would be a data race, not a semantic difference.

**Async**: `await tors.aio.decode_utf8(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.finalize_utf8`

```python
def finalize_utf8(
    raw: bytes, *, errors: Literal["strict", "replace"] = "strict"
) -> tuple[str, str]: ...
```

Decode + normalize + hash in one GIL-released call:
`(normalize(raw.decode("utf-8", errors=...)), sha256-of-the-result)`: the shape an
extraction pipeline wants for its text reads. Strict (default) raises the stdlib's own
`UnicodeDecodeError` on invalid bytes; `errors="replace"` flows the U+FFFD
substitutions through the pipeline. Same bytes-in GIL model as `decode_utf8`: no
argument-materialization class at all.

**Async**: `await tors.aio.finalize_utf8(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.b64_encode_bytes`

```python
def b64_encode_bytes(raw: bytes, *, urlsafe: bool = False, padding: bool = True) -> str: ...
```

`base64.b64encode(raw).decode("ascii")` (RFC 4648 standard alphabet, padded), for
content-addressing paths that today hold the GIL for the whole encode. The argument
contract matches the bytes-in surface (exactly `bytes`).

`urlsafe=True` emits RFC 4648 §5's URL- and filename-safe alphabet
(`base64.urlsafe_b64encode`'s `-`/`_` in place of `+`/`/`), and `padding=False`
omits the trailing `=` (`base64.b64encode(raw).decode("ascii").rstrip("=")`). The
two axes are independent, so all four alphabet/padding combinations are available:

```python
tors.b64_encode_bytes(b"\xfb\xff\xbf")
# "+/+/"
tors.b64_encode_bytes(b"\xfb\xff\xbf", urlsafe=True)
# "-_-_"
tors.b64_encode_bytes(b"foob")
# "Zm9vYg=="
tors.b64_encode_bytes(b"foob", padding=False)
# "Zm9vYg"
```

**Async**: `await tors.aio.b64_encode_bytes(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.b64_decode`

```python
def b64_decode(
    s: str,
    *,
    validate: bool = True,
    urlsafe: bool = False,
    padding: bool = True,
    strict_padding_bits: bool = False,
) -> bytes: ...
```

By default (`strict_padding_bits=False`, standard alphabet, required padding),
`base64.b64decode(s, validate=...)` over ASCII strings: same decoded bytes, same
raised exception (the real `binascii.Error`, so `except binascii.Error` and
`except ValueError` both keep working), same messages, including all five strict-mode
messages and the lenient mode's discard-non-alphabet rules (`'Zm9v=Zg=='` → `b'foof'`).
The core is a line-for-line port of the post-gh-145264 `binascii_a2b_base64_impl`
(CPython's 3.13/3.14 maintenance branches): in lenient mode, excess padding is ignored
and data after a completed pad sequence is decoded, not silently dropped
(`'Zg==Zg=='` → `b'f\x06`'`). CPython before that fix truncated the trailing data
there, a parser differential it fixed as a security issue, and tors ships the fixed
machine on every interpreter it supports rather than matching each stdlib it happens
to run under (older CPython patch releases before gh-145264 are documented
divergences). `validate=True` is the default (decode-side callers want invalid input
to fail loudly); a non-ASCII `str` (including one holding lone surrogates) raises the
stdlib's own plain `ValueError`; non-`str` input raises `TypeError`.

`urlsafe=True` reads RFC 4648 §5's alphabet (`-`/`_` accepted; in strict mode `+`/`/`
raise the same `binascii.Error` as any other non-alphabet character). `padding=False`
also accepts a wholly unpadded final quad beside the canonical padded spelling:

```python
tors.b64_decode("Zm9vYg", padding=False)
# b'foob'
tors.b64_decode("Zg", padding=False)
# b'f'
tors.b64_decode("-_8", urlsafe=True, padding=False)
# b'\xfb\xff'
```

Partial padding stays an error in every mode (`'Zg='` → `Incorrect padding`), as does
a 1-mod-4 length (`'Z'` → the length error), and the default `padding=True` rejects
an unpadded 2- or 3-character tail exactly as `base64.b64decode` does. Python 3.12-3.14
has no padding switch on `base64.b64decode`, Python 3.15's
`base64.b64decode(..., padded=False)` forbids padding altogether (raising on `"Zg=="`)
whereas tors's `padding=False` accepts both canonical padded and wholly unpadded tails,
and the stdlib's `urlsafe_b64decode` is only a lenient translated-alphabet wrapper.
These two decoding axes are therefore pinned by RFC 4648 vectors, round-trip symmetry, and
cross-alphabet rejection rather than the row-for-row stdlib comparison the default
spelling has; the four `(urlsafe, padding)` combinations each round-trip their own
encoder output.

`strict_padding_bits=True` additionally requires RFC 4648 §3.5's unused trailing bits in
the final symbol to be zero, raising the same real `binascii.Error` as every other decode
error, with the message `Incorrect padding` (so `except ValueError` catches it too):

```python
tors.b64_decode("Zg==", strict_padding_bits=True)
# b'f'
tors.b64_decode("Zh==", strict_padding_bits=True)
# Traceback (most recent call last):
# binascii.Error: Incorrect padding
```

The rule covers both tail lengths (four unused bits in a 2-symbol tail, two in a
3-symbol tail) and the unpadded tails `padding=False` accepts (`"Zg"` passes, `"Zh"`
raises), in both alphabets. It is orthogonal to `validate`: a line-wrapped canonical
input such as `"Zg==\n"` still decodes in lenient mode, while its non-canonical twin
`"Zh==\n"` is rejected at the pad that completes the quantum, and `"Zh==Zg=="` is
rejected the same way rather than folding the non-canonical bits into the next byte.
Canonicality is checked at the completing pad before later input is classified, so under
`strict_padding_bits=True` inputs such as `"Zh==Z"`, `"Zh==\n"`, and `"Zh==="` raise
`Incorrect padding` instead of trailing-input errors. The
default `False` keeps the shipped behavior, where the non-canonical spelling decodes
exactly as `base64.b64decode` decodes it.

**Async**: `await tors.aio.b64_decode(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.utf8_is_valid`

```python
def utf8_is_valid(raw: bytes) -> bool: ...
```

Answers "is this well-formed UTF-8?" without materializing a `str` or paying exception
flow: SIMD validation, GIL-released, `bool` out. `True` exactly when
`raw.decode("utf-8")` would succeed. The stdlib has no boolean primitive for the
question (its only spelling is decode-and-catch); the argument contract matches the
bytes-in surface.

## `tors.decode_utf16`

```python
def decode_utf16(
    raw: bytes,
    *,
    errors: Literal["strict", "replace"] = "strict",
    byteorder: Literal["native", "little", "big"] = "native",
) -> str: ...
```

`raw.decode("utf-16", errors=...)`, or the `"utf-16-le"`/`"utf-16-be"` spellings via
`byteorder=`: byte-exact over arbitrary bytes, one GIL-released pass. `byteorder="native"`
(the default) sniffs a leading BOM (`FF FE` little, `FE FF` big) and strips it from the
output, falling back to the host's own endianness when no BOM is present, matching the
plain `"utf-16"` codec name exactly. `byteorder="little"`/`"big"` never sniff or strip a
BOM: a leading BOM-like byte pair decodes as the literal U+FEFF character, matching
`"utf-16-le"`/`"utf-16-be"`.

Strict mode raises CPython's own `UnicodeDecodeError`, including `.encoding` (always the
resolved label, `"utf-16-le"` or `"utf-16-be"`, never the bare `"utf-16"` name, even under
`byteorder="native"`). UTF-16 has four distinct reasons, all verified against a running
interpreter:

- `"truncated data"`: a lone trailing byte, one short of a full code unit, with no
  pending high surrogate. Span: that one byte.
- `"unexpected end of data"`: a high surrogate with fewer than two bytes following it.
  Span: the surrogate through the end of the input (the partial tail has nothing useful
  left to do with it, so it folds into the one error).
- `"illegal UTF-16 surrogate"`: a high surrogate followed by a full code unit that is
  not a valid low surrogate. Span: the high surrogate's two bytes alone; the following
  unit is reprocessed from scratch.
- `"illegal encoding"`: a low surrogate reached other than as the second half of a
  valid pair. Span: its own two bytes alone.

`errors="replace"` emits exactly one U+FFFD per error unit and continues decoding:
CPython's own granularity, not one U+FFFD per byte.

No `encode_utf16` or `finalize_utf16`: encoding a trusted `str` carries none of the
untrusted-bytes-parsing risk that motivates the decode side, and `str.encode("utf-16-le")`
already covers it; a fused decode+normalize+hash twin has no demonstrated caller need,
unlike `finalize_utf8`'s.

```python
tors.decode_utf16(b"\xff\xfeh\x00i\x00")  # "hi"
tors.decode_utf16(b"h\x00i", errors="replace")  # "h�"
```

**Async**: `await tors.aio.decode_utf16(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.utf16_is_valid`

```python
def utf16_is_valid(
    raw: bytes, *, byteorder: Literal["native", "little", "big"] = "native"
) -> bool: ...
```

`tors.utf8_is_valid`'s shape for the UTF-16 side: `True` exactly when
`decode_utf16(raw, byteorder=byteorder)` (strict) would succeed, with no `str`
materialized on either path.

```python
tors.utf16_is_valid(b"h\x00i\x00")  # True
tors.utf16_is_valid(b"h\x00i")  # False
```

## `tors.json_is_valid`

```python
def json_is_valid(data: bytes | str) -> bool: ...
```

The RFC 8259 validity gate: `True` exactly when `orjson.loads(data)` would
succeed — one linear scan over the raw bytes, no object tree, GIL-released.
Built for the validate-and-discard gate, bytes that are parsed once and
thrown away: on a 64 KiB list-of-small-dicts document, ~95% of a full
`orjson.loads` is constructing objects nobody reads, and the scan alone is
a 4-5x cheaper pass at these sizes (64 KiB ~40 µs, 1 MiB ~0.7 ms). The
scanner is hand-rolled and iterative —
no recursion, no heap, an O(1) fixed stack — so pathological inputs cost
the same linear pass.

**The acceptance set is orjson 3.x's, not the stdlib's** (`json.loads`'s):
where the two disagree, orjson's reading wins, because the gate stands in
front of a consumer whose next step IS `orjson.loads`. The documented
seams, each pinned in tests/test_json_is_valid.py:

- **Float-overflow literals reject**: `1e400`, `-1e400`, `1e309`, `2e308`,
  `1.7976931348623159e308` raise `JSONDecodeError` in orjson ("number is
  infinity when parsed as double") where the stdlib hands back `inf`. The
  scanner computes the literal's f64 value and rejects a non-finite result;
  underflow (`1e-400` → `0.0`) is finite and accepts. Long-integer literals
  (20+ digits) ride the same fallback — orjson parses them as doubles — so
  309 `9`s (9.99e308) reject where 308 accept; ≤ 19 digits always accept.
  *Caveat*: the decision trusts correctly-rounded parsing (Rust's `f64`
  parser), so a literal within one rounding step of ±1.8e308 could in
  principle disagree with orjson's own float parser; a 40,000-case
  knife-edge sweep plus the 2,666-input differential corpus found zero such
  disagreements.
- **NaN / Infinity / -Infinity reject** (no such grammar in RFC 8259; the
  stdlib accepts them as floats).
- **A leading UTF-8 BOM rejects** (the stdlib strips it).
- **Lone `\ud800`-class surrogate escapes reject** — a high surrogate
  escape must be immediately followed by `\u` + a low surrogate — and so
  does a UTF-8-*encoded* surrogate (`"\xed\xa0\x80"`); the stdlib builds
  lone surrogates from both. This is the class that makes a looser
  validator the unsafe direction for a gate (serde's `IgnoredAny`
  accepted both).
- **Depth cap 1024** (orjson's): the 1025th open container rejects, objects
  and arrays counting against one shared cap. It is an answer (`False`),
  not an exception — a validity gate is a boolean question.
- Invalid UTF-8 anywhere rejects; raw control characters in strings reject
  (`\u0000` the escape accepts); trailing garbage, trailing commas, leading
  zeros, and unterminated strings reject; duplicate keys accept (orjson
  last-wins).
- **A `str` holding a raw lone surrogate answers `False`, not a raise**:
  such a str has no UTF-8 view to scan, and every consumer's parser
  (orjson's `loads` included) raises on one, so the gate's
  "would-loads-raise" answer is `False` — the raise-free contract holds
  on this lane too (the stdlib would accept some of these; orjson's
  reading wins, as everywhere in this surface). The escape TEXT
  (`"\ud800"` spelled out) is ordinary content and rejects through the
  normal grammar.

Booleans only: no invalid input raises — nothing in the scanner has an
error path. A wrong-TYPE argument (not `bytes`, not `str`) raises
`TypeError` like the bytes-in surface; `bytearray`/`memoryview` are
refused with it (a writable buffer mutated by another thread mid-scan
under the released GIL is a data race, not a semantic difference).

**GIL behavior**: `utf8_is_valid`'s class. A `bytes` argument is a zero-copy
immutable borrow, the whole scan runs under one `py.detach`, and the `bool`
return has no marshalling class at all — the borrow alone is the call's
GIL-held residue, valid and invalid input alike. A `str` argument pays the
standard str-in borrow first, under the GIL: a zero-copy alias when the
string is pure ASCII or its UTF-8 view is already cached (repeat calls on
the same object: O(1) borrow, then the detached scan), a one-time O(input)
materialization+cache-fill on the first non-ASCII call (encode-parity;
CPython caches the view on the object, and `encode` reads it but never
fills it). No aio twin, matching `utf8_is_valid`/`utf16_is_valid`: a
sub-millisecond scan needs no thread hop (see [Async use](async.md) for the
size guidance).

```python
tors.json_is_valid(b'{"a": [1, 2.5, true, null]}')  # True
tors.json_is_valid(b"1e400")  # False — orjson raises; the stdlib says inf
tors.json_is_valid(b'"\\ud800"')  # False — lone surrogate escape
tors.json_is_valid(b"\xef\xbb\xbf{}")  # False — BOM
tors.json_is_valid('{"a": 1}\ud800')  # False — raw surrogate in the str, no raise
```

A `str` argument holding a lone surrogate (a raw one — not the escape text)
never reaches the scan at all: the str-in borrow cannot materialize its
UTF-8 view and raises `UnicodeEncodeError`, the standard str-argument
contract every tors str-in function shares.

## `tors.detect_encoding`

```python
def detect_encoding(raw: bytes, *, tld: str | None = None) -> str: ...
```

Best-guess character encoding for non-UTF8 legacy/OCR byte content, via `chardetng`
(the detector Firefox ships), GIL-released. Unlike `utf8_is_valid`/`decode_utf8`
there is no ground truth here: this is a heuristic guesser, not a validator, and it
always returns some codec name rather than raising for well-formedness reasons. The
intended pipeline: call `utf8_is_valid` first, and only reach for `detect_encoding`
on the bytes that already failed that check, then decode with the returned name.
`tors.decode_auto` ships that whole ladder (BOM, then UTF-8, then this guess) as one
call when all you need is the text. The two are not value-equal: `decode_auto`'s BOM
tiers report `UTF-16LE`/`UTF-16BE`/`UTF-32LE`/`UTF-32BE` labels this full-buffer guess
never produces (a BOM wins before any guessing runs), and its heuristic tier guesses
from a bounded 64 KiB sample of the input where `detect_encoding` feeds the whole
buffer.

The returned name is a Python `bytes.decode()`-usable codec name: mostly the WHATWG
Encoding Standard label `chardetng` reports (`"windows-1252"`, `"Shift_JIS"`,
`"UTF-8"`), translated to Python's own spelling for the two labels in this
detector's candidate set that Python's codec registry doesn't recognize under
their WHATWG names (`"windows-874"` → `"cp874"`; the logical-ordered Hebrew label
`"ISO-8859-8-I"` → `"ISO-8859-8"`, since the byte mapping is identical and a
decode doesn't consult the bidi-ordering hint the `-I` suffix carries). `tld` is
an optional top-level-domain hint that
disambiguates language-family-ambiguous input: accepted in whatever natural
spelling a caller has (`".jp"`, `"JP"`, or `"jp"`; a full domain or non-ASCII input
degrades to "no hint" rather than raising, since `chardetng`'s own `tld` parameter
panics on anything but a bare lowercase ASCII label with no period: a caller
shouldn't crash over a hint spelled the normal way).

```python
tors.detect_encoding("Café".encode("windows-1252"))
# "windows-1252"
```

## `tors.decode_auto`

```python
@overload
def decode_auto(
    raw: bytes,
    *,
    errors: Literal["strict", "replace"] = "strict",
    tld: str | None = None,
    return_encoding: Literal[False] = False,
) -> str: ...
@overload
def decode_auto(
    raw: bytes,
    *,
    errors: Literal["strict", "replace"] = "strict",
    tld: str | None = None,
    return_encoding: Literal[True],
) -> tuple[str, str]: ...
```

Decode bytes whose encoding is not known up front: one GIL-released call over the same
tier ladder the manual `utf8_is_valid` → `detect_encoding` → `bytes.decode` pipeline
assembles (BOM, then UTF-8, then the guess) — sharing `detect_encoding`'s canonical
label vocabulary, but not value-equal to that manual full-buffer pipeline; the label
and replay notes below spell out exactly where the two diverge.

1. A leading BOM wins and is stripped. Four-byte markers first (`FF FE 00 00`
little-endian, `00 00 FE FF` big-endian UTF-32), then `EF BB BF` (UTF-8), then
`FF FE`/`FE FF` (UTF-16). The four-byte markers have to be checked first because
`FF FE 00 00` also starts with the UTF-16LE marker.
2. Otherwise valid UTF-8 decodes zero-copy as `"UTF-8"`. Pure 7-bit ISO-2022-JP
lands here as ASCII/UTF-8: escape sequences only mean anything after a codec has
been chosen, and unambiguous bytes are never second-guessed.
3. Otherwise `chardetng` guesses over a bounded 64 KiB window and `encoding_rs`
decodes as the guessed codec. The detector's guess is bounded; decoding and
materializing the full input remain linear in its size.

`return_encoding=True` answers `(text, encoding)`, where `encoding` shares
`detect_encoding`'s canonical label vocabulary (`"UTF-8"`, or a WHATWG label such as
`"windows-1252"` / `"Shift_JIS"`) plus the BOM-tier labels `"UTF-16LE"`,
`"UTF-16BE"`, `"UTF-32LE"`, `"UTF-32BE"` that `detect_encoding` itself never
reports (it feeds the whole buffer to the detector, which has no BOM tier) —
always a valid `bytes.decode()` codec name. The two functions are otherwise not
value-equal: on tier 3 `decode_auto` guesses from a bounded 64 KiB window where
`detect_encoding` reads the entire buffer. The default answers just the text.
`tld` is the same optional language hint `detect_encoding` takes, applied only on
the heuristic tier.

Strict mode (the default) raises a real `UnicodeDecodeError`: `.encoding` is the
label the chosen tier reports, `.object` equals the bytes you passed (pyo3
stores a copy of them, the same value CPython's own decoder sets), and
`.start`/`.end` are the failing span in your coordinates, a stripped BOM
included. The BOM tiers carry CPython's exact reason strings
(`"truncated data"`, `"unexpected end of data"`, `"illegal UTF-16 surrogate"`,
`"illegal encoding"`, `"code point in surrogate code point range(0xd800, 0xe000)"`,
`"code point not in range(0x110000)"`, and the UTF-8 shapes); the heuristic tier
reports `"invalid byte sequence"`, because CPython has no single reason for "the
guessed codec rejected these bytes" and the exact span is the information that
matters. `errors="replace"` emits U+FFFD and keeps decoding; an `errors` value
outside `{"strict", "replace"}` raises `ValueError`.

The label reproduces the codec choice only, not BOM stripping: a BOM is always
stripped from the output (there is no flag to keep it), while the stdlib's
`raw.decode(label)` preserves the leading U+FEFF for every label here (`"UTF-8"`,
`"UTF-16LE"`, …) because its decoders only strip a BOM in their `-sig`/BOM-aware
forms. To replay `decode_auto`'s text through the stdlib, decode with the
BOM-aware codecs (`"utf-8-sig"`, `"utf-16"`, `"utf-32"`) or drop one leading
U+FEFF yourself.

Tier 3 follows WHATWG's `encoding_rs` mappings, not CPython's per-codec
malformed-byte tables. For example, `decode_auto(b"hello \x81")` returns
`"hello \x81"` with the label `"windows-1252"`, whereas
`b"hello \x81".decode("windows-1252")` raises `UnicodeDecodeError` for that
undefined byte. The returned label is always registry-valid, but replaying it
through the stdlib is not guaranteed to reproduce tier-3 text or error
behaviour on such bytes.

The argument contract matches the bytes-in surface (exactly `bytes`;
`bytearray`/`memoryview`/`str` raise `TypeError`), and `return_encoding` is a
strict `bool`.

```python
tors.decode_auto(b"\xff\xfeh\x00i\x00")
# "hi"
tors.decode_auto(b"\xff\xfe\x00\x00" + "A".encode("utf-32-le"), return_encoding=True)
# ('A', 'UTF-32LE')
tors.decode_auto("naïve café €".encode("windows-1252"))
# "naïve café €"
```

**Async**: `await tors.aio.decode_auto(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.diff_opcodes`

```python
def diff_opcodes(
    a: str, b: str, *, deadline_ms: float | None = None
) -> list[tuple[str, int, int, int, int]]: ...
```

**Async**: `await tors.aio.diff_opcodes(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

`difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()`'s shape at native speed:
`(tag, i1, i2, j1, j2)` tuples with `tag` in `{"equal", "replace", "delete",
"insert"}`, ranges monotone/contiguous/covering both sides, adjacent delete+insert
merged into `replace` exactly as difflib presents it, indices in Python `str`
(codepoint) units. Character-level, like difflib on `str` operands: that is what
makes difflib the parity oracle; `tors.diff_opcodes_lines` (below) is the
line-level spelling. Exact agreement with
`difflib.SequenceMatcher(None, a, b, autojunk=False)` is pinned on the classes whose
canonical opcode list is forced: verified by difflib's own answer carrying the
canonical single-op shape (pure insert/delete, single-run replace, all-equal,
empty operands); structural validity (the opcodes reconstruct both sides) is
pinned by hypothesis over arbitrary pairs; and the boundary cases where the two
algorithms pick different valid alignments (repeated-flank contexts, where
difflib's longest-match recursion emits a non-minimal insert+delete split and
Myers + run-maximization emits the minimal contiguous change) are documented
and tested, never silent. The four tag strings are interned once per call, so
`op[0] is "equal"` holds exactly as it does for difflib's own tuples.

A third divergence class needs no repeated flanks at all: difflib's default
`autojunk=True` junk-handles every element appearing more than `len(b)//100 + 1`
times once `len(b) >= 200`, dropping it from matching, so past 200 elements the
default-constructor spelling is not the oracle — `SequenceMatcher(None, a, b,
autojunk=False)` is, and tors deliberately keeps the un-heuristic'd answer
(`tests/test_similarity.py` pins the threshold).

`deadline_ms` bounds the superlinear worst case: on hard inputs (few anchorable unique
records: a character-level permutation is the measured shape) the Myers search's work
grows roughly ~n² with size (measured: 50k chars 0.32 s, 1M chars 183.6 s). On expiry the incomplete result is discarded and `TimeoutError` is raised
naming the elapsed cost and the deadline; `None` (the default) is the unbounded diff,
unchanged; a non-positive or non-finite value raises `ValueError` before any work runs
(an enormous-but-finite value is legal: it saturates to "unbounded" rather than
erroring).

```python
tors.diff_opcodes("qabxcd", "abYcd")
# [("delete", 0, 1, 0, 0), ("equal", 1, 3, 0, 2),
#  ("replace", 3, 4, 2, 3), ("equal", 4, 6, 3, 5)]
```

## `tors.diff_opcodes_lines`

```python
def diff_opcodes_lines(
    a: str, b: str, *, deadline_ms: float | None = None
) -> list[tuple[str, int, int, int, int]]: ...
```

**Async**: `await tors.aio.diff_opcodes_lines(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

The line-level spelling of `diff_opcodes`: the same opcode shape, engine, validity
contract, boundary-class divergences, and `deadline_ms` machinery; but the operands
are tokenized as lines (each line keeps its `\n`, the last may lack one) and the
indices address lines, so `a_lines[i1:i2]` slicing reconstructs. Measured on the
12 MiB near-identical pair: 5 line-opcodes and 1.9–2.6 ms walls where the char-level
spelling emits 235 opcodes over 76–88 ms: one call instead of a Python split
round-trip plus the diff.

**The tokenization is `'\n'`-only, not full `str.splitlines()`.** `a_lines`/`b_lines`
must be built as `a.split("\n")`-with-terminators-reattached (equivalently,
`re.split(r"(?<=\n)", a)` with a trailing empty string dropped if `a` ends
in `'\n'`) for the reconstruction contract above to hold: not
Python's `str.splitlines(keepends=True)`, which additionally breaks on `\r`,
`\r\n` collapsed to one line, `\v`, `\f`, `\x1c`–`\x1e`, `\x85`, U+2028 LINE SEPARATOR, and U+2029 PARAGRAPH
SEPARATOR. Text using any of those as its only line terminator (classic Mac
`\r`-only line endings are the realistic case) tokenizes as one line under
`diff_opcodes_lines` where `str.splitlines()` would see several, a real,
measured divergence. `'\n'` is the terminator every
practical document/version-diff pipeline actually uses; the narrower contract is
documented.

```python
tors.diff_opcodes_lines("l1\nl2\nl3\n", "l1\nX\nl3\nl4\n")
# [("equal", 0, 1, 0, 1), ("replace", 1, 2, 1, 2), ("equal", 2, 3, 2, 3),
#  ("insert", 3, 3, 3, 4)]
```

## `tors.replace_many`

```python
def replace_many(text: str, replacements: dict[str, str]) -> str: ...
```

**Async**: `await tors.aio.replace_many(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

Simultaneous multi-pattern replace in one GIL-released native pass, a primitive
CPython does not have: every occurrence of every key is replaced by its value with
`find_patterns`'s exact search semantics.

- **leftmost-longest**: among the keys matching at a position, the longest wins
  regardless of dict order (not `re.sub` alternation's leftmost-first priority);
- **non-overlapping**: the scan resumes at each match's end;
- **never re-scanned**: a value that itself contains a key does not cascade:
  `replace_many("a", {"a": "ba"})` is `"ba"`, not `"baba"`.

The alternatives are all worse: chained `str.replace` calls are N whole-text
GIL-held passes, and `re.sub` alternation is leftmost-first and rescans its own
output. The canonical consumers are redaction and normalization maps. Identity
contract: `replace_many(s, m) is s` exactly when `s` is surrogate-free and
`replace_many(s, m) == s` (no match, net-identity, or the empty dict all return
the original object). Argument contract: `replacements` must be exactly a
`dict[str, str]` (a list/tuple of pairs raises `TypeError`; dict order cannot
matter: pinned); an empty key raises `ValueError("empty pattern")`; lone
surrogates in `text` are neutralized 1:1 to `U+FFFD` at the boundary (so the
result is always valid UTF-8, matching the redaction entry points), while lone
surrogates in replacement keys or values still raise `UnicodeEncodeError`. No
list-shape marshalling class: the return is one string; the GIL-held residue is
the argument walk plus the O(output) marshalling, measured at the ping floor
even on a 1.28M-replacement dense map.

**Output ceiling.** The spliced output's byte size is computed before anything is
allocated — via saturating closed-form length arithmetic on the single-key path
(`str::match_indices`) or a saturating span sum over the automaton matches on
the multi-key path — and refused past **32 MiB** before `try_reserve` with a
catchable `ValueError` naming the refused size and the ceiling — the
documents layer's own byte contract (`DEFAULT_ANYDOC_INPUT_LIMIT`), one
convention for how many bytes is one tors object. The unit is UTF-8 bytes, and no
replacement value is ever truncated mid-character: values are spliced whole or
the call is refused. A sub-ceiling allocation refusal surfaces as the same
catchable `ValueError` (the reservation is attempted with `try_reserve`, never an
uncatchable allocator abort). The ceiling applies before the identity contract's
borrowed return, so a replace whose output would exceed it raises even when the
net effect would be the identity — a >32 MiB "identity" replace is the
amplification shape wearing a disguise. The masked spelling below is
character-count-preserving and has no ceiling (its byte size is bounded, not
preserved — at most 4 × the input's character count, one 4-byte character
per character at worst — so a short key cannot amplify a bounded input into
an unbounded output there).

```python
tors.replace_many("the cat sat in the catalogue", {"cat": "dog", "catalogue": "library"})
# "the dog sat in the library"
```

## `tors.replace_many_masked`

```python
def replace_many_masked(text: str, replacements: dict[str, str], mask: str = "*") -> str: ...
```

**Async**: `await tors.aio.replace_many_masked(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

The length-preserving redaction spelling of `replace_many`: same one-automaton
leftmost-longest, non-overlapping, never-rescanned scan, but each matched span's
character length is never allowed to change. For a matched span of L characters
and its key's replacement value of C characters, exactly one branch fires:

- **C >= L (value at least as long) means truncation**: the value's first L characters
  are emitted; `mask` is never consulted.
- **C < L (value shorter) means padding**: the whole value is emitted, followed by
  `L - C` copies of `mask`.

The replacement value is never ignored: it is truncated or padded to the
matched pattern's own character length, not masked outright. To redact a span
completely, use `""` as the value: the empty value always takes the padding
branch and becomes pure `mask * L`.

```python
tors.replace_many_masked("the cat sat", {"cat": "[REDACTED]"}, "*")
# "the [RE sat"   -- "[REDACTED]" (10 chars) truncates to "[RE" (3 chars); mask unused
tors.replace_many_masked("the cat sat", {"cat": "X"}, "*")
# "the X** sat"   -- "X" (1 char) pads to "X**" (3 chars)
tors.replace_many_masked("the cat sat", {"cat": ""}, "*")
# "the *** sat"   -- empty value pads to pure mask
```

Because every matched span is replaced by exactly as many characters as it
matched, and every non-matching span is copied through untouched, the output's
character count and every non-matching span's offsets equal the input's:
offsets computed before redaction (`find_patterns` spans, word/sentence bounds,
diff opcodes) stay valid against the redacted text. Byte length may still change
(a multibyte value or mask replaces the matched key's bytes); only the
character-unit guarantee is made, which is the unit every offset this crate
reports uses.

`mask` must be exactly one character (`str` of length 1, i.e. one Python
codepoint): a multi-character or empty `mask` raises `ValueError`, including a
visually-single grapheme built from more than one codepoint (e.g. NFD `"e" +
COMBINING ACUTE ACCENT"`, two codepoints, is rejected). The rest of the argument
contract is `replace_many`'s exactly: `replacements` must be a `dict[str, str]`,
an empty key raises `ValueError("empty pattern")`, lone surrogates in `text`
neutralize 1:1 to `U+FFFD` while surrogates in keys, values, or `mask` raise
`UnicodeEncodeError`. Identity contract: `replace_many_masked(s, m, c) is s`
exactly when `s` is surrogate-free and `replace_many_masked(s, m, c) == s` (the
empty dict, no match, or a net-identity mask/truncation/padding all return the
original object).

## `tors.sentence_bounds` / `tors.sentence_bounds_iter`

```python
def sentence_bounds(text: str) -> list[tuple[int, int]]: ...
def sentence_bounds_iter(text: str) -> Iterator[tuple[int, int]]: ...
```

UAX #29 sentence segmentation (rules SB1–SB999) via the same `unicode-segmentation`
tables as the word segmenter: the other segmenter the stdlib lacks. Offsets are
Python `str` indices (`text[start:end]` IS the sentence); per the standard
(SB10/SB11), trailing spaces after a terminator belong to the preceding sentence.
Pinned by a hand-derived rule-cited table (`"3.4"` SB6, `"U.S.A"` SB7, `"etc. and
so on"` SB8, the ideographic `。`, the degenerates) plus structural properties and
list/iter sequence parity. Measured at 12 MiB of prose: 170,037 sentences (~1/22nd
the word count), so the list API's marshalling meets the shared GIL budgets. The
limitations note shared with `word_bounds`: rule-based UAX #29 only, no dictionary
segmentation for spaceless scripts (Thai/Khmer/Burmese/Japanese); ICU4X is the
heavyweight alternative if you need those. Complexity is linear on normal prose,
inheriting upstream `unicode-segmentation`'s SB8 quadratic scan on pathological
long `Close`/`Sp` runs after `.` / `ATerm` (matching the note on
`truncate_to_bounds`, `truncate_to_bytes`, and `truncate_suffix_to_bounds`).

```python
tors.sentence_bounds("One. Two. U.S. stocks fell.")
# [(0, 5), (5, 10), (10, 27)]
```

**Async**: `await tors.aio.sentence_bounds(...)` runs this under
`asyncio.to_thread` (see [Async use](async.md)).

## `tors.sentence_count`

```python
def sentence_count(text: str) -> int: ...
```

`word_count`'s shape over sentences: a single `int`, `O(1)` memory, the whole scan
GIL-released. `sentence_count(t) == len(sentence_bounds(t))`, pinned.

```python
tors.sentence_count("One. Two. U.S. stocks fell.")
# 3
```

## `tors.find_patterns`

```python
def find_patterns(patterns: list[str], text: str) -> list[tuple[int, int, int]]: ...
```

**Async**: `await tors.aio.find_patterns(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

Leftmost-longest, non-overlapping multi-pattern substring search in one GIL-released
native pass: every occurrence of every pattern, reported as `(start, end,
pattern_index)` with `end` exclusive, offsets in Python `str` (codepoint) units:
`text[start:end] == patterns[pattern_index]` for every reported match.

- **leftmost**: a match is reported at the earliest position any pattern matches;
- **longest**: among the patterns matching at that position, the longest wins
  regardless of list order (not regex-alternation leftmost-first priority);
- **non-overlapping**: the scan resumes at each match's end; results come back in
  strictly increasing start order;
- **duplicates report the first index** they occupy in the list.

No stdlib primitive has these semantics (`re` alternation is leftmost-first), so the
contract is proven against a brute-force pure-Python leftmost-longest reference plus
structural validity over hypothesis-generated multi-byte alphabets. Argument contract:
exactly `list[str]` (a tuple raises `TypeError`); an empty pattern string raises
`ValueError("empty pattern")`; an empty list returns `[]` immediately; lone surrogates
raise `UnicodeEncodeError` at the argument boundary.

```python
tors.find_patterns(["cat", "catalogue"], "the cat sat in the catalogue")
# [(4, 7, 0), (19, 28, 1)]
```

## `tors.find_patterns_iter`

```python
def find_patterns_iter(patterns: list[str], text: str) -> Iterator[tuple[int, int, int]]: ...
```

The streaming spelling of `find_patterns`: the whole search (pattern-list walk,
automaton build, scan, byte→char offset conversion) fills an internal buffer under
one GIL-released pass at construction, and each `__next__` holds the GIL only for a
single 3-tuple of ints: the streaming answer to the list shape's O(matches)
tuple-marshalling caveat (~13 ms held per 100k matches in the list shape). Same
match sequence as the list API, pinned to sequence parity.

```python
list(tors.find_patterns_iter(["cat", "catalogue"], "the cat sat in the catalogue"))
# [(4, 7, 0), (19, 28, 1)]
```

## `tors.count_matches`

```python
def count_matches(patterns: list[str], text: str) -> int: ...
```

**Async**: `await tors.aio.count_matches(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

The count spelling of `find_patterns`: the same leftmost-longest, non-overlapping
search answering just the number, with no match vector materialized (the list
spelling would materialize ~250 MiB of matches on a 100 MiB dense corpus just to
answer "how many") and no byte→char offset pass (counting is offset-free).
`count_matches(p, t) == len(find_patterns(p, t))`, pinned. A single `int` return: no
marshalling class at all.

```python
tors.count_matches(["cat", "catalogue"], "the cat sat in the catalogue")
# 2
```

## `tors.contains_unescaped` / `tors.find_unescaped`

```python
def contains_unescaped(haystack: bytes, needle: bytes) -> bool: ...
def find_unescaped(haystack: bytes, needle: bytes) -> int: ...
```

Escape-parity-aware byte search in one GIL-released native pass: an occurrence of
`needle` at byte offset `i` counts only when the maximal run of `\` immediately
before `i` has **even** length (an empty run is even, so an occurrence at offset
0 counts). An odd run means the run's backslash pairs escape each other and the
leftover one escapes the occurrence's first byte — the occurrence is literal
text, not the sequence. `find_unescaped` returns the offset of the first
unescaped occurrence, `-1` when none exists (`bytes.find`'s own sentinel, kept
over `Optional[int]` deliberately: it is the spelling stdlib callers already
branch on); `contains_unescaped` is the boolean spelling of the same question.

The motivating case is JSON, and it is byte-ambiguous by construction: a
serializer (orjson is the measured consumer) renders a real NUL codepoint
(U+0000) as the six-byte escape text `\u0000` and the literal six-character
text of the same spelling as seven bytes (the backslash itself escaped), and
the second contains the first at offset +1 — so a plain substring test answers
"yes" for both. PostgreSQL settles it downstream: a real NUL is fatal in a
`jsonb` column (SQLSTATE 22P05), the literal text is fine, so a pipeline that
binds serialized JSON must know which one it holds before the INSERT — reject
the wrong one and you either refuse legal text or ship a value that fails the
bind. The stdlib's only spelling is find-then-re-parse-the-whole-value-and-
recursively-walk-it; the parity rule answers from the raw bytes directly:

```python
tors.find_unescaped(b'"a\\u0000b"', b"\\u0000")  # 2: the real NUL escape
tors.find_unescaped(b'"a\\\\u0000b"', b"\\u0000")  # -1: the literal text
tors.contains_unescaped(b'"a\\\\u0000b"', b"\\u0000")  # False
```

Contract details, each pinned in tests/test_unescaped_scan.py:

- **The offsets are byte offsets, not `str` indices**: the return indexes the
  `bytes` it was handed — `haystack[i:i + len(needle)] == needle` for every
  answer that is not `-1`. Over multibyte UTF-8 content the byte offset and the
  decoded text's character offset are different numbers (`find_patterns` needed
  a byte→char mapping for exactly this confusion; this API has none, because
  the input is bytes and the contract is byte-space end to end).
- **Rejected hits advance the scan one byte past the hit, not past the whole
  match**, so self-overlapping needles stay correct: the two-byte needle
  `b"00"` in a haystack of one backslash then `000` rejects the hit at 1 and
  finds the overlapping live hit at 2, which a resume-at-match-end scan would
  skip entirely.
- An empty needle raises `ValueError("empty needle")` (it would match at every
  position and has no parity meaning, the `find_patterns` empty-pattern
  rationale); both arguments take exactly `bytes` (`bytearray` / `memoryview` /
  `str` raise `TypeError`, the bytes-in surface's zero-copy immutable-borrow
  contract).
- **No JSON knowledge lives in the functions**: parity is the mechanism;
  "the needle is an escape sequence, so even means live and odd means literal"
  is the caller's reading of it. Any backslash-escaped grammar (printf format
  strings, shell quotes, regex sources) can drive the same scan.

GIL behavior: `utf8_is_valid`'s class exactly — two zero-copy `PyBytes` borrows,
the whole memmem scan plus the per-hit parity walk under one `py.detach`, and
`bool`/`int` returns, so there is no marshalling class at all and no error path
past the empty-needle `ValueError` (raised under the GIL, before the detach).
The 12 MiB pass sits well under the 10 ms heartbeat floor (memchr-class;
≈0.26 ms no-match and ≈0.70 ms over a 72,520-rejected-hit false-positive
corpus — box- and load-dependent figures from the wall cells in
tests/test_unescaped_scan.py, same order as the ≈0.25/≈0.79 ms inline
band in tests/test_gil_release.py), so the heartbeat cells are
ceiling-only. No aio twin: a sub-millisecond call needs no thread hop.

## `tors.utf8_byte_len`

```python
def utf8_byte_len(s: str) -> int: ...
```

The UTF-8 byte length of a `str`: `len(s.encode("utf-8"))` with the copy taken
out. That expression allocates a full `bytes` object, measures it, and throws
it away — pure waste whenever only the count is wanted, which is the shape of
every size cap in front of a store. The motivating sites are a write
path's: argument validation checks idempotency-key and scope byte caps on
every enqueue, and a terminal handler re-encodes a serialized result of
up to 64 KiB (`MAX_RESULT_BYTES`) on every success just to take its
length — a
genuine double pass, the byte count having existed inside the serializer's
output and been discarded by the `.decode()` that produced the `str`.

Fresh vs repeat, stated up front (the cold-lane economics the lane table
pins: cold-encode 4.9 ms | first-call 4.7 ms | warm-encode 196 µs |
cached-tors 0.13 µs at 12 MiB): a terminal fresh `str` per success never
repeats on the same object, so the one-shot lane is encode-parity by
construction — the win there is only the absence of a Python-visible
`bytes` object, not wall time. The wall-time win is repeat counts on the
same object (O(1) cached borrow vs a fresh alloc+memcpy per `encode`)
and every ASCII count (zero-copy alias, flat ~0.1 µs). Memory on every
lane is zero-alloc: one field read off the borrowed `&str` (the chunked
count is the utf16 twin's shape; this twin allocates nothing).

A companion, not a standalone motivation: this ships in the scan family's
binding module as the pinned companion of `contains_unescaped`/
`find_unescaped`, same module and same harness patterns — and honest sizing
says it would not stand alone (a short-string encode is a few hundred
nanoseconds; the win is large inputs and hot paths, where the copy is the
cost — the 64 KiB terminal case is ~0.9 µs of pure alloc+memcpy per success,
the lane table's ASCII 64 KiB expression cell).

The implementation is the standard str borrow, not arithmetic over CPython's
internal UCS storage: pyo3's `to_str` hands the core a Rust `&str`, whose
`len()` IS its UTF-8 byte length — one field read, the mechanism dried into
the language instead of hand-rolled (an unsafe `PyUnicode_KIND`/data walk with
surrogate-pair arithmetic would exist only to avoid one cached materialization).
The cost model that buys, measured — all wall numbers below are
CPython-3.12 calibration-box figures (arm64, release build; re-measure
per target — semantic pins are the contract, timing is not; the full
lane table is in `tests/test_performance.py`):

- **ASCII** (serialized JSON with `ensure_ascii=True` is pure ASCII): compact
  ASCII data is its own UTF-8, so the borrow is a zero-copy alias and the call
  is O(1) with no allocation at all — measured flat ~0.1 µs from 1 KiB to
  12 MiB, against the expression's alloc+memcpy every call (~0.9 µs at 64 KiB,
  ~14 µs at 1 MiB, ~180 µs at 12 MiB).
- **Non-ASCII, first call on the object (a cold UTF-8 cache)**: CPython
  materializes and caches the UTF-8 view on the `str` object (an internal
  cache, not a Python-visible `bytes`), so the first call is O(n) —
  encode-parity in cost class (measured within ~10-20% of a cold encode: the
  same encoder pass plus a malloc plus a second memcpy into the permanent
  cache), with no Python-visible object to allocate and collect. What "cold"
  means, exactly: the cache is filled by the str-in borrow itself — this
  call, or any earlier str-in tors call on the same object — and nothing
  else fills it. `encode` shares the cache but only reads it, so the sharing
  is one-directional: after one `utf8_byte_len`, a subsequent
  `len(s.encode())` on the same 12 MiB object dropped from ~4.9 ms to
  ~184 µs, measured — while a prior `len(s.encode())` does not warm this
  lane at all: the first `utf8_byte_len` after an encode still pays the full
  materialization (measured ~3.8-4.8 ms at 12 MiB on fresh objects, the cold
  class exactly; observed on CPython 3.12 here, expected from the sources
  on 3.12–3.14 — see `docs/cache-proof.md` for the per-version
  `Objects/unicodeobject.c` links — where the encode path reads the cache
  and only the `PyUnicode_AsUTF8AndSize` borrow writes it). Semantic pins
  (same object, same answer) are the contract; timing is not — the cache
  is CPython-internal and the wall cells record it, never assert it.
- **Non-ASCII, repeat calls on the same object**: O(1) — strictly better than
  the expression, which re-copies on every call (measured ~0.1 µs against the
  warm expression's 1.8 µs at 64 KiB and 196 µs at 12 MiB).

```python
tors.utf8_byte_len("café")  # 5: three ASCII bytes + one two-byte é
tors.utf8_byte_len("\U0001f600")  # 4: one astral codepoint, four bytes
# the byte-cap gate a terminal handler spells on every success:
if tors.utf8_byte_len(serialized_result) > 64 * 1024:
    reject()  # over MAX_RESULT_BYTES — no bytes object built to find out
```

Error parity is exact: a `str` holding lone surrogates cannot be UTF-8-encoded,
and the borrow raises CPython's own `UnicodeEncodeError` (pyo3 propagates it
before any tors code runs) — the same exception `encode` raises, attributes
included (`.encoding`, `.reason`, `.start`/`.end`, `.object`, pinned
attribute-for-attribute in tests/test_utf8_byte_len.py); there is no
tors-side error path. The argument takes exactly `str` (`bytes` /
`bytearray` / `memoryview` / `int` raise `TypeError`).

GIL behavior: a single `int` return, no marshalling class — and one honest
difference from the scan twins: the call's only O(n) work is the borrow
itself, which is GIL-held (a non-ASCII object's first call materializes the
UTF-8 view under the GIL; there is no way to fill an object's cache without
it). At 12 MiB that materialization measures ~5 ms, under the 10 ms heartbeat
interval, so the heartbeat cells are ceiling-only; the linear envelope
(~0.4-0.5 ms of GIL hold per MiB) puts a ~200 MiB non-ASCII string at the
100 ms ceiling — the recorded scale guidance for this one heavy lane. No aio
twin: an O(1)-to-borrow call needs no thread hop.

## `tors.utf16_byte_len`

```python
def utf16_byte_len(s: str) -> int: ...
```

The UTF-16 byte length of a `str`: `len(s.encode("utf-16-le"))` with the
2n copy taken out — 2 bytes per BMP codepoint, 4 per astral codepoint (a
surrogate pair). This is the other half of the `len()` → bytes pair
`utf8_byte_len` opens (the maintainer's ask: a util to convert a UTF8/UTF16
python `len()` into bytes for the API, because backend devs need byte caps
for storage and interop). UTF-16 is the code-unit world of JavaScript,
Java, Windows, and .NET — `String.prototype.length` counts UTF-16 units,
and an astral emoji is length 2 there — so column caps (`NVARCHAR`), wire
caps, and interop size checks in that world are UTF-16 bytes, and the
Python spelling of the count allocates and copies the entire 2n `bytes`
object just to throw it away.

The implementation is the utf8 twin's borrow plus derived arithmetic, no
FFI: the standard str borrow hands the core a Rust `&str`, and the core
derives the answer from its UTF-8 bytes — UTF-16 bytes =
`2 * (#codepoints + #astral codepoints)`, where over valid UTF-8
`#codepoints` is the lead-byte count and `#astral` is the count of 4-byte
lead bytes (`matches!(b, 0xF0..=0xF4)` — `0xF5..=0xFF` never occur in a
`&str`, so the closed range fails safe) — one pass of byte-class
arithmetic, no allocation, no per-codepoint decoding (the derivation, its
proof against a `chars()`-based naive count, and the exhaustive boundary
sweep are in `src/scan_impl.rs`). The corners the identity buys: no astral
codepoints means exactly `2 * len(s)` for ALL BMP text — CJK and combining
marks included, where the UTF-8 byte count diverges — pure ASCII means `2 *`
the UTF-8 byte count, and every answer is even. The final doubling is
checked arithmetic that refuses instead of wrapping — and it is
unreachable for real inputs on every width: a `&str` is at most
`isize::MAX` bytes and `#codepoints + #astral` never exceeds one per
byte, so the doubled answer is at most `2 * isize::MAX`, which fits
`usize` on 32-bit and 64-bit alike. The `OverflowError` contract is the
loud refusal if that invariant ever breaks, pinned at synthetic
boundary counts crate-side (the injectable combine unit).

The cost model, measured — all wall numbers below are
CPython-3.12 calibration-box figures (arm64, release build; re-measure
per target — semantic pins are the contract, timing is not; the full
lane table is in `tests/test_performance.py`):

- **Warm lanes, both corpus kinds alike** — the scan is
  representation-independent and the utf-16 expression pays its 2n
  alloc + encode pass on every kind: measured ~2.2 µs at 64 KiB against
  the expression's 8.8-10.4 µs, ~34 µs at 1 MiB against 142-147 µs, and
  ~400 µs at 12 MiB against 1.7-1.8 ms — ratios 0.21-0.26 on every warm
  lane. Repeat counts on the same object stay O(1)-borrow plus the
  detached scan; memory is zero-alloc on every lane (field read plus the
  chunked count, no `bytes` object on any lane).
- **Non-ASCII, first call on the object (a cold UTF-8 cache)**: the
  borrow materializes and caches the UTF-8 view first (the utf8 twin's
  cold class — encode-parity cost, GIL-held, and a prior `encode` does
  not warm it; observed on CPython 3.12 here, expected from the sources
  on 3.12–3.14 — see `docs/cache-proof.md`), then the scan runs
  detached. Measured 376 µs at 1 MiB against the utf-16 expression's own
  cold 146 µs — the one lane the expression wins, because it never
  touches UTF-8 at all; `utf16_byte_len` is NOT recommended for one-shot
  counts of fresh non-ASCII strings. The trade buys every subsequent
  call at 4-5x and the absence of a 2n `bytes` object per call. The
  fresh-object end-to-end bench is the `measured_not_asserted` cell in
  `tests/test_performance.py`.

```python
tors.utf16_byte_len("café")  # 8: four BMP codepoints, 2 bytes each
tors.utf16_byte_len("\U0001f600")  # 4: one astral codepoint, a surrogate pair
tors.utf16_byte_len("東京")  # 4: two BMP codepoints — the UTF-8 count is 6
# a JS/Windows column cap, counted without the 2n copy:
if tors.utf16_byte_len(s) > 280:  # over 140 UTF-16 units: NVARCHAR(140)'s budget
    reject()
```

The surrogate lane is REFUSAL PARITY with the replaced expression, measured
and pinned (a first-draft claim that the stdlib's utf-16-le encode accepts
lone surrogates was wrong — the test battery caught it): the strict
`encode("utf-16-le")` refuses lone surrogates exactly like the utf-8 codec
does ("surrogates not allowed"), so the function refuses the same strings
the expression itself refuses.

> **⚠ Breaking differences from the replaced expression.** The refusal
> decision is parity; the error SHAPE is not:
> (1) `.encoding` is `"utf-8"` (the str-in borrow materializing the UTF-8
> view is the step that fails) where the expression's error says
> `"utf-16-le"` — an encoding-label switch a caller matching on
> `.encoding` will observe;
> (2) on a multi-surrogate run the borrow's `(start, end)` names the
> whole run where the utf-16-le error reports only the first unit —
> a whole-run span vs a first-unit span;
> (3) `errors="surrogatepass"` (one 2-byte unit per lone surrogate, the
> 3-byte WTF-8 spelling in utf-8) is unsupported — no str-argument tors
> function offers a surrogate mode, since every one needs the UTF-8 view
> first.
> Pinned attribute-for-attribute in tests/test_utf8_byte_len.py, the
> byte-len family file (including the `encode("utf-16")` BOM form, which
> answers the le length plus the 2-byte BOM). The argument takes exactly `str` (`bytes` /
`bytearray` / `memoryview` / `int` raise `TypeError`) — it counts a `str`,
not decodes bytes; the decode side of UTF-16 is `decode_utf16`.

GIL behavior: the borrow is the call's GIL-held residue (a non-ASCII
object's first call materializes the UTF-8 view under the GIL — the utf8
twin's class, ~5 ms at 12 MiB, under the 10 ms heartbeat interval), and the
detach carries the real O(n) scan (~0.4 ms at 12 MiB, memchr-class) where
the utf8 twin's detach is nominal around one field read. The heartbeat
cells are ceiling-only; the linear envelope (~0.4-0.5 ms of GIL hold per
MiB) puts a ~200 MiB non-ASCII string at the 100 ms ceiling, the twin's
recorded scale guidance. No aio twin: the GIL-held residue is the borrow
alone, and the scan detaches.

## `tors.CompiledPatterns`

```python
class CompiledPatterns:
    def __init__(
        self,
        patterns: list[str],
        *,
        case_insensitive: bool = False,
        case_fold: Literal["ascii", "unicode"] = "ascii",
        word_boundaries: bool = False,
    ) -> None: ...
    def __len__(self) -> int: ...
    def __repr__(self) -> str: ...
    def contains(self, text: str) -> bool: ...
    def find(self, text: str) -> list[tuple[int, int, int]]: ...
    def find_iter(self, text: str) -> Iterator[tuple[int, int, int]]: ...
    def find_overlapping(
        self, text: str, *, max_matches: int | None = None
    ) -> list[tuple[int, int, int]]: ...
    def count(self, text: str) -> int: ...
    def replace_many(self, text: str, replacements: dict[str, str]) -> str: ...
    def replace_all(self, text: str, replacement: str) -> str: ...
    def replace_many_masked(
        self, text: str, replacements: dict[str, str], mask: str = "*"
    ) -> str: ...
```

The `re.compile()` answer to the per-call automaton build paid by `find_patterns`,
`count_matches`, `replace_many_masked`, and multi-key `replace_many` (single-distinct-key
`replace_many` skips automaton construction and scans with `str::match_indices` directly;
the same `tors.CompiledLemmaDict` pattern, applied to pattern search instead of
lemmatization; see `tors.apply_pipeline`'s docs below): building the Aho-Corasick
automaton is the expensive part of every multi-key search or replace call, and a fixed
vocabulary scanned over many documents (a redaction pipeline, a tagger) otherwise
rebuilds it on every single call for no reason. `CompiledPatterns(patterns)` builds it
once under one GIL-released pass; with default options, every method with a free-function
twin is that function's exact scan minus the automaton build, sharing the compiled
automaton by one `Arc` clone per call. Reuse across calls and threads is sound: the object is logically
immutable, with the lazy overlapping automaton's `OnceLock` providing the only interior
state and serializing its first initialization.
The `*_iter` objects are the opposite: an iterator returned by e.g.
`word_bounds_iter` holds a mutable native cursor, belongs to one thread, and must
not be drained concurrently — a concurrent `__next__` raises `RuntimeError: Already
borrowed` (a clean exception, no corruption); the `Compiled*` classes are the
shareable ones.

With the default case-sensitive options, each method that has a free-function twin mirrors
it exactly: `cp.find(text) == tors.find_patterns(patterns, text)`, `cp.count(text) ==
tors.count_matches(patterns, text)`, and so on. `contains` and `find_overlapping` have no
free-function twin; their contract follows.

`contains(text)` answers the membership question — `cp.contains(t) == bool(cp.find(t)) ==
(cp.count(t) > 0) == bool(cp.find_overlapping(t))` — by stopping at the first match: the
automaton's earliest hit under the default options, the first boundary-valid candidate
under `word_boundaries=True`. It pays for neither the full match list nor the
leftmost-longest resolution.

`find_overlapping(text)` reports every occurrence of every pattern, overlapping ones
included, ascending by `(start, end, pattern_index)`: `find` reports only the
non-overlapping leftmost-longest subset, so `CompiledPatterns(["aa"]).find("aaa")` is
`[(0, 2, 0)]` while `find_overlapping("aaa")` is `[(0, 2, 0), (1, 3, 0)]`. Every `find`
span appears here at the same offsets, duplicates and case-equivalent spellings are still
one canonical pattern reported under its first list index, and `word_boundaries=True`
reports only the boundary-valid occurrences — not their leftmost-longest resolution, so a
valid shorter candidate and a valid longer one at the same start are both reported. The
`MatchKind::Standard` automaton behind it is built on the first `find_overlapping` call,
inside that call's GIL-released pass, and reused by every call after it; with
`word_boundaries=True` the automaton the boundary scan already holds is reused, so no
second one is compiled. A refused match-list allocation raises `MemoryError` (catchable,
not fatal); the answer costs one 3-tuple per occurrence, so a one-character pattern over a
large corpus answers a correspondingly large list.

`find_overlapping(text, *, max_matches=None)` is the same answer under a caller-chosen
budget, the overlap analogue of `CompiledRegex.find_spans`' limit. `None` (the default) is
unbounded and identical to the plain answer; any non-negative `int` or `__index__` int-like
answers exactly that list while the scan holds at most that many occurrences, and refuses
as soon as one more exists, with `ValueError` and `.kind == "match_limit_exceeded"`. The
refusal replaces the answer rather than truncating it: no partial list comes back.
`max_matches=0` is legal and fails closed on the first occurrence, and the budget counts
only the occurrences the configured options report (`word_boundaries=True` filters
candidates before the count). The budget is never preallocated, so `max_matches=10**9`
over a short text costs what an unbounded scan costs instead of reserving the budget. It
follows the crate-wide `__index__` contract: `None`, `int`, or an `__index__` int-like is
accepted; `bool` (including as an `__index__` return value) and values with a missing or
non-`int` `__index__` raise `TypeError`; negative values and values past `usize::MAX` raise
a plain `ValueError` without `.kind`.

`contains`, `find`, `find_iter`, `find_overlapping`, and `count` take the crate-wide
strict `str` boundary (a lone surrogate raises `UnicodeEncodeError`, even on a zero-pattern
fixture), while the three replace spellings stay total via the 1:1 `U+FFFD` neutralization
described in [Lone surrogates](#lone-surrogates).

The two `replace_many*` methods validate
their `replacements` dict at call time (values can change per call; only the pattern
set is fixed at construction): it must key exactly the compiled pattern set, every
compiled pattern paired with a value and no extra keys, or `ValueError` names the
unknown and missing keys. `len(cp)` is the number of patterns passed to the
constructor (duplicates and case-equivalent spellings included).
`replace_all(text, replacement)` is the uniform replacement spelling: the same scan
and splice with one replacement for every compiled pattern, so there is no
`replacements` dict to walk or validate and no value table to build. It applies the
configured options exactly as `replace_many` does and shares its identity contract
(`cp.replace_all(s, r) is s` exactly when `s` is surrogate-free and the answer equals
`s`), its 32 MiB output ceiling (`ValueError` before allocation), and its total
handling of lone surrogates in `text`; a lone surrogate in `replacement` raises
`UnicodeEncodeError`, the replacement values' contract. A refused sub-ceiling output
reservation raises `MemoryError` (the fallible-reservation convention
`find_overlapping` shares, while `replace_many` and `replace_many_masked` keep mapping
every replace refusal to `ValueError`).
Construction takes the same argument contract as `find_patterns`' pattern list
(`list[str]`, non-empty
entries); the empty pattern list compiles successfully (every scan finds nothing) and
then accepts only the empty replacements dict. Immutable once built: there is no way to
add or remove a pattern from an existing `CompiledPatterns`.

`case_insensitive=True` compares ASCII letters without regard to case;
`case_fold="unicode"` (which requires `case_insensitive=True`, otherwise
`ValueError`) additionally applies Unicode simple case folding, so `İ`, `ı` and
`i` are one letter, as are `ſ`/`s`, `K`/`k`, `ẞ`/`ß`, and `Ⱥ`/`ⱥ`. Both modes
deduplicate case-equivalent patterns at construction, so `CompiledPatterns(["Cat",
"cat"], case_insensitive=True)` holds one automaton pattern and reports the first
list index (`0`) for either spelling. Under a case-insensitive mode, replacement keys are compared
through their canonical form: a dict that supplies two distinct spellings for
one compiled pattern (`{"Cat": "X", "cat": "Y"}`) raises `ValueError` rather
than dropping a value by dict order. `repr(cp)` stays `"CompiledPatterns(N
patterns)"` for the defaults and appends the active flags in fixed order
(`case_insensitive=True`, `case_fold='unicode'`, `word_boundaries=True`)
otherwise.

`word_boundaries=True` matches whole words only, the CPython `re` reading
`(?<!\w)LITERAL(?!\w)`: `CompiledPatterns(["C++"], word_boundaries=True)` matches
in `"use C++ here"` but not in `"C++17"`, and `.env` does not match inside
`foo.env`. The test runs on the raw text (not on a case-folded copy), so a
character whose fold changes its word class keeps its raw classification. A
boundary-invalid longer pattern never hides a boundary-valid shorter one:
`CompiledPatterns(["budget", "budget workshop"], word_boundaries=True)` reports
the `budget` of `budget workshopper`, which a filter applied after a
leftmost-longest scan could not do. Boundaries compose with both folding modes.

```python
cp = tors.CompiledPatterns(["cat", "catalogue"])  # pay the automaton build once
for doc in corpus:
    cp.find(doc)  # O(1) automaton reuse per call
cp.contains("no animals here")  # False
cp.replace_many("the cat sat", {"cat": "dog", "catalogue": "library"})
# 'the dog sat'
cp.replace_all("the cat sat", "[REDACTED]")
# 'the [REDACTED] sat'

overlapping = tors.CompiledPatterns(["aa", "aba"])
overlapping.find("aaba")  # [(0, 2, 0)]: leftmost-longest, non-overlapping
overlapping.find_overlapping("aaba")  # [(0, 2, 0), (1, 4, 1)]: both occurrences
overlapping.find_overlapping("aaba", max_matches=2)  # the same list, exactly at the budget
overlapping.find_overlapping("aaba", max_matches=1)  # ValueError: kind 'match_limit_exceeded'
```

## `tors.CompiledRegex`

```python
class CompiledRegex:
    def __init__(
        self,
        pattern: str,
        *,
        case_insensitive: bool = False,
        multi_line: bool = False,
        dot_matches_new_line: bool = False,
        size_limit: int | None = None,
        dfa_size_limit: int | None = None,
    ) -> None: ...
    @property
    def pattern(self) -> str: ...
    def __repr__(self) -> str: ...
    def is_match(self, text: str, *, start: int = 0) -> bool: ...
    def search(self, text: str, *, start: int = 0) -> tuple[int, int] | None: ...
    def find_spans(
        self, text: str, *, start: int = 0, max_matches: int = 100_000
    ) -> list[tuple[int, int]]: ...
    def replace_all(
        self, text: str, replacement: str, *, max_matches: int = 100_000
    ) -> str: ...
```

One caller-supplied pattern compiled once, the `re.compile()` handle for a
pattern that did not come from the same commit as the text it scans. The
engine is Rust's `regex` crate: it refuses backreferences and lookaround at
parse time and guarantees `O(m * n)` time per search (a pattern of `m`
states over `n` characters), which is what makes an untrusted pattern a
bounded cost. Python's `re` accepts those constructs and can be driven into
exponential backtracking by a pattern as short as `(a+)+$`, so
`CompiledRegex` is the surface to reach for when the grammar is data rather
than code: a ticket id shape, a version string, a config-key pattern.

`find_patterns` and `CompiledPatterns` remain the right tools for a fixed
literal vocabulary: they scan many literal strings in one pass and report
leftmost-longest spans, while this surface reads one pattern with full
regular-expression syntax and reports leftmost-first matches, the same
preference order `re` uses (`a|ab` matches `a` in `ab`).

Capture groups are part of the accepted pattern syntax, but this surface does
not expose them: `replace_all`'s `replacement` is always literal, and `$1`,
`$$`, and `\1` are the characters they spell.

`start` is a codepoint offset in `0..=len(text)`. A match never starts before
it, while anchors and word boundaries still see the whole text: `\A` cannot
match at `start > 0`, and `\bchew\b` does not match `eschew` at `start=2`.
It accepts an `__index__` int-like, rejects `bool` with `TypeError`, and
raises `ValueError` with `.kind == "invalid_argument"` for a negative or
out-of-range value.

Empty matches follow the engine's own `find_iter` rule: an empty match at the
position where the previous match ended is not reported, and the scan moves
one character further. Python's `re` reports it instead, so
`CompiledRegex("a*").find_spans("a")` is `[(0, 1)]` while
`re.findall("a*", "a")` is `["a", ""]`. Where no preceding match abuts the
position, empty matches are reported at every character boundary, as usual.

Three other dialect differences follow Rust's `regex` crate rather than
Python's `re`: `$` matches only at the end of the text unless `multi_line=True`
(never before a trailing `\n` as `re` does); `\w` follows UAX #18, so it
includes combining marks such as the `\u0301` in `"a\u0301"` and excludes
non-decimal numerals such as `"²"` (Python's `re` does the reverse); and `\s`
matches Unicode `White_Space`, excluding the ASCII control separators
`\x1c`–`\x1f` that `re` treats as whitespace.

Both methods that walk every match fail closed on `max_matches` (default
`100_000`, valid `1..=2_000_000`): the scan stops as soon as a `(max_matches + 1)`-th
match exists and raises `ValueError` with `.kind == "match_limit_exceeded"`
rather than materializing an unbounded list. Materializing spans in
`find_spans` allocates roughly 170 bytes of Python objects per match (~17 MiB
at the 100,000 default, ~330 MiB peak RSS at the 2,000,000 maximum), whereas
`replace_all` builds no per-match Python object list. `replace_all` also
refuses an output whose UTF-8 size would exceed 32 MiB, before allocating it
(`.kind == "output_limit_exceeded"`), and a refused allocation under that
ceiling raises `.kind == "reservation_refused"` instead of aborting.

`size_limit` and `dfa_size_limit` are ceilings as well as settings. The
default is the documented maximum, 10 MiB of compiled program and 2 MiB of
lazy-DFA cache; a larger value raises `ValueError` with
`.kind == "invalid_argument"` instead of being silently clamped, and `0`
keeps the engine's own meaning. The pattern's own UTF-8 encoding is capped
at 64 KiB before the parser runs (`.kind == "pattern_too_long"`), and the
AST nesting limit is pinned at 250.

Every contract or limit refusal is a `ValueError` carrying a machine-readable
`.kind`: `syntax` (including an unsupported construct or a nesting-limit
violation), `compiled_too_big`, `pattern_too_long`, `match_limit_exceeded`,
`output_limit_exceeded`, `reservation_refused`, or `invalid_argument`. Lone
surrogates in `pattern` or `replacement` raise `UnicodeEncodeError` (a
`ValueError` subclass without `.kind`).

Cost: `is_match` and `search` are `O(m * n)`. `find_spans` and `replace_all`
run up to one search per match, so their worst case is `O(m * n^2)`, the
bound the `regex` crate documents for its own `find_iter`. The compiled
program is reused: every call clones a reference-counted handle over the
same engines, never a rebuild. The object is frozen and safe to share across
threads and calls.

```python
import tors

ticket = tors.CompiledRegex(r"\b[A-Z]{3}-\d{4}\b")
ticket.is_match("fixed in ABC-1234 today")
# True
ticket.search("see ABC-1234 and XYZ-9")
# (4, 12)
ticket.find_spans("see ABC-1234, then DEF-5678")
# [(4, 12), (19, 27)]
ticket.find_spans("see ABC-1234 and DEF-5678", start=10)
# [(17, 25)]
ticket.replace_all("see ABC-1234", "[ticket]")
# 'see [ticket]'
ticket.replace_all("ABC-1234 and DEF-5678", "$1")
# '$1 and $1'      (captures are not exposed: the replacement is literal)

version = tors.CompiledRegex(r"v\d+(?:\.\d+)+", case_insensitive=True)
version.find_spans("V1.2 then v10.20.30")
# [(0, 4), (10, 19)]

repr(tors.CompiledRegex("^x", multi_line=True))
# "CompiledRegex('^x', multi_line=True)"

hostile = tors.CompiledRegex(r"(a+)+b")
hostile.is_match("a" * 200_000)
# False    (linear time; `re` backtracks exponentially on this shape)

tors.CompiledRegex(r"a(?=b)")
# ValueError: ... look-around ... is not supported
tors.CompiledRegex(r"\w", size_limit=45_000)
# ValueError: compiled regex exceeds the 45000-byte size limit; simplify the
# pattern or lower the repetition counts
```

**Async**: there is no `tors.aio` twin. A compiled pattern is usually applied
to many short fields; when one call scans a document-sized text, hop to a
thread (`asyncio.to_thread`) as [Async use](async.md) describes. The native
pass itself releases the GIL, and `find_spans` builds its list in GIL-yielding
chunks on large match lists.

## `tors.CompiledRedactor`

```python

class CompiledRedactor:
    def __init__(
        self,
        rules: Sequence[Mapping[str, Any]],
        *,
        default_replace: str | Mapping[str, Any] | None = None,
        salt: str | None = None,
        max_spans: int | None = None,
        max_input_chars: int | None = None,
        max_rounds: int = 1,
        on_limit_exceeded: LimitExceededAction = "throw",
        overflow_replacement: str | None = None,
    ) -> None: ...
    def __len__(self) -> int: ...
    def scrub(self, text: str) -> str: ...
    def contains(self, text: str) -> bool: ...
    def matched_labels(self, text: str) -> list[str]: ...
    def find_spans(
        self, text: str, *, resolve_overlaps: bool = True
    ) -> list[RedactorSpan]: ...
    def scrub_report(self, text: str) -> RedactorReport: ...
    def scrub_folded(
        self,
        text: str,
        *,
        mode: FoldMode = "nfkc_invisible",
        fold_fullstop: bool | None = None,
        max_chars: int | None = None,
    ) -> str: ...
    def contains_folded(
        self,
        text: str,
        *,
        mode: FoldMode = "nfkc_invisible",
        fold_fullstop: bool | None = None,
        max_chars: int | None = None,
    ) -> bool: ...
    def matched_labels_folded(
        self,
        text: str,
        *,
        mode: FoldMode = "nfkc_invisible",
        fold_fullstop: bool | None = None,
        max_chars: int | None = None,
    ) -> list[str]: ...
    def find_spans_folded(
        self,
        text: str,
        *,
        mode: FoldMode = "nfkc_invisible",
        fold_fullstop: bool | None = None,
        max_chars: int | None = None,
        resolve_overlaps: bool = True,
    ) -> list[RedactorSpan]: ...
```

A declarative redaction spec compiled once and scanned with automaton walks
whose ordinary anchor paths are linear with no heap allocation for the
per-lane memo; cold multi-anchor, multi-step handoff, and nested legacy
empty-header chains are O(N log N), deferred `api_key` owner/fallback
suppression adds its sort/partition factor, compiled strict-auth
candidate-frame canonicalization and suppression in same-stage
strict/companion compositions or allowlisted fused strict presets add their
bounded factor, and conninfo's line container
views cover escape arities `0..=8` (at most 9 `O(N)` builds per line, total
`O(N)` work and retained memory) with `O(log K)` active-container lookup
(stack-inline for a single opener), failing closed above arity 8. Strictly
linear time is not claimed when inline memo span/range/map storage spills to
sorted storage (including the cookie wrapper line index, which spills
`plain_spans` to a sorted `Vec` and `encoded` to a `BTreeMap`, with logarithmic
lookups past inline capacity), or when more than four concurrent strict-tail
keys share one probe bank.
This is the surface for the redaction *a consumer writes
themselves*: an application-specific token format, a path allowlist, a
structured field with a checksum, a metadata key path, where the built-in
rule families (`scrub_log_text`, `scrub_secrets`, `scrub_pii`) do not cover the shape.
The rules are plain mappings (the portable, JSON-shaped spec a config
file or database row can carry; `tors.Rule`, `tors.Seg`, and
`tors.Replace` are typed builders for the same mappings).

The engine is a **closed declarative vocabulary, not a pattern
language**: seven rule kinds backed by linear-time `aho-corasick` + `memchr`
walkers and a dedicated `memmem("://")` URL scanner, with no user regex, no
callbacks, and no backtracking. Every compiled spec scans in linear time in
the input on its non-memo paths, with no heap allocation for the per-lane
memo; cold multi-anchor, multi-step handoff, and nested legacy empty-header
chains are O(N log N) (builtin log rules' anchor-handoff memo populates its
`BTreeMap`s), conninfo's
line-scoped sibling-sequence memo adds its `BTreeMap` log factor, deferred
`api_key` owner/fallback suppression adds its sort/partition factor, and a
compiled same-stage strict-auth composition or allowlisted fused strict preset
canonicalizes and suppresses strict candidate frames; conninfo's line container
views cover escape arities `0..=8` (at most 9 `O(N)` builds per line, total
`O(N)` work and retained memory) with `O(log K)` active-container lookup and
fail-closed behavior above arity 8. Strictly linear time is not claimed when
inline memo span/range/map storage spills to sorted storage (including the
cookie wrapper line index, which spills `plain_spans` to a sorted `Vec` and
`encoded` to a `BTreeMap`, with logarithmic lookups past inline capacity), or
when more than four concurrent strict-tail keys share one probe bank, so an
adversarial near-miss flood cannot make a rule quadratic.
Nine closed pure-Rust validators replace predicate callbacks; a shape
the vocabulary cannot express is a new rule kind with its own pinned
contract, not a new syntax (see [Design and scope](design.md)). Why a
compiled handle is the right shape at all is argued there too: compilation
is where every refusal lives, and it is what lets each stage know its
automaton and its run bounds up front.

`default_replace` is used by rules that carry no `replace` of their own;
`None` means the `"***"` literal. `salt` follows `Replace.token`'s
contract (see [Replacements](#replacements)): `None` resolves to the
frozen domain-separation constant
`REDACTOR_DEFAULT_SALT = "tors/compiled_redactor/v1"`, `""` selects
unsalted digests, and any other string is used literally. `max_spans` is
the runtime redaction budget, charged cumulatively across all rounds of a
scan: under the default `"throw"` policy, past it
the scan raises `ValueError` rather than silently truncating.

`max_input_chars` caps the Unicode scalar values one scan accepts, counted
as a Python character count: a lone surrogate and an astral scalar each count
one. It is checked before the scan runs, so a rule-free redactor enforces it
too, and it bounds input size independently of `max_spans` and any replacement
expansion. `on_limit_exceeded` selects what a scan past a
limit answers. The default `"throw"` raises `ValueError`; `"redact"` answers
fail-closed: `scrub`/`scrub_folded` return `overflow_replacement`,
`contains`/`contains_folded` return `True`, while `find_spans`,
`find_spans_folded`, and `scrub_report` still raise, as do `matched_labels`
and `matched_labels_folded`, because an answer that could not be completed
from the text must never look clean. `overflow_replacement`
defaults to `"***"`, never derived from `default_replace`; because `"***"` is
also the default rule replacement, configure a distinct marker (for example
`"[too long]"`) if callers need to distinguish overflow from a normal
redaction. Configuring `overflow_replacement`
with `on_limit_exceeded="throw"` is refused, and the policy never swallows a
bad argument (an unknown `mode`, `fold_fullstop` without an NFKC mode, or a
bad `max_chars` still refuses first).

Handles are immutable, `Send + Sync`, and hold no data from the text
they have seen, so one compiled spec is shared across threads and calls;
every scan method releases the GIL for its whole native pass.
`scrub` keeps the family's identity contract:
`redactor.scrub(s) is s` when nothing fired, and also when the fired replacements happened to reproduce the input exactly; `contains(s)` still answers `True` in the latter case.

**Rounds.** With the default `max_rounds=1`,
`CompiledRedactor` runs one scan pass and splices all resolved spans once; it
does not re-scan its own output. Each `log:*` builtin scans that pass's input
independently and `CompiledRedactor` resolves overlapping spans within that
pass under the fail-closed rules in [The pipeline](#the-pipeline), and a
`log:`/`secret:`/`pii:` preset does the same for its whole family as ONE
rule. A nested log-builtin candidate that starts at its anchor frame's value
boundary is dropped when an outranking surviving log-builtin candidate fully
covers that anchor frame (name through delimiter/opener) and either covers the
nested candidate whole or ends at a `&` query separator before its fail-closed
tail, matching the canonical pass chain erasing the nested anchor; both
candidates' own filters still run first, so an exempt or rejected outer owner
cannot hide the nested credential. A compiled redactor unions the active
anchor-owning families of all its
compiled builtin rules at compile time and threads that union into each
builtin scan, so separately composed same-stage or multi-stage builtins
preserve each other's valid auth-header anchors just like `log:all`; each
rule keeps its own name, label, stage, priority, replacement, and allowlists,
and a standalone compiled `log:auth_headers` or `log:auth_headers_extended`
keeps the standalone non-regression. A larger `max_rounds` repeats the four
stages over the previous round's
output until a round makes no changing edits (cancelling edits across or within
stages do not count as converged), so a redaction that exposes a later
match converges inside one call; a scan still changing after the last round
raises `ValueError` carrying `.kind == "round_limit_exceeded"`.
`scrub_log_text` applies rules in canonical ordered passes over each pass's
output instead, so multi-rule interactions can resolve differently across the
two surfaces. For example, on `https://u:p@h\nDETAIL:secret` (an escaped
newline) the `log:all` preset reports the userinfo mask and the DETAIL
deletion as two adjacent spans, each receiving the rule's replacement, and
splices both, answering `https://******`, while
`scrub_log_text(..., rules="all")` masks the userinfo first and its next round
deletes the whole remainder, answering `https://***`. When composing built-in
`log:*` rules or the `log:` presets where one redaction can expose another
match, raise `max_rounds`, or use `scrub_log_text` directly: it iterates its
own ordered chain to a fixed point in one call.

`max_rounds` is validated at compile time and must be an `int` in `1..=32`;
`0`, a negative value, and a value past 32 are refused with `ValueError`
(`.kind == "refused"`), while an explicit `None` or a `bool`, `float`, or
`str` value is refused with `TypeError`. On
rounds past the first, an edit whose replacement reproduces its source bytes
is suppressed: a rule re-firing on its own `***`, for example, charges no
additional span or round budget by itself, and no span is reported twice. A
round with no changing edits stops the scan early without paying the
remaining rounds. Under `max_rounds > 1`, when the text is still changing after
`max_rounds` value-changing rounds, one final non-recording confirmation pass
runs, and if it too would change the text the
scan fails closed with `ValueError` carrying
`.kind == "round_limit_exceeded"`, naming the rule and stage still firing
without including matched input bytes: a partly redacted answer is never
returned. A later round's expansion is also bounded by a pre-allocation
growth ceiling, `max(8 * input_bytes, 65536, 2 * first_round_output_bytes)`,
enforced with checked arithmetic before every later round's splice append, so
a rule that keeps doubling its own output is refused at the ceiling instead
of allocating without bound (`.kind == "round_limit_exceeded"` too, naming
the offending rule and stage without including matched input bytes, never a
silent truncation). The growth ceiling and the round budget both route
through `on_limit_exceeded`: `"redact"` answers `overflow_replacement` on
`scrub`/`scrub_folded`, while
`scrub_report`, `find_spans`, and `find_spans_folded` always refuse, because
a report cannot be fabricated from a scan that did not converge. The
single-input methods (`contains`, `contains_folded`, `matched_labels`,
`matched_labels_folded`, and the unresolved `find_spans` /
`find_spans_folded` with `resolve_overlaps=False`) keep reporting on the
original input's coordinates: they inspect the argument, not any later
round's output. `max_input_chars` bounds the input only; intermediate and
final outputs of later rounds are never re-checked against it, though a
folded scan's `max_chars` cap still applies on every refold.

```python
import tors
from tors import Rule

def cascade():
    return [
        Rule.literals("origin", ["PLACEHOLDER"], stage=1, replace="http://b.test"),
        Rule.url("link", replace=tors.Replace.drop()),
    ]

tors.CompiledRedactor(cascade()).scrub("PLACEHOLDER")
# 'http://b.test'   (one pass: stage 1 spells the URL, no pass runs after it)
tors.CompiledRedactor(cascade(), max_rounds=2).scrub("PLACEHOLDER")
# ''                (round 2 redacts the URL the first round exposed)

doubler_rules = [
    {"kind": "literals", "name": "double", "literals": ["a"], "replace": "aa"}
]
doubler = tors.CompiledRedactor(doubler_rules, max_rounds=2)
doubler.scrub("a")
# ValueError: max_rounds exceeded: still changing after 2 rounds (rule "double" in stage 0)
tors.CompiledRedactor(
    doubler_rules,
    max_rounds=2,
    on_limit_exceeded="redact",
    overflow_replacement="[overflow]",
).scrub("a")
# '[overflow]'
```

### The rule mapping

Every rule takes the same common fields:

| field | type | default | meaning |
| --- | --- | --- | --- |
| `kind` | `"builtin" \| "prefix" \| "segment" \| "context" \| "kv" \| "literals" \| "url"` | required | which compiler |
| `name` | `str` (non-empty) | required | the rule's identity in `counts`/`spans` and the `{rule}` template |
| `label` | `str \| None` | `name` | the human label in `spans` and the `{label}` template |
| `priority` | `int` in `-32768..=32767` | `0` | higher wins overlaps |
| `stage` | `int` in `0..=3` | `0` | stages run sequentially, each over the previous stage's output |
| `validator` | one of the nine names, or `None` | `None` | the closed predicate filter (refused on `builtin` and `url`) |
| `allow_prefixes` | `Sequence[str]` | `[]` | exempt candidates whose match starts with one of these (for `kv`, the unquoted value; on `log:api_key_headers` and `log:auth_headers_strict`, a whole-candidate prefix match splits bare comma-OWS list elements so non-exempt elements still redact; max 128) |
| `allow_exact` | `Sequence[str]` | `[]` | exempt candidates whose match equals one of these (for `kv`, the unquoted value; max 128) |
| `allow_case_insensitive` | `bool` | `False` | compare the two allowlists under ASCII case folding (`Bearer`, `bAsIc`, `Token`); `null` is refused, not defaulted |
| `replace` | descriptor (see [Replacements](#replacements)) | `default_replace` | how a surviving match is rendered |

The nine validators are `luhn`, `iban_mod97`, `ipv4`, `us_ssn`,
`us_aba_routing` (the ABA 3-7-1 routing checksum), `us_npi_luhn` (the
80840-prefixed NPI Luhn), `has_digit` (any ASCII digit),
`geo_coordinates` (a `lat, lon` pair inside ±90/±180), and
`calendar_date` (a leap-year-aware `D/M/Y` or `M/D/Y` date). Each
validates the rule's *captured value* when the kind defines one (see
[Captures and `mask_capture`](#captures-and-mask_capture)) and the full
match otherwise.

`geo_coordinates` has one compile-time linearity constraint: a prefix tail,
a context value, or a segment rule's last captured segment (the whole match
when no segment is marked) that can contain `,` must be finite (`max_tail`,
or finite bounds on the runs/parts). Otherwise compilation raises
`ValueError` naming the field to bound. Comma-free captures need no such
bound. So do `kv` captures: a comma-bearing one is quoted (the unquoted
value class stops at `,`), and a quoted capture is the *inner* value of a
quote run, so a scan validates the quote runs it finds rather than a copy
per delimiter — total O(n) bytes. Nested unquoted captures cannot carry `,`
and are answered by one suffix pass.

`allow_prefixes`/`allow_exact` and `validator` are applied to every
candidate **before** overlap resolution. That ordering is the security
property: a dropped candidate is never visible to the overlap pass, so it
cannot suppress another rule's candidate even when it outranks it. For a `kv` rule both read the **unquoted** value (the credential between the
quotes). Non-`kv` allowlists read the whole match (with per-element splitting
for `allow_prefixes` on bare comma-OWS lists in `log:api_key_headers` and
`log:auth_headers_strict`, described below); non-`kv` validators keep the
captured-subspan targeting described above. So
`allow_prefixes=["vault:"]` exempts `password=vault:secret`, while
`allow_prefixes=["password=vault:"]` does not exempt that pair (the full
`key=value` text is not the allowlist subject).

> **Warning**: an exempt `kv` match skips its entire value span, and an
> unquoted value runs until ASCII whitespace (space, `\t`, `\n`, `\r`), `&`, `;`,
> `,`, `"`, or `'` (not `:` or `=`). Because of that,
> `allow_prefixes=["vault:"]` on `password=vault:x:api_key=secret` exempts the
> entire run without re-examining the nested `api_key=secret` pair inside that
> rule. Prefer `allow_exact` or separate rules when untrusted `:`/`=`-adjacent
> text can follow an allowlisted prefix.

Inside one rule the two filters mean different things, and the difference is
deliberate. For `segment` and `kv` rules, an **exempt** match declares a
*region* safe, so its whole span is skipped and nothing nested inside it is
re-examined: `allow_prefixes=["/v1/"]` on a path rule exempts `/v1/file.py`
entirely rather than redacting the `/file.py` inside it. For `builtin`, `prefix`,
`context`, and `literals` rules, an allowlist match skips only that candidate,
so nested candidates of the same rule remain independently judged and enumerable.
For `url` rules, matching is leftmost non-overlapping on the whole URL token, so
exempting an outer URL (via `allow_hosts`, `allow_exact`, or `allow_prefixes`)
skips the entire token, including any URL embedded in its query string.
On `log:api_key_headers` and `log:auth_headers_strict`, `allow_exact` matches
the whole candidate atomically, while `allow_prefixes` splits bare comma-OWS
list elements only when a prefix matches the whole candidate from its start (a
prefix that matches only a later element fails closed and masks the whole
candidate). Once that whole-candidate prefix matches, each non-exempt element
is judged and counted separately in `find_spans`, `counts`, and `max_spans`.
The leading shape of the value decides atomicity: bare-first comma-OWS lists
split, including mixed lists such as `CustomScheme public-a, token=secret`,
whereas quoted values, frame-led bare values, and leading `#auth-param` lists
stay one atomic candidate, exempting whole when matched (including via a
quote-containing prefix such as `CustomScheme "public-`) and masking whole
otherwise. With `allow_prefixes=["CustomScheme public-"]`:

- `Authorization: CustomScheme public-a, secret-b` returns
  `Authorization: CustomScheme public-a, ***`;
- `Authorization: CustomScheme "public-a, secret-b"` does not match the prefix
  and masks whole to `Authorization: ***`;
- `Authorization: CustomScheme public-a=1, secret-b=2` matches as one atomic
  `#auth-param` list: under standalone `log:auth_headers_strict` it stays
  unchanged with 0 spans and empty `counts`, while `log:all` falls back to the
  non-strict `auth_headers` credential-only span and returns
  `Authorization: CustomScheme ***` with one span.

On the `log:auth_headers`, `log:auth_headers_extended`, and
`log:auth_headers_strict` built-ins, the allowlist subject is the emitted
candidate span. `log:auth_headers` and `log:auth_headers_extended` emit a
credential-only span after the scheme prefix for known-scheme and unambiguous
unknown-scheme candidates and stay atomic (so `allow_exact=["tok123"]`
preserves `Authorization: CustomScheme tok123` while
`allow_exact=["CustomScheme tok123"]` does not), while an ambiguous
opaque-shaped unknown-scheme candidate emits one atomic whole-value span from
the scheme word through the credential (for `Authorization: AbcdefGhijKlmnop
token=SECRET` the only subject is `AbcdefGhijKlmnop token=SECRET`).
`log:auth_headers_strict` emits a credential-only span for a known scheme but
one whole-value span for an unknown-scheme candidate (so
`allow_exact=["tok123"]` does not preserve `Authorization: CustomScheme
tok123` there while `allow_exact=["CustomScheme tok123"]` does), and
non-strict list spans are not split into prefix-exempt elements.

On the `log:*` builtin lanes, both allowlists judge each emitted candidate
span of a serialized multi-value header array on its own text (credential-only
for known-scheme and unambiguous unknown-scheme non-strict auth lanes, one
atomic whole-value span for ambiguous opaque-shaped unknown candidates, and
whole-element content for whole-element lanes; `auth_headers_strict` emits
credential-only for known schemes and whole-element for unknown schemes; a
prose element or bare-led comma list can emit more than one span), and each
emitted non-exempt mask span is its own edit in `find_spans`, `counts`, and
`max_spans`.
The same per-span rule applies to `replace`: a literal, template, or `token`
replacement applies to each emitted span separately, and a `token` replacement
digests each matched credential on its own.

A match its **validator**
rejects is always a per-candidate verdict ("this is not the number"): it is
dropped without spending its span, so an overlapping match starting inside it
(such as a 15-digit run whose 16-digit outer match fails Luhn) is still
enumerated and can fire. `kv` reads the same way: an unquoted value runs
past `:`/`=`, so the pairs nested inside a rejected value are enumerated
too. A `segment`, `context`, or `kv` match wholly contained in an earlier
survivor of the same rule is suppressed only when its redaction window is
covered by the earlier survivor's capture (or the survivor redacts its whole
match) and it cannot alter same-value alternative compatibility; otherwise it
survives (visible in `resolve_overlaps=False` and fed to overlap resolution).
A later match that extends beyond the earlier survivor is always enumerated:
same-rule and cross-rule overlaps alike resolve as [The pipeline](#the-pipeline)
step 5 spells. Only an exempt
`segment` or `kv` region spends its whole span during enumeration. A folded
scan applies that exemption within its own lane and never suppresses a match
the raw lane found (see [`scrub_folded`](#scrub_folded)).

**`CharsetSpec`** (a tail/run alphabet): one of the named sets `alnum`,
`alpha`, `digits`, `hex`, `upper_alnum`, `token` (`[A-Za-z0-9_-]`),
`token_dot` (`[A-Za-z0-9._-]`), `base64` (`[A-Za-z0-9+/=]`),
`path_seg` (`[A-Za-z0-9_.-]`), `non_ws_delim` (non-whitespace excluding
`,;"'\``), or `{"chars": str}` for an explicit non-empty ASCII set.

Run lengths (`min_tail`/`max_tail` and the segment run/part bounds) are UTF-8
byte budgets. A maximal cap that lands inside a multibyte scalar backs off to
the previous boundary; a fixed-width run that would split a scalar does not
match. No reported or spliced span can cut through UTF-8.

**`Boundary`**: `"none"`, `"word"` (ASCII `[A-Za-z0-9_]`), `"token"`
(`[A-Za-z0-9_-]`), or `{"exclude": CharsetSpec}` — the charset a
character *may not* be for the edge to count as a boundary (the Warden
path rule's shape: no `:` or digit or `/` before the slash).

**`Seg` descriptors** (a `segment` rule's sequence, or a `context`
rule's value):

- `{"kind": "literal", "value": str, "case_insensitive"?: bool, "capture"?: bool}`
- `{"kind": "run", "charset": CharsetSpec, "min": int, "max"?: int | None, "maximal"?: bool (default `True`), "capture"?: bool}` — `maximal=False` consumes exactly `min` (a fixed-width field); `maximal=True` consumes the whole run up to `max`.
- `{"kind": "delimited", "delim": str (one ASCII byte), "charset": CharsetSpec, "min_parts": int, "max_parts"?: int | None, "min_part_len"?: int, "max_part_len"?: int | None, "trailing_delim"?: bool, "capture"?: bool}` — `part (delim part)*`, the `/seg/seg` path shape.
- `{"kind": "repeat", "item": Seg, "min": int, "max": int (<= 16), "sep"?: str | None, "capture"?: bool}` — an explicit bounded-state repetition (`123 Main Street`'s word run), never a backtracking quantifier.

**Kind `builtin`** — `{"kind": "builtin", "builtin": "log:<rule>" |
"secret:<rule>" | "pii:<rule>" | "<namespace>:<preset>"}`: one of the built-in named rules (or family presets below) of
`scrub_log_text` / `scrub_secrets` / `scrub_pii`, invoked atomically (its
own pass order preserved). A `log:<rule>` builtin applies that rule's
single-round span scanner; it does not run `scrub_log_text`'s outer
fixed-point iteration. This is how a consumer stages a built-in
scrub beside its own rules, and it also gets a built-in's span set back
from `find_spans`. The opt-in log lanes are `log:` builtins like any
other:

```python
import tors
from tors import Rule

worker = tors.CompiledRedactor([
    Rule.builtin("userinfo_full", "log:uri_userinfo_full"),
    Rule.builtin("bearer", "log:bare_bearer"),
])
worker.scrub("connect postgres://worker@db.internal:5432/prod with Bearer status-secret")
# 'connect postgres://***@db.internal:5432/prod with Bearer ***'
```

A namespace preset selects a whole rule family as one builtin, in a strict
1:1 bijection with the exported constants: `"log:default"`
(`LOG_RULES_DEFAULT`), `"log:all"` (`LOG_RULES_ALL`), `"secret:default"`
(`SECRET_RULES_DEFAULT`), `"secret:all"` (`SECRET_RULES_ALL`),
`"pii:default"` (`PII_RULES_DEFAULT`), `"pii:structured"`
(`PII_RULES_STRUCTURED`), and `"pii:all"` (`PII_RULES_ALL`). A preset counts
as ONE rule against the 256-rule budget, attributes every match to the rule's
`name` and `label`, and applies the rule's `allow_prefixes` / `allow_exact` /
`allow_case_insensitive` and `replace` to each match. Each match is judged on
its own text, so exempting a composite value does not exempt what is nested
inside it: with `allow_exact=["u:p"]` the `log:all` preset still redacts the
password in `https://u:p@h`, and a `pii:*` preset whose earlier stage exempts a
match still redacts the later stage's match inside it. Invented aliases such as
`"log:none"`, `"secret:structured"`, or the bare `"default"` are refused by
every surface. A log preset scans each round's stage input once; it does not
run `scrub_log_text`'s ordered chain or its fixed-point rounds. The PII presets
retain the PII pipeline's own internal pass ordering.

```python
import tors
from tors import Rule

family = tors.CompiledRedactor([
    Rule.builtin("log", "log:all"),
    Rule.builtin("secrets", "secret:all"),
    Rule.builtin("pii", "pii:all", allow_exact=["public@example.com"]),
])
family.scrub("Bearer status-secret card 4111111111111111")
# 'Bearer *** card ***'
```

A composed redactor shares active owner anchors across all of its builtin
rules, whether they are in the same stage or in different stages:

```python
import tors
from tors import Rule

same_stage = tors.CompiledRedactor([
    Rule.builtin("auth", "log:auth_headers"),
    Rule.builtin("keys", "log:api_key_headers"),
])
same_stage.scrub("Authorization: Bearer x-api-key: secret123")
# 'Authorization: Bearer x-api-key: ***'

staged = tors.CompiledRedactor([
    Rule.builtin("auth", "log:auth_headers", stage=0),
    Rule.builtin("cookie", "log:cookie_headers", stage=1),
])
staged.scrub("Authorization: Bearer Cookie: sid=secret123")
# 'Authorization: Bearer Cookie: ***'

standalone = tors.CompiledRedactor([
    Rule.builtin("auth", "log:auth_headers"),
])
standalone.scrub("Authorization: Bearer Cookie:sid=secret123")
# 'Authorization: Bearer ***'  (standalone compiled auth keeps the non-regression)

tors.CompiledRedactor([Rule.builtin("all", "log:all")]).scrub(
    "Authorization: Bearer Cookie: sid=secret123"
)
# 'Authorization: Bearer Cookie: ***'  (log:all preserves active owner anchors)

tors.CompiledRedactor([
    Rule.builtin("all", "log:all", allow_exact=["secret123"]),
]).scrub("Authorization: Bearer x-api-key: secret123")
# 'Authorization: Bearer x-api-key: secret123'  (allow_exact exempts the secret)

tors.CompiledRedactor([
    Rule.builtin("all", "log:all", allow_exact=["x-api-key:"]),
]).scrub("Authorization: Bearer x-api-key: secret123")
# 'Authorization: Bearer x-api-key: ***'  (anchor stays, secret still masks)
```

When a stage contains both a strict auth builtin (`log:auth_headers_strict` or
`log:all`) and a builtin that selects basic or extended auth without owning
strict (`log:auth_headers`, `log:auth_headers_extended`, or `log:default`),
a companion candidate is suppressed only after each rule's own allowlist and
validator filters, and only when it lies in a strict-owned header frame with a
surviving strict candidate or is completely covered by a surviving strict
candidate; an uncovered companion prefix or suffix survives, so an exempt
strict rule cannot hide an independent companion's match.

**Kind `prefix`** — a marker set plus a charset-bounded tail:
`prefixes` (non-empty), `min_tail` (>= 1, builder default 8),
`max_tail` (default unbounded), `maximal` (default `True`),
`tail_charset` (default `"token"`), `case_insensitive` (default
`False`), `left_boundary` (default `"token"`), `right_boundary` (default
`"none"`), `escape_carveouts` (default `False`; admits a marker past a
failed left boundary when an escape sequence ends right before it,
`%2Fsk-…`).

**Kind `segment`** — `segments` (1..=16), `case_insensitive` (default
`False`), `left_boundary`/`right_boundary` (default `"word"`).

**Kind `context`** — `phrases` (non-empty), `value_segments` (1..=16),
`sep_chars` (default `" \t:#-."`, must contain no `\n` or `\r`),
`max_sep_bytes` (default 8, `1..=32`), `case_insensitive` (default
`True`), `left_boundary`/`right_boundary` (default `"word"`),
`redact_target` (`"value"` default, or `"full"`). At least one
separator byte is required (a zero-separator context is a `prefix`
rule, and would match `mrnabc` as readily as `mrn abc`).

**Kind `kv`** — `keys` (non-empty), `key_match` (`"exact"` default, or
`"segment"`/`"substring"`), `separators` (default `"._-"`, used by
`segment` key matching and, under `separator_equivalence`, by `exact` key
matching), `anchors` (default `("query", "conninfo")`;
any of `"query"`, `"conninfo"`, `"json"`, `"header"`), `allow_spaces`
(default `False`; optional horizontal bytes around `=`/`:`),
`quote_modes` (default `("single", "double", "unquoted")`; any of
`"single"` (`'…'`), `"double"` (`"…"`), `"json_escaped"` (`"…"`, or the
repr-escaped `\"…\"` / `\'…\'`), `"libpq_single"` (libpq `'…'` with `''`
doubling), `"unquoted"`), `case_insensitive` (default `True`),
`split_camel_case` (default `False`), `separator_equivalence` (default
`False`), `case_fold` (default `"ascii"`), and `preserve_key` (default
`True`). The scanner walks the delimiters once with
`memchr2(b'=', b':')`: `exact` and `segment` resolve the longest registered
key ending at the delimiter, falling through to a shorter suffix when the
longer one starts inside a word, while `substring` searches the bounded
enclosing key token leftmost-longest so sensitive stems match at any offset
(prefix, middle, or suffix) while staying strictly linear in the text however
many keys are configured. An anchor judges the start of the enclosing key
token. For `segment` this is the whole path joined by `separators`. For
`substring` it is the whole run of ASCII key characters (`[A-Za-z0-9_.-]`)
plus any non-delimiter characters present in the registered `keys` (under both
`case_fold="ascii"` and `case_fold="unicode"`), and when `case_fold="unicode"`
is set it also includes Unicode characters whose simple case fold matches a
non-delimiter character in `keys`, so `?api_key=1` and `?keyspace=1` are
anchored at the `?`, not at an inner byte.

The key lookup itself is `CompiledKeyMatcher`'s engine, asked the
delimiter-shaped question, so `split_camel_case`, `separator_equivalence`, and
`case_fold` follow its validation and canonicalization rules: under
`separator_equivalence`, a registered `api_key` resolves whole-key spellings
`api-key` and `api.key` in `key_match="exact"`, while prefixed spellings such
as `x-api-key` and `x.api.key` require `key_match="segment"` (in `exact` mode,
a preceding `.`, `_`, or `-` byte remains part of the key word rather than
opening a left boundary); `userApiKey` resolves it in `key_match="segment"`
when `split_camel_case` and `separator_equivalence` are both on; and
`paſsword` resolves `password` under `case_fold="unicode"`. A `kv` rule
inherits neither the standalone matcher's key-count cap nor a second spec-byte
charge. `split_camel_case` needs `key_match="segment"`,
`separator_equivalence` needs `key_match="exact"` or `key_match="segment"`,
and `case_fold="unicode"` needs `case_insensitive=True`; segment matching
permits empty `separators` only when `split_camel_case` is on. One `kv` rule's
keys keep the redactor-wide `MAX_SPEC_BYTES` budget. For legacy compatibility,
`segment` matching with ASCII folding and no `separator_equivalence` reads the
left-boundary `separators` literally: `xSkey=1` does not match `key` with
`separators="s"`. In `segment` matching, Unicode folding or
`separator_equivalence` uses the shared folded separator set instead.

Replacement geometry stays anchored to the matched key span:
`preserve_key=False` and `Replace::Drop` start at the matched key substring
(`?api_***`, `?***`).

A `kv` value is parsed quote-preserving: the resolved span covers the whole
`key = value` pair (so the span report still names what matched), while the
capture, `validator`, `allow_prefixes`/`allow_exact`, and a `preserve_key=True`
literal/template/token replacement all target only the value **between** the quotes. The quotes,
key, delimiter, and spacing are frame. When several configured quote modes
parse the same start, the longest full value wins (so `libpq_single`'s
`'my''pass'` is not cut short by `single`). An empty quoted value is never a
candidate, so `{"password": ""}` stays byte-identical.

**Kind `literals`**: `literals` (non-empty, and every entry non-empty),
`case_insensitive` (default `False`; ASCII letters only; explicit `None`/`null`
is refused rather than defaulted), and
`left_boundary`/`right_boundary` (default `"none"`). This is the rule for a
dynamic runtime set of literal strings (known secrets, hostnames, customer
identifiers), compiled into one `aho-corasick` automaton pinned to the
contiguous NFA. One rule covers the whole set: raising a set to 400 spellings
is 400 literals, not 400 rules against the 256-rule cap. The set is charged
against `MAX_SPEC_BYTES` exactly as written, before duplicates are removed,
so a config that only fits after deduplication is still refused.

A literal rule defines no capture, so `replace.mask_capture` is refused on it
like on a `builtin`. The allowlist and validator read the literal's whole
match, and both are non-consuming: a rejected or exempted longer literal
leaves a shorter literal nested inside it enumerable, so exempting `foo_bar`
does not exempt the `foo` inside it. At one start position the scan presents
the longest literal first, so a shorter literal nested inside a longer one is
suppressed rather than reported beside it: with `"foo"` and `"foo_bar"`
configured, `"foo_bar"` reports one span. Only the active window of starts is
buffered, bounded by the longest literal. Candidate enumeration is
output-sensitive: a heavily nested set can report many literals at one
position, increasing per-position work even though the horizon bounds buffered
starts. Two literals that partially overlap, say `"foo_bar"` and `"bar_baz"`
on `"foo_bar_baz"`, resolve as a fail-closed union under
[The pipeline](#the-pipeline), since literal matches are never same-value
alternatives.

**Kind `url`**: `schemes` (1..=32 RFC 3986 scheme spellings, at most 64
ASCII bytes each, matched ASCII-case-insensitively, lowercased and deduplicated;
default `("http", "https")`) and `allow_hosts` (0..=128 host patterns; default
none). The match is the whole RFC 3986 ASCII URL token, from the scheme's
first byte through the path, query, and fragment, so a URL is redacted or
exempted as one token and the scanner stays a linear `memmem("://")` walk
with no regex anywhere in it. The token boundary is prose-aware: a `#fragment`
joins the match directly, a stray `%` that is not a valid escape fails closed
into the match, balanced brackets are preserved inside the URL, trailing
sentence punctuation is left behind, and the scan stops at the first non-ASCII
scalar or backslash `\` rather than decoding JSON escapes. In particular,
`\/`-escaped URL tokens such as `https:\/\/api.test\/v1?token=SECRET` carry no
literal `://` and are not detected; decode or normalize JSON escapes before
scanning, or pair `Rule.url` with `Rule.kv` or secret rules. Because the
scanner is RFC 3986 ASCII-only, an unescaped non-ASCII IRI such as
`https://de.example/wiki/München?token=SECRET123` truncates before `ü` and
leaves any trailing `?query` or `#fragment` unredacted. Scanning with
`scrub_folded(..., mode="ascii_printable")` recovers non-ASCII scalars inside
an ASCII host label and any non-ASCII URL that carries a path, query, or
fragment (including `https://ü.example/x?token=SECRET123` and
`https://例え.jp/reset?token=SECRET123`), while bare non-ASCII host-only URLs
without a component (such as `https://例え.jp`) drop to a host-only shape
without a component and are not matched; percent-encode IRIs per RFC 3986
before scanning or pair `Rule.url` with `Rule.kv` or secret rules to cover
every IDN shape.

```python
import tors
from tors import Rule

redactor = tors.CompiledRedactor([Rule.url("link")])
redactor.scrub("GET https://example.com/a?b=1#c then http://other.test/x")
# 'GET *** then ***'
redactor.scrub("http://a.test/x ftp://b.test/y https://c.test/z")
# '*** ftp://b.test/y ***'   (the default schemes are http and https)
```

`allow_hosts` names the hosts whose URL tokens stay in the clear. An entry is
an exact hostname (ASCII-case-insensitive, one optional trailing FQDN dot
normalized), an IPv4 or IPv6 address compared by address value, or a leading
`*.domain` wildcard that matches one or more whole subdomain labels and never
the bare domain. Four boundaries are fixed and not configurable:

- **userinfo is never exempt.** A URL carrying `userinfo@` is always
  redacted, even when its host is on the list, so a credential cannot ride an
  allowlisted host.
- **folded scans judge the host on the original text.**
  `scrub_folded` evaluates `allow_hosts` against the original stage text, so
  an invisible character that the fold would splice into the host name cannot
  borrow an exemption.
- **non-canonical or rejected authorities and empty ports fail closed.** A
  percent-encoded or otherwise non-canonical ASCII host spelling (a `%2e`
  lookalike, sub-delim host, or repeated trailing dot), an empty RFC 3986 port
  before `/`, `?`, or `#`, non-framing authority residue, or a rejected host
  shape, invalid bracketed literal, or empty host followed by a component
  (`/`, `?`, `#`) or non-framing residue is never matched against `allow_hosts`;
  the whole URL token is redacted. Bare or prose spellings without a component
  (such as `https://`, `https://, next`, `https://.`, `https://.invalid`, or
  `https://[:::]`) remain unmatched.
- **an exemption covers the whole matched token.** Matching is leftmost
  non-overlapping on the whole URL token: allowing an outer URL's host keeps
  the entire token in the clear, including any second URL embedded in its
  query string, and redacting that outer token redacts the embedded URL with
  it.

```python
internal = tors.CompiledRedactor([
    Rule.url("link", allow_hosts=["docs.example.com", "*.internal.test"]),
])
internal.scrub("see https://docs.example.com/a?b=1 now")
# 'see https://docs.example.com/a?b=1 now'   (exact host, in the clear)
internal.scrub("see https://a.b.internal.test/x now")
# 'see https://a.b.internal.test/x now'      (the wildcard spans subdomains)
internal.scrub("see https://internal.test/x now")
# 'see *** now'   (the wildcard never matches the bare domain)
internal.scrub("see https://admin:hunter2@docs.example.com/ now")
# 'see *** now'   (userinfo is never exempt)
internal.scrub("see https://docs.example.com.evil.com/x now")
# 'see *** now'   (a suffix spoof is a different host)
```

There is no capture and no generic validator to apply to a whole URL, so a
`url` rule refuses `validator`, a `capture` field, and
`Replace.mask_capture()` at compile time; use `allow_exact` for one reviewed
credentialed URL instead.

### The pipeline

Every scan runs the stages `0`, `1`, `2`, `3` in order, each over the
previous stage's *output*, and within a stage:

1. generate candidates for every rule in that stage;
2. drop empty spans;
3. apply `allow_exact`/`allow_prefixes` (to a `kv` value, otherwise to the
   whole match, with `allow_prefixes` splitting bare comma-OWS list elements
   on `log:api_key_headers` and `log:auth_headers_strict` when a prefix
   matches from the candidate's start) and a `url` rule's `allow_hosts`;
4. apply the rule's validator;
5. resolve overlaps — highest `priority`, then longest original span,
   then earliest start, then lowest rule index, then longest capture;
6. splice once.

Overlapping candidates within one stage are grouped by their provisional match
union `[min(start)..max(end)]` and inherit the winning rule's name, label, and
replacement, incrementing only the winning rule's count.

Two narrow same-value cases resolve as alternative recognizers for one field
and emit the winning candidate's own match geometry:

- every candidate in the cluster is a `context` rule with
  `redact_target="value"` and a non-empty value capture, and all share the same
  value start; or
- every candidate in the cluster is a capture-targeting `kv` rule
  (`preserve_key=True` or `mask_capture`, excluding `drop`) and all share the
  exact same non-empty value capture and closing boundary.

Cluster membership still follows the provisional union, so any incompatible
candidate overlapping even a losing alternative's tail joins the cluster and
reverts the entire cluster to the ordinary fail-closed union. For same-value
`context` alternatives, the ranked winner determines the redacted value extent
(at equal priority with the same anchor the longer match still wins; a
higher-priority shorter alternative intentionally leaves any loser-only tail
outside the edit).

A folded scan adds provenance to these rules. A fold-only candidate (no raw
provenance) never forms a same-value alternative with a raw-lane or projected
obligation, so any such mixed cluster falls back to the fail-closed union. A
projected raw-shadow obligation keeps its authority when it outranks a
competing candidate; a candidate that displaces it must cover the obligation's
capture. At equal priority, a fold-widened alternative whose geometry changed
under folding may replace the raw winner only when its capture covers the
losing capture; higher priority still outranks geometry.

Except for the nested log-builtin anchor suppression above, every other overlap
uses the fail-closed match union `[min(start)..max(end)]`.
A frame-preserving winner keeps its capture window only when the union did not
expand past the winner's own bounds and every non-empty losing candidate's
redaction window lies inside the winner's capture (or matches the winner's
exact full span as an exact same-span full-match override against a non-empty
capture; that override applies only to a candidate from the same lane and
never to a projected obligation). Otherwise the
entire union is redacted whole: a `Token` replacement digests the whole merged
slice, and `mask_capture` masks the whole union rather than preserving an
incomplete frame.

### Captures and `mask_capture`

A rule defines at most **one** capture sub-span inside its match, and
that is what `mask_capture` preserves a frame around:

- `prefix` — the tail after the matched prefix (`sk-abc12345` with
  `mask_capture` becomes `sk-***`);
- `context` — the value segments after the trigger and separator
  (`Bearer secret1234567890` becomes `Bearer ***`);
- `kv` — the value after the delimiter, with its surrounding quotes and
  any spaces kept as frame. The capture is the **unquoted** value, so
  `password=hunter2` becomes `password=***`, `{"password": "hunter2"}`
  becomes `{"password": "***"}`, and `pwd = 'my''pass'` becomes
  `pwd = '***'`. An empty quoted value (`""`, `''`) has no credential and
  is left untouched;
- `segment` — the span of the single segment marked `"capture": true`
  (two marked segments are refused at compile time). A nested `repeat` item
  may not carry the flag; mark the `repeat` itself instead;
- `builtin` — no capture at all, so `mask_capture` on a `builtin` rule
  is refused at compile time;
- `literals`: no capture at all, so `mask_capture` is refused there too;
- `url`: no capture either (a whole URL has no sub-span to frame), so
  `mask_capture` is refused on it as well.

### Replacements

```python
{"mode": "literal", "value": str}    # a bare str is shorthand for this
{"mode": "template", "template": str}
{"mode": "token", "prefix": str | None}
{"mode": "drop"}
{"mode": "mask_capture", "mask": str}   # mask defaults to "***"
```

`template` substitutes only `{label}` and `{rule}`; any other `{...}` is
a `ValueError` at compile time. `drop` emits nothing (for a `kv` rule it
removes the pair from the key's first byte through the value's end, including
any closing quote; `preserve_key=False` does the same for a
literal/template/token replacement). `token` emits
`<prefix>~<first 12 lowercase hex chars of sha256(salt || matched)>`, or
`~<12hex>` when no prefix is given; the digest is domain-separated by
`salt` exactly as below. A `kv` `token` with `preserve_key=True` digests the
unquoted value. `mask_capture` preserves the match frame and replaces only the
capture, so `kv`'s `password=hunter2` becomes `password=***` and
`{"password": "hunter2"}`
becomes `{"password": "***"}` while the key and quotes survive. On the
`log:*` builtin lanes, each emitted span of a serialized multi-value header
array receives the rule's replacement independently (known-scheme auth lanes
and unambiguous unknown-scheme non-strict candidates keep their scheme prefix
and replace only the credential, while ambiguous or strict unknown-scheme
candidates replace the whole value), so a `token` replacement yields a distinct
digest per matched credential.

`Replace.token`'s salt spellings, pinned as golden digests (the match is
`secret1234567890`, prefix `tok`):

```python
import tors

tors.CompiledRedactor([
    tors.Rule.prefix("token", ["secret"], min_tail=6, replace=tors.Replace.token("tok")),
]).scrub("secret1234567890")
# 'tok~a53aa2d1d971'   (salt=None: the frozen REDACTOR_DEFAULT_SALT)
tors.CompiledRedactor([
    tors.Rule.prefix("token", ["secret"], min_tail=6, replace=tors.Replace.token("tok")),
], salt="").scrub("secret1234567890")
# 'tok~23f4d99f562b'   (salt="": unsalted digest)
tors.CompiledRedactor([
    tors.Rule.prefix("token", ["secret"], min_tail=6, replace=tors.Replace.token("tok")),
], salt="custom").scrub("secret1234567890")
# 'tok~571dab0e0062'   (an explicit salt is used literally)
```

### Budgets

Compile enforces: at most 256 rules, at most 64 KiB of total rule-spec
text (counting `overflow_replacement`),
at most 16 segments per rule including nested `repeat` items (and at most 16 `repeat` repetitions),
at most 32 separator bytes, at most 128 allowlist entries per field, and
non-empty names, prefixes, phrases, keys, literal entries, and allowlist entries. Every
str-sequence argument is extracted with the bounded walk (a bare `str`
is refused: it is structurally a sequence, and splitting it into
characters is never what the caller meant). Runtime enforces
`max_spans`, `max_input_chars`, each folded call's `max_chars`, and the
multi-round round budget and growth ceiling (the Rounds paragraph above).
`max_spans` counts edits applied to the scan's output (including raw-lane
detections and projected obligations applied to a folded scan's output; the
raw shadow's own splices are not charged), while `max_input_chars` caps the
input's scalar count and the growth ceiling bounds later-round expansion on
both lanes. A serialized multi-value header array charges one edit per emitted
mask span, so `max_spans=1` refuses a two-element direct-element array such as
`{"x-api-key": ["a", "b"]}` with `span_limit_exceeded`. Invalid
arguments raise `ValueError`/`TypeError`; an exceeded budget follows
`on_limit_exceeded`, and no scan silently truncates.
Every `ValueError` raised by `CompiledRedactor` carries a machine-readable
`.kind` attribute: `"refused"` for spec/option refusals,
`"span_limit_exceeded"` when `max_spans` is exceeded, `"char_limit_exceeded"`
when a folded scan exceeds `max_chars`, `"input_limit_exceeded"` when the
text reaches past `max_input_chars`, or `"round_limit_exceeded"` when a
multi-round scan does not converge within `max_rounds` or a later round
passes its growth ceiling.

```python
import tors
from tors import Rule, Seg, Replace

tors.CompiledRedactor([Rule.prefix("p", ["sk-"], min_tail=4) for _ in range(300)])
# ValueError: CompiledRedactor() rules must hold at most 256 entries
tors.CompiledRedactor([Rule.builtin("b", "log:jwt_tokens", replace=Replace.mask_capture())])
# ValueError: rule 0 (b): mask_capture requires a rule that defines a capture ...
tors.CompiledRedactor([Rule.context("c", ["dob"], [Seg.digits(8)], sep_chars=" \n")])
# ValueError: rule c: sep_chars must not contain a newline or carriage return
tors.CompiledRedactor(
    [Rule.prefix("p", ["sk-"], min_tail=4)], max_spans=1
).scrub("sk-aaaa sk-bbbb")
# ValueError: max_spans exceeded: more than 1 redactions
```

### Limits and overflow

`max_input_chars` bounds each scan's input in Unicode scalar values
(independent of `max_spans` and replacement expansion), and
`max_spans` counts edits applied to the scan's output (on a folded scan, every
applied edit including raw-lane detections and projected obligations, while
the raw shadow's own splices are not charged); raw-shadow work is bounded by
`max_input_chars` and the multi-round growth ceiling instead. `on_limit_exceeded` chooses between
refusing and answering fail-closed. Because
the default `overflow_replacement` `"***"` is also the default rule
replacement, configure a distinct marker (such as `"[too long]"`) if callers
need to distinguish overflow from a normal redaction. A
report can never be fabricated from a text the scan did not examine, so the
span reports and the label classifications raise under either policy:

```python
import tors
from tors import Rule

budgeted = tors.CompiledRedactor(
    [Rule.prefix("sk", ["sk-"], min_tail=4)],
    max_input_chars=8,
)
budgeted.scrub("sk-abc12")
# '***'
budgeted.scrub("sk-abc123")
# ValueError: max_input_chars exceeded: more than 8 characters
budgeted.contains("sk-abc123")
# ValueError: max_input_chars exceeded: more than 8 characters

closed = tors.CompiledRedactor(
    [Rule.prefix("sk", ["sk-"], min_tail=4)],
    max_input_chars=8,
    on_limit_exceeded="redact",
    overflow_replacement="[too long]",
)
closed.scrub("sk-abc123")
# '[too long]'
closed.contains("sk-abc123")
# True
closed.find_spans("sk-abc123")
# ValueError: max_input_chars exceeded: more than 8 characters
len(closed.scrub("\U0001f510" * 8))
# 8   (eight scalar values fit, though they are sixteen UTF-16 code units)
closed.scrub("\U0001f510" * 9)
# '[too long]'
```

### Methods

`scrub(text)` returns the redacted string (the original object whenever the
final output equals the input, whether no rule fired or its replacements
reproduced it). `contains(text)` is the fire-predicate boolean: outside a
same-stage strict-auth composition (`log:auth_headers_strict` or `log:all`
alongside `log:auth_headers`, `log:auth_headers_extended`, or `log:default` in
the same stage) it stops at the first surviving span rather than building the
output; in that composition it collects candidates first so post-filter
subsumption can decide which companion candidates survive. It is still fallible:
under `on_limit_exceeded="throw"` an input past `max_input_chars` raises rather
than answering `False`. `find_spans(text)`
returns `RedactorSpan` records (`{"start", "end", "rule", "label"}`, the
TypedDict re-exported as `tors.RedactorSpan`) in **codepoint**
indices of the input, ordered by start; `resolve_overlaps=False` reports
every rule's surviving candidates against the input with no stage
splicing (the diagnostic view), while the default replays the staged
pipeline and maps each span back to input coordinates. Overlap resolution is
per stage, so cross-stage spans can overlap in input coordinates, and a
later-stage match contained in or extending across an earlier replacement maps
through that replacement's full source span, never an empty range. `scrub_report`
returns a `RedactorReport` (`{"text", "counts", "spans"}`; `tors.RedactorReport`),
all three keys present every
time: `text` is exactly `scrub`'s output, `counts` is the per-rule
redaction count (absent rules omitted, only winners counted), and
`spans` is the same list `find_spans` returns. `scrub_folded` is the
fold-then-detect-then-splice path, below; `contains_folded` is its fire
predicate, answered without building the output, and `find_spans_folded`
reports the spans that scan replaces. `matched_labels` is the classification:
the labels of the rules that fire, with no span list and no counts.

A `str` holding lone surrogates is total input for every method: each
surrogate is neutralized 1:1 to `U+FFFD` at the argument boundary, so
`scrub`/`contains`/`find_spans`/`scrub_report`/`matched_labels` work over the
replacement (an
ordinary printable character to a raw scan — a rule class wide enough to
contain it redacts it with the rest of its run — and its spans are exact
argument character indices), while
`scrub_folded`/`contains_folded`/`find_spans_folded`/`matched_labels_folded`
apply the selected mode's surrogate handling (see
[Lone surrogates](#lone-surrogates)). Rule specs and `salt=` stay strict.

A span names what a rule MATCHED, which is not always the byte range its
replacement rewrote: a context rule with `redact_target="value"` whose
replacement is a literal or `drop` reports the whole `trigger + separator +
value` frame while rewriting only the value, and `mask_capture` likewise
reports the frame and rewrites only the capture. `counts` still counts one
redaction per reported span.

```python
import tors
from tors import Rule, Seg

taskq = tors.CompiledRedactor([
    # TaskQ's _HOLD_TOKEN_RE: a hold-token marker plus its tail.
    Rule.prefix("hold_token", ["sk-", "pk-"], min_tail=7, tail_charset="token_dot"),
    # TaskQ's bare auth scheme: the trigger, then any 16+ non-delimiter
    # value that contains a digit (the has_digit validator).
    Rule.context(
        "bare_auth",
        ["bearer", "basic", "token"],
        [Seg.run("non_ws_delim", min=16)],
        sep_chars=" \t",
        max_sep_bytes=4,
        validator="has_digit",
    ),
])
taskq.scrub("account=sk-12345678")
# 'account=***'
taskq.scrub("ask-12345678")
# 'ask-12345678'   (no clean left boundary before the marker)
taskq.scrub("Bearer tok1234567890abcdef")
# 'Bearer ***'
taskq.scrub("token revocation-algorithm")
# 'token revocation-algorithm'   (no digit: the validator refuses it)
taskq.find_spans("account=sk-12345678 and Bearer tok1234567890abcdef")
# [{'start': 8, 'end': 19, 'rule': 'hold_token', 'label': 'hold_token'},
#  {'start': 24, 'end': 50, 'rule': 'bare_auth', 'label': 'bare_auth'}]
taskq.scrub_report("account=sk-12345678")
# {'text': 'account=***', 'counts': {'hold_token': 1},
#  'spans': [{'start': 8, 'end': 19, 'rule': 'hold_token', 'label': 'hold_token'}]}
len(taskq), taskq.contains("sk-12345678"), taskq.contains("nothing here")
# (2, True, False)
```

Staging is what lets a consumer put a built-in scrub and its own rules in
one pass. Warden's shape — mask the userinfo, then remove *unlisted*
filesystem paths but keep the API prefixes:

```python
import tors
from tors import Rule, Seg

warden = tors.CompiledRedactor([
    Rule.builtin("userinfo", "log:uri_userinfo", stage=0),
    Rule.segment(
        "fs_path",
        [Seg.literal("/"), Seg.delimited("/", "path_seg")],
        left_boundary={"exclude": {"chars": ":/0123456789"}},
        right_boundary="none",
        allow_prefixes=["/v1/", "/admin/", "/api/"],
        replace="[removed]",
        stage=1,
    ),
])
warden.scrub("https://user:pass@host/var/app/file.py")
# 'https://user:***@host[removed]'
warden.scrub("https://user:pass@host/v1/file.py")
# 'https://user:***@host/v1/file.py'   (allow_prefixes exempted the path)
```

Order the stages so a broad rule cannot eat what a later, more
specific one needs: stage *n* scans stage *n-1*'s output, replacement
included. When combining credential rules (`log:bare_bearer`,
`log:bare_bearer_strict`, `log:auth_headers`, `log:auth_headers_extended`,
`log:auth_headers_strict`, `log:api_key_headers`, and `secret:*` rules) with
`pii:contact_phone`, place the credential rules in the **same stage as, or an
earlier stage than**, `pii:contact_phone`:

```python
import tors
from tors import Rule

worker = tors.CompiledRedactor([
    Rule.builtin("bearer", "log:bare_bearer", stage=0),
    Rule.builtin("phone", "pii:contact_phone", stage=0),
])
worker.scrub("Bearer opaque-token-1234567890abcdef")
# 'Bearer ***'
worker.scrub("Bearer abc+4155552671xyz")
# 'Bearer ***'
```

Even though domestic `contact_phone` leaves bare digit runs intact,
`pii:contact_phone` also includes the `+`-anchored international matcher
(`\+\d[\d\-. ()]{6,}\d`), and `+` is a valid `b64token` character. If
`pii:contact_phone` runs in an earlier stage than `log:bare_bearer`,
`log:bare_bearer_strict`, `log:auth_headers`, `log:auth_headers_extended`, or
`log:auth_headers_strict` with the default `***`
replacement, the phone replacement can either split a `b64token` credential
such as `Bearer abc+4155552671xyz` (or a formatted phone-shaped run such as
`Bearer opaque-token-415-555-2671abcdef`) and leave a trailing suffix (`xyz`)
unredacted, or break `log:auth_headers_extended`'s and
`log:auth_headers_strict`'s scheme-less opaque-token
recognition so the credential body stays exposed (turning
`authorization=abcdefghijkl+4155552671` into
`authorization=abcdefghijkl***` or
`Authorization: opaque-token-415-555-2671abcdef` into
`Authorization: opaque-token***abcdef`). Placing credential rules in an
earlier stage lets them consume the whole credential first; placing them in
the same stage is equally safe because a credential and phone overlap is not
a same-value alternative cluster, so it resolves to the fail-closed union
covering the whole credential value.

### `matched_labels`

`matched_labels(text)` answers what the text holds without building a report:
the sorted, deduplicated `label` of every rule that fires, in Unicode codepoint
order.
A label is the rule's `label`, or its `name` when the spec set none, so this is
a classification where `scrub_report`'s `counts` is an account: two rules that
share a label merge into one entry, and rules with different labels classify
separately even when they share a name.

When the compared calls complete within their configured budgets, the set is
exactly the labels `find_spans(text, resolve_overlaps=False)` reports and is
non-empty exactly when `contains(text)` is `True`. Because it is the
unresolved, no-splice scan, a rule whose span loses overlap resolution in a
staging pipeline is still named. The outer native classification walk collects
no report span list, performs no per-scan label sort, and allocates no Rust
label strings: the labels are numbered and sorted at compile time. Outside a
same-stage strict-auth composition, each rule stops at its first surviving
candidate, a rule whose label already fired is not scanned again, and the scan
stops once every distinct label has fired; in a same-stage strict-auth
composition, candidates are collected across the composition before
post-filter strict subsumption runs, so suppressed companion rules cannot fire
and those per-rule, already-fired, and complete-label early exits do not apply.
Builtin detectors still run their own scan internally, and the returned Python list and
its strings are marshalled normally. `max_spans` does not apply because
classification emits no span list (so `find_spans` can still raise
`span_limit_exceeded` where `matched_labels` succeeds), and a limit overflow
always raises under either `on_limit_exceeded` policy (even where `contains`
returns `True` under `"redact"`), because a classification that never examined
the text must not look clean.

```python
import tors
from tors import Rule

classifier = tors.CompiledRedactor([
    Rule.prefix("sk", ["sk-"], min_tail=4, label="credential"),
    Rule.kv("password", ["password"], label="credential"),
    Rule.builtin("jwt", "log:jwt_tokens", label="token"),
])
classifier.matched_labels("account=sk-12345678&password=hunter2")
# ['credential']            (one entry, though two rules fired)
classifier.matched_labels("nothing sensitive here")
# []
classifier.scrub_report("account=sk-12345678")["counts"]
# {'sk': 1}                 (counts is keyed on the rule NAME)
```

`matched_labels_folded` is the same classification over the folded scan: the
labels of the rules that fire over the raw text or the folded text, taking
`scrub_folded`'s `mode`/`fold_fullstop`/`max_chars`. When the compared calls
complete within their configured budgets, it is non-empty exactly when
`contains_folded` is `True` and equal to the labels
`find_spans_folded(..., resolve_overlaps=False)` reports, so a fold can only add
a label, never remove one (limit overflows still raise even under `"redact"`,
and `max_spans` is not consulted):

```python
import tors
from tors import Rule

cennan = tors.CompiledRedactor([
    Rule.prefix("cennan_pat", ["w-"], min_tail=32, tail_charset="token_dot"),
])
token = "w-\u200b" + "a" * 32
cennan.matched_labels(token)
# []                        (the raw bytes do not match the grammar)
cennan.matched_labels_folded(token, mode="ascii_printable")
# ['cennan_pat']            (one fold reveals it, and no splice is built)
```

### `scrub_folded`

`scrub_folded` runs the fold → detect → unfold → splice-the-original
path: it folds the input under `mode`/`fold_fullstop`/
`max_chars` (`fold_with_offsets`'s arguments and errors), prepares the folded
scan text (restoring fold-deleted or NFKC-glued boundaries before active
owner anchors for builtin-bearing redactors), detects on that prepared folded
text **and** on the unfolded text, then applies the
allowlist/validator/resolution pipeline, mapping folded candidates back with
the offset map for the allowlist and containment, and splices the **original**
text. That order is the correctness property:
detection sees the prepared folded view of what a reader sees, while the output
is the input with only the matched spans replaced: an invisibly-spliced token
is removed whole, and the surrounding text is never folded away.

In a folded scan with builtin rules, owner-valid anchors recognized in the
folded text are projected back into original coordinates so raw and folded
builtin candidates cannot overwrite an anchor whose spelling the fold repaired
(for example, an invisible scalar inside `x-api-key:` keeps its original
spelling while `api_key_headers` masks the following secret). When the fold
deletes a separator between a value and an active header or key anchor (or
NFKC glues them without deleting a scalar), the deleted separator (or a
synthetic boundary space) is restored in the prepared folded scan text so each
owner still sees its left boundary and masks its own value without clobbering
the anchor.

Detection spans both lanes because a fold is lossy, and a lossy fold can
only destroy a match the raw bytes carried: dropping `\t`, `\n`, or a
zero-width space, or expanding `™` to `TM`, can glue a secret to the scalar
before it and break the word boundary the rule needs. So `scrub_folded` is
**monotonic** over `scrub` across all stages and rounds, not only within one
stage: everything `scrub` redacts, `scrub_folded` redacts too, and the fold
can only reveal more. When an earlier folded edit consumes a later anchor,
boundary, or replacement-created trigger (including a control-dropped
separator between a header and its value), the raw lane's obligation is
projected fail closed over the surviving window, so the overlap collapses to
the replacement instead of letting the remaining secret through. The
collapsed output preserves only frames the earlier stage kept verbatim, so it
can be more compact than `scrub`'s staged output. Identity folds have no
second lane to run; their bytes are the raw bytes.

Because a control-dropping mode folds `\n` away, an earlier stage can consume
the following key and collapse the line as in the example below. For
multiline prose where the whitespace boundaries matter, prefer
`nfkc_default_ignorable`: it preserves `\t`, `\n`, and other non-DI controls
while still folding the hidden format characters and compatibility lookalikes.
Its trade-off is detection scope — non-DI scalars that `nfkc_renderless`
removes as renderless (the `NUL` control, the `U+FFF9`
interlinear-annotation format character, the `U+2800` braille blank-width
filler) stay intact, so a secret split by one of them stays split
under `nfkc_default_ignorable` where `nfkc_renderless` would drop it and glue
the halves back together. Reserve `nfkc_renderless` for single-line,
hostile-input lanes where the widest fold is worth more than the boundaries.

The allowlist runs against each candidate's mapped **original** text, so an
invisible or compatibility lookalike of an exempt value is not exempt. The
validator runs against the capture in the lane the candidate was found in
(the folded capture for a folded-lane match, the raw capture for a raw-lane
match), so a join the fold makes cannot defeat a checksum. Both run during
enumeration, with the same consumption rules as a direct scan: an exempt
`segment` or `kv` region is skipped whole, an exempt `url` token is skipped
whole (including any embedded URL), an allowlist hit on a `builtin`, `prefix`,
`context`, or `literals` rule skips only that candidate so nested candidates of
the same rule remain enumerable, and a validator-rejected match does not hide a
valid overlapping match. The exemption is **per lane**: an exempt folded `segment`
or `kv` region skips what is nested inside it within the folded lane, but it
never suppresses a match the raw lane found independently, so a fold that
fuses an exempt path with a live one cannot exempt the live one.
Cennan's PAT shape (a zero-width or en-dash separator inside the key):

```python
import tors
from tors import Rule

cennan = tors.CompiledRedactor([
    Rule.prefix("cennan_pat", ["wa-", "w-"], min_tail=32, tail_charset="token_dot"),
    Rule.prefix("cennan_minted", ["cn-"], min_tail=56, tail_charset="token_dot"),
])
token = "w-\u200b" + "a" * 32
cennan.scrub(token) == token
# True   (the raw bytes do not match the grammar)
cennan.scrub_folded(token, mode="ascii_printable")
# '***'  (folded, detected, and the ORIGINAL span spliced)
cennan.scrub_folded("cn-123456\u2014789012." + "b" * 43, mode="ascii_printable")
# '***'
```

Monotonicity over the raw scan, on a JWT the fold glues to a tab:

```python
import tors
from tors import Rule

jwt_rules = tors.CompiledRedactor([Rule.builtin("jwt", "log:jwt_tokens")])
jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + "A" * 43
jwt_rules.scrub("x\t" + jwt)
# 'x\t***'
jwt_rules.scrub_folded("x\t" + jwt, mode="renderless")
# 'x\t***'  (the fold drops the tab; the raw lane still sees the boundary)
```

Cross-stage monotonicity when an earlier folded match crosses a deleted
separator into the next line's key:

```python
import tors
from tors import Rule

staged = tors.CompiledRedactor([
    Rule.builtin("oauth", "log:oauth_tokens", stage=0),
    Rule.kv(
        "password", ["password"], anchors=["header", "conninfo"],
        allow_spaces=True, stage=1,
    ),
])
text = "access_token: tok123\npassword: pwd123"
staged.scrub(text)
# 'access_token: ***\npassword: ***'
staged.scrub_folded(text, mode="ascii_printable")
# 'access_token: ***'  (the folded separator collapses the line, and the
# later value is still masked)
```

### `contains_folded`

`contains_folded` takes `scrub_folded`'s arguments and answers its **fire
predicate**: `True` when at least one candidate survives the allowlist,
validator, and (for same-stage strict-auth compositions) post-filter
subsumption rules, `False` otherwise. It answers without splicing, and it
is `contains`'s answer extended by the fold, never narrowed by it. It is
cheaper than `scrub_folded`: no splice, no offset tables unless a rule
declares an allowlist or URL host exemptions, the redactor has a same-stage
strict-auth composition, or a builtin rule reconciles or restores folded owner
or PEM anchors, and outside a same-stage strict-auth composition a raw match
answers before the folded lane runs, though a clean input that the fold does
mutate pays both scans. Parity with
`scrub_folded` is exact, not a text difference: a rule whose replacement
reproduces its match still answers `True`, and a candidate whose validator
rejects its own lane's capture answers `False` (a folded-lane rule validates
the folded bytes). Two consequences worth naming:

- outside a same-stage strict-auth composition, the predicate answers per the
  first surviving candidate, so a stage that fires stops the scan before later
  stages run; in a same-stage strict-auth composition, candidates are collected
  across both lanes before post-filter subsumption decides whether any
  candidate survives;
- `max_chars` and `fold_fullstop` refuse exactly as they do in
  `scrub_folded` (`ValueError`), because the fold is the same call.

```python
import tors
from tors import Rule

cennan = tors.CompiledRedactor([
    Rule.prefix("cennan_pat", ["wa-", "w-"], min_tail=32, tail_charset="token_dot"),
])
token = "w-\u200b" + "a" * 32
cennan.contains(token)
# False  (the raw bytes do not match the grammar)
cennan.contains_folded(token, mode="ascii_printable")
# True   (one fold, no splice: the evasion is revealed and the rule fires)
cennan.contains_folded("nothing \u200bhere", mode="ascii_printable")
# False
```

### `find_spans_folded`

`find_spans_folded` takes `scrub_folded`'s fold arguments plus
`resolve_overlaps`, and returns the spans that scan replaces as
`find_spans`-shaped records in **codepoint** indices of `text`, so
`text[span["start"]:span["end"]]` is the matched original substring. With
the default `resolve_overlaps=True`, overlap resolution is per stage across
the staged splice and includes the fail-closed projected obligations from
earlier stages and rounds, so the report is the same span set the staged
splice uses and cross-stage spans can overlap in input coordinates. A
later-stage span whose anchor was consumed earlier in the staged splice is
still reported, covering the remaining secret window.
`resolve_overlaps=False` is an input-only, no-splice diagnostic scan that
reports surviving candidates from the raw and folded lanes separately and
does not add projected obligations (so it is not necessarily a superset of
resolved mode). A fold
that deletes scalars immediately before or after a match widens the reported
span through that gap, so the deleted bytes cannot survive redaction.

```python
import tors
from tors import Rule

cennan = tors.CompiledRedactor([
    Rule.prefix("cennan_pat", ["wa-", "w-"], min_tail=32, tail_charset="token_dot"),
])
token = "w-\u200b" + "a" * 32
cennan.find_spans(token)
# []   (the raw bytes do not match the grammar)
cennan.find_spans_folded(token, mode="ascii_printable")
# [{'start': 0, 'end': 35, 'rule': 'cennan_pat', 'label': 'cennan_pat'}]
cennan.scrub_folded(token, mode="ascii_printable")
# '***'
cennan.find_spans_folded("nothing \u200bhere", mode="ascii_printable")
# []
cennan.find_spans_folded("\U0001f510" + token, mode="nfkc_invisible")
# [{'start': 1, 'end': 36, 'rule': 'cennan_pat', 'label': 'cennan_pat'}]
```

## `tors.CompiledKeyMatcher`

```python

class CompiledKeyMatcher:
    def __init__(
        self,
        keys: Sequence[str],
        *,
        match_mode: Literal["exact", "segment", "substring"] = "segment",
        separators: str = "._-",
        exact_keys: Sequence[str] | None = None,
        case_insensitive: bool = True,
        split_camel_case: bool = False,
        separator_equivalence: bool = False,
        case_fold: Literal["ascii", "unicode"] = "ascii",
        max_input_chars: int | None = None,
        on_limit_exceeded: Literal["throw", "match"] = "throw",
    ) -> None: ...
    def matching_key(self, key: str) -> str | None: ...
    def is_sensitive(self, key: str) -> bool: ...
    def __len__(self) -> int: ...
    def __repr__(self) -> str: ...
```

`len(matcher)` is the registration count (`keys` plus `exact_keys`,
duplicates and cross-list spellings included), the same reading every other
`Compiled*` class answers, and `repr(matcher)` is
`"CompiledKeyMatcher(N keys)"`: it never names a registered key, because a
repr is the one string a log line, a traceback, or a REPL echo can carry out of
a process configured with sensitive vocabulary.

The WFA/Cennan shape: given one metadata key path, is it sensitive — and
which configured rule matched? Keys (and any ASCII letters in `separators`)
are matched ASCII-case-insensitively by default, in one of three modes:

- `"exact"` — the whole key equals an entry;
- `"segment"` (default) — an entry occurs bounded by the start/end of the
  key or by a `separators` byte, which is what makes
  `"authorization"` match `http.request.header.authorization` and
  `tokenizer.version` stay insensitive;
- `"substring"` — an entry occurs at any offset.

Two opt-in segmentations widen what a key match may cover: `split_camel_case`
in `segment` mode, and `separator_equivalence` in `exact` and `segment` mode.
`split_camel_case` (default `False`) treats an ASCII camelCase boundary as a
virtual separator, so `"api"` matches the middle of `userApiKey`, `"token"`
the middle of `v2Token`, and `"http"` the middle of `parseHTTPResponse`.
Boundaries are read from the key as written, before case folding: a
lower-to-upper transition, a digit-to-upper transition, and the end of an
acronym run before a capitalized word each split, while lower-to-digit,
upper-to-digit, digit-to-lower, and non-ASCII transitions never do. With
`split_camel_case=True` a `segment` matcher may compile with
`separators=""` — the camelCase boundaries are then the only segmentation —
where `separators=""` alone stays refused.

`separator_equivalence` (default `False`) treats every `separators` byte as
the first one: in `segment` mode, a registered `api_key` matches `x-api-key`,
`x.api.key`, `x_api_key`, and mixed spellings such as `x.api-key` and
`x-api.key`; in `exact` mode, the whole key must still equal a registration,
so `api_key` matches `api-key` and `api.key` (and `set-cookie` matches
`set_cookie`), while prefixed or extended forms such as `x-api-key` or
`cookie_banner` (for `cookie`) do not match. It is a positional 1-to-1 fold,
never a collapse: `apikey` and `api__key` still miss, a separator-edged entry
such as `_api_` does not match `api`, and an empty segment (`a..b`) does not
satisfy `a_b`. `split_camel_case` is refused outside `segment` mode and
`separator_equivalence` outside `exact` and `segment` mode, and
`separator_equivalence` also needs non-empty `separators`, raising
`ValueError`.

With both flags on (in `segment` mode), the key may be scanned twice — once as written and once
with a virtual separator at every camelCase boundary — so registering `api_key`
matches `x_api_key`, `x-api-key`, `x.api.key`, `xApiKey`, `apiKey`, and
`x-apiKey` in one call, while a single-word entry such as `apikey` or
`oauth` still matches `xApiKey` or `userOAuth`. `exact_keys` stay whole-key
literals either way: neither flag splits them or folds their separators.

The `case_fold` keyword (default `"ascii"`) selects the alphabet
`case_insensitive` folds with. `"ascii"` folds `A-Z` only, so `passwd`
matches `PASSWD` but not `paſswd`. `"unicode"` folds every scalar by Unicode
17.0.0 simple case folding (`CaseFolding.txt` statuses `C` and `S`) plus the
`U+0130`/`U+0131` to `i` tailoring CPython's `re.IGNORECASE` applies — the
same equivalences a Python literal match sees — so `ſ`/`s`, `K`/`k`, `İ`/`i`,
`ı`/`i`, and every Cyrillic, Greek, Latin Extended, Cherokee, Deseret, and
Adlam pair match. It is simple folding, not full folding and not
normalization: `ß` stays one scalar and never matches `ss`, `ﬁ` never matches
`fi`, and no composed/decomposed pair is unified. Folding is fold-first —
registered entries and the queried key are folded, then separator recognition
runs in folded coordinates — so a scalar that folds to a separator letter is
that separator (`separators="s"` makes `ſ` a separator too). The exception is
`split_camel_case`, which stays strictly ASCII and reads the key as written:
`K` and `ı` never split a segment even though they fold to `k` and `i`.
Matches still report the entry's registration spelling, and a
`case_fold="unicode"` matcher keeps a pure-ASCII query on the raw-haystack
fast path the `"ascii"` matcher uses, without allocating a folded haystack.
Literal-spelling resolution against a non-ASCII registration still compares
folded scalars.
Because Unicode folding is a case-insensitive notion, `case_fold="unicode"`
with `case_insensitive=False` is refused; naming the default `"ascii"`
explicitly with `case_insensitive=False` is legal. An unknown spelling raises
`ValueError` carrying `.kind == "refused"`, exactly as an unknown
`match_mode` does.

`exact_keys` is additive and highest precedence: an entry there matches
by whole-key equality first, whatever `match_mode` says. The constructor
refuses both lists empty, any empty-string entry, a bare `str` where a
sequence is expected, empty `separators` in `segment` mode (unless
`split_camel_case=True`), and non-ASCII `separators` in every mode.
Compilation also enforces two resource budgets —
at most 4,096 total keys across `keys` and `exact_keys`
(`MAX_KEY_MATCHER_KEYS`) and at most 65,536 UTF-8 bytes across `keys`,
`exact_keys`, and `separators` (`MAX_KEY_MATCHER_BYTES`) — raising
`ValueError` when either budget is exceeded. Every `ValueError` raised by
`CompiledKeyMatcher` carries a `.kind` attribute: `"refused"` for the
configuration and validation errors above (the kind shared with
`CompiledRedactor`), and `"input_limit_exceeded"` for a query past
`max_input_chars`.

`max_input_chars` caps the Unicode scalar values one queried key may hold,
counted as a Python character count: an astral character and a lone surrogate
each count one. The count is read from the argument's own code-point length,
before any UTF-8 copy of it is built, so an oversized key is answered for its
length alone (a `str` subclass overriding `__len__` cannot defeat it).
`on_limit_exceeded` selects the answer past the cap: `"throw"` (the default)
raises `ValueError` carrying `.kind == "input_limit_exceeded"`, while
`"match"` fails closed for `is_sensitive`, answering `True` without scanning
the key. `matching_key` raises under both policies, because a matched key
name can never be fabricated from a text that was never examined. The
defaults leave a matcher unbounded and throwing, so a matcher that does not
ask for a limit behaves exactly as before.

`matching_key(key)` returns the matched entry **in its original
registration spelling** (`"api_key"` comes back as `"api_key"`, not the
folded form), or `None`. Ties break deterministically: an `exact_keys`
hit wins over any `keys` hit, with the earliest registration winning inside
`exact_keys`; among `keys` hits the earliest start in the key wins, then the
longest cover, then a spelling literally present in the key over one that
only matches after canonicalization, then the longest registered entry in
bytes, then the earliest registration index. So with `api-key`
and `api_key` both registered, `x.api-key.v1` reports `api-key`.
Within the input cap, `is_sensitive(key)` is exactly `matching_key(key) is not
None`; past it, the overflow policy above applies. A lone surrogate in `key`
is neutralized 1:1 to `U+FFFD` before matching, and it is never a separator,
so it cannot close a `token` segment (see
[Lone surrogates](#lone-surrogates)).

```python
import tors

matcher = tors.CompiledKeyMatcher([
    "authorization", "cookie", "password", "passwd", "secret", "token",
    "credential", "credentials", "session", "api.key", "api-key", "api_key",
    "apikey", "email",
])
matcher.is_sensitive("http.request.header.authorization"), matcher.matching_key("http.request.header.authorization")
# (True, 'authorization')
matcher.is_sensitive("gen_ai.session.id"), matcher.is_sensitive("user.email")
# (True, True)
matcher.is_sensitive("tokenizer.version")
# False
matcher.matching_key("tokenizer.version")
# None
tors.CompiledKeyMatcher(["token"], match_mode="exact").matching_key("x.token")
# None
tors.CompiledKeyMatcher(["token"], match_mode="substring").matching_key("x.tokenizer")
# 'token'
tors.CompiledKeyMatcher([])
# ValueError: keys and exact_keys cannot both be empty
```

The two opt-in segmentations, and the one-call composition of both:

```python
camel = tors.CompiledKeyMatcher(["api", "token"], split_camel_case=True)
camel.matching_key("userApiKey"), camel.matching_key("v2Token")
# ('api', 'token')
camel.matching_key("userapikey")
# None  (no camelCase boundary, and separators are still literal)
camel_only = tors.CompiledKeyMatcher(["api"], separators="", split_camel_case=True)
camel_only.matching_key("userApiKey")
# 'api'
equivalent = tors.CompiledKeyMatcher(["api_key"], separator_equivalence=True)
equivalent.matching_key("x-api-key"), equivalent.matching_key("x.api.key")
# ('api_key', 'api_key')
equivalent.matching_key("apikey")
# None  (equivalence never collapses a segment)
composed = tors.CompiledKeyMatcher(
    ["api_key"], split_camel_case=True, separator_equivalence=True
)
composed.matching_key("xApiKey"), composed.matching_key("x-api-key.v1")
# ('api_key', 'api_key')
exact = tors.CompiledKeyMatcher(
    ["api_key"], match_mode="exact", separator_equivalence=True
)
exact.matching_key("api-key"), exact.matching_key("api.key")
# ('api_key', 'api_key')
exact.matching_key("x-api-key")
# None  (exact still covers the whole key)
tors.CompiledKeyMatcher(["api_key"], match_mode="substring", separator_equivalence=True)
# ValueError: separator_equivalence requires exact or segment matching
```

Unicode case folding, and the fold-first interaction with the two opt-in
segmentations:

```python
folded = tors.CompiledKeyMatcher(["passwd", "api_key", "admin"], case_fold="unicode")
folded.matching_key("x.paſswd"), folded.matching_key("api_Key")
# ('passwd', 'api_key')
folded.matching_key("ADMİN"), folded.matching_key("admın")
# ('admin', 'admin')
folded.matching_key("paſſſwd")
# None  (three ſ read as three s, so this is "passswd")
tors.CompiledKeyMatcher(["passwd"]).matching_key("paſswd")
# None  (the default fold is ASCII)
sharp_s = tors.CompiledKeyMatcher(["ss", "ß"], case_fold="unicode")
sharp_s.matching_key("ẞ"), sharp_s.matching_key("ß"), sharp_s.matching_key("SS")
# ('ß', 'ß', 'ss')
folded_separator = tors.CompiledKeyMatcher(
    ["aſb"], separators="s", separator_equivalence=True, case_fold="unicode"
)
folded_separator.matching_key("aSb")
# 'aſb'  (ſ folded to the s separator)
camel = tors.CompiledKeyMatcher(
    ["apikey"], split_camel_case=True, separator_equivalence=True, case_fold="unicode"
)
camel.matching_key("xApiKey")
# 'apikey'  (the raw x -> A boundary still splits; K folds to k)
tors.CompiledKeyMatcher(
    ["key"], split_camel_case=True, separator_equivalence=True, case_fold="unicode"
).matching_key("xApiKey")
# None  (K never creates a camelCase boundary)
tors.CompiledKeyMatcher(["a"], case_insensitive=False, case_fold="unicode")
# ValueError: case_fold="unicode" requires case_insensitive=true
```

An input cap and its overflow policy, the same `max_input_chars` every other
entry point takes:

```python
capped = tors.CompiledKeyMatcher(["token"], max_input_chars=8)
capped.is_sensitive("x.token")
# True
capped.matching_key("http.request.header.token")
# ValueError: max_input_chars exceeded: more than 8 characters
closed = tors.CompiledKeyMatcher(["token"], max_input_chars=8, on_limit_exceeded="match")
closed.is_sensitive("http.request.header.token")
# True  (fail-closed: the key was never scanned)
closed.matching_key("http.request.header.token")
# ValueError: max_input_chars exceeded: more than 8 characters
```

## `tors.Rule` / `tors.Seg` / `tors.Replace`

```python

class Rule:
    @staticmethod
    def builtin(name, builtin, *, allow_prefixes=(), allow_exact=(),
                allow_case_insensitive=False, label=None, priority=0, stage=0,
                replace=None) -> dict[str, Any]: ...
    @staticmethod
    def prefix(name, prefixes, *, min_tail=8, max_tail=None, maximal=True,
               tail_charset="token", case_insensitive=False, left_boundary="token",
               right_boundary="none", escape_carveouts=False, validator=None,
               allow_prefixes=(), allow_exact=(), allow_case_insensitive=False,
               label=None, priority=0, stage=0,
               replace=None) -> dict[str, Any]: ...
    @staticmethod
    def segment(name, segments, *, case_insensitive=False, left_boundary="word",
                right_boundary="word", validator=None, allow_prefixes=(),
                allow_exact=(), allow_case_insensitive=False, label=None, priority=0,
                stage=0, replace=None) -> dict[str, Any]: ...
    @staticmethod
    def context(name, phrases, value_segments, *, sep_chars=" \t:#-.", max_sep_bytes=8,
                case_insensitive=True, left_boundary="word", right_boundary="word",
                redact_target="value", validator=None, allow_prefixes=(),
                allow_exact=(), allow_case_insensitive=False, label=None, priority=0,
                stage=0, replace=None) -> dict[str, Any]: ...
    @staticmethod
    def literals(name, literals, *, case_insensitive=False, left_boundary="none",
                 right_boundary="none", validator=None, allow_prefixes=(),
                 allow_exact=(), allow_case_insensitive=False, label=None, priority=0,
                 stage=0, replace=None) -> dict[str, Any]: ...
    @staticmethod
    def kv(name, keys, *, key_match="exact", separators="._-", anchors=("query", "conninfo"),
           allow_spaces=False, quote_modes=("single", "double", "unquoted"),
           case_insensitive=True, split_camel_case=False, separator_equivalence=False,
           case_fold="ascii", preserve_key=True, validator=None, allow_prefixes=(),
           allow_exact=(), allow_case_insensitive=False, label=None, priority=0,
           stage=0, replace=None) -> dict[str, Any]: ...

class Seg:
    @staticmethod
    def literal(value, *, case_insensitive=False, capture=False) -> dict[str, Any]: ...
    @staticmethod
    def run(charset, *, min=1, max=None, maximal=True, capture=False) -> dict[str, Any]: ...
    @staticmethod
    def digits(min, max=None, *, capture=False) -> dict[str, Any]: ...
    @staticmethod
    def delimited(delim, charset, *, min_parts=1, max_parts=None, min_part_len=1,
                  max_part_len=None, trailing_delim=False, capture=False) -> dict[str, Any]: ...
    @staticmethod
    def repeat(item, *, min, max, sep=None, capture=False) -> dict[str, Any]: ...

class Replace:
    @staticmethod
    def literal(value) -> dict[str, Any]: ...
    @staticmethod
    def template(template) -> dict[str, Any]: ...
    @staticmethod
    def token(prefix=None) -> dict[str, Any]: ...
    @staticmethod
    def drop() -> dict[str, Any]: ...
    @staticmethod
    def mask_capture(mask="***") -> dict[str, Any]: ...
```

The typed convenience layer over the mapping schema above: each builder
returns exactly the mapping the constructor accepts, so a rule built with
`Rule.prefix(...)` and the identical literal dict are interchangeable
(scanning identically, and refused identically). They are pure data
constructors — every rule check belongs to the engine, so a mistake
surfaces once, at `CompiledRedactor(...)` — with the one exception of
sequence-argument handling: a bare `str` where a `Sequence[str]` is expected
is refused with `TypeError` here, because `list("Bearer")` would
otherwise silently become six one-letter phrases. Sequence copies also use
the engine's bounded, length-independent walk, so a lying `__len__` or an
unbounded batch fails safely before compilation.

`Seg.digits(min, max)` is sugar for `Seg.run("digits", ...)` with the
sugar's own rule: passing `max` makes the run FIXED-WIDTH at `min`
(`maximal=False`), so `Seg.digits(6, 10)` means "exactly six digits".
For a maximal run capped at `max` spell `Seg.run("digits", min=6,
max=10)`.

```python
import tors
from tors import Rule, Seg, Replace

Rule.prefix("sk", ["sk-"], min_tail=4)
# {'kind': 'prefix', 'name': 'sk', 'prefixes': ['sk-'], 'min_tail': 4,
#  'max_tail': None, 'maximal': True, 'tail_charset': 'token',
#  'case_insensitive': False, 'left_boundary': 'token',
#  'right_boundary': 'none', 'escape_carveouts': False, 'validator': None,
#  'allow_prefixes': [], 'allow_exact': [], 'allow_case_insensitive': False,
#  'label': None, 'priority': 0, 'stage': 0, 'replace': None}
tors.CompiledRedactor([Rule.prefix("sk", ["sk-"], min_tail=4)]).scrub("a sk-abc12345 b")
# 'a *** b'
tors.CompiledRedactor([
    Rule.prefix("sk", ["sk-"], min_tail=4, replace=Replace.mask_capture())
]).scrub("a sk-abc12345 b")
# 'a sk-*** b'
tors.CompiledRedactor([
    Rule.prefix("sk", ["sk-"], min_tail=4, replace=Replace.template("[{label}|{rule}]"))
]).scrub("sk-abc12345")
# '[sk|sk]'
tors.CompiledRedactor([
    Rule.segment(
        "ticket",
        [Seg.literal("#"), Seg.run("digits", min=1, max=4, capture=True)],
        replace=Replace.mask_capture("###"),
    )
]).scrub("ticket #1234")
# 'ticket ####'   (the '#' frame preserved, the four-digit capture masked)
tors.CompiledRedactor([Rule.kv("password", ["password"])]).scrub("password=hunter2&ok=1")
# 'password=***&ok=1'
tors.CompiledRedactor([
    Rule.kv(
        "password",
        ["password"],
        anchors=["json"],
        allow_spaces=True,
        quote_modes=["double"],
    )
]).scrub('{"password": "hunter2"}')
# '{"password": "***"}'   (the value between the quotes is the capture)
tors.CompiledRedactor([Rule.kv("password", ["password"], preserve_key=False)]).scrub(
    "password=hunter2"
)
# '***'
tors.CompiledRedactor([
    Rule.kv("api_key", ["api_key"], separator_equivalence=True)
]).scrub("api-key=secret1&api.key=secret2&x-api-key=keep")
# 'api-key=***&api.key=***&x-api-key=keep'   (exact mode folds whole keys; prefixed forms need key_match='segment')
tors.CompiledRedactor([
    Rule.literals("known", ["cg-secret-one", "cg-secret-two"], case_insensitive=True)
]).scrub("CG-SECRET-ONE and cg-secret-two")
# '*** and ***'
tors.CompiledRedactor([
    Rule.literals("known", ["foo", "foo_bar"])
]).scrub("foo_bar")
# '***'   (the longest literal at a start wins; the nested 'foo' is suppressed)
```

## `tors.extract_code_blocks`

```python
def extract_code_blocks(
    text: str, lang: str | None = None
) -> list[tuple[str | None, str, int, int]]: ...
```

**Async**: `await tors.aio.extract_code_blocks(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

Extracts every fenced code block in `text` per CommonMark §4.5's fenced-code-block
grammar, one GIL-released native pass: `(language, code, start, end)` per block, `end`
exclusive, offsets in Python `str` (codepoint) units. The grammar is hand-rolled
directly in Rust rather than delegated to a general Markdown parser: LLM chat output
is rarely deeply-nested Markdown, so the extra correctness a full CommonMark engine
buys is mostly wasted weight for this. Rules: 0–3 leading spaces, then 3+ backticks or
tildes of the same character open a fence; an optional info string's first word is the
reported `language`; content lines are dedented by the fence's own indentation; a
closing fence needs the same character, at least as long as the opener, with nothing
but whitespace after it; absent one, the block simply runs to end of input (an
unterminated fence still yields a block). `lang=` filters to an exact, case-sensitive
language match. The scope is narrower than full CommonMark: no indented-code-block
recognition, no tab-expansion of indentation; both are documented non-goals.

```python
tors.extract_code_blocks("hi\n```py\nprint(1)\n```\n")
# [("py", "print(1)\n", 3, 22)]
```

## `tors.strip_code_fences`

```python
def strip_code_fences(text: str) -> str: ...
```

**Async**: `await tors.aio.strip_code_fences(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

Unwraps the single most common case on its own: a whole response wrapped in one
fence. If `text`, trimmed of leading/trailing whitespace, is *exactly* one fenced
code block, its dedented content comes back; anything else (prose around a fence,
multiple blocks, no fence at all) comes back completely unchanged (not even
whitespace-trimmed), so it is safe to call unconditionally on arbitrary model output.
`tors.strip_code_fences(s) is s` exactly when `s` is not that single-block case (the
same identity-return idiom as `normalize`/`replace_many`).

```python
tors.strip_code_fences("```py\nprint(1)\n```")
# "print(1)\n"
```

## `tors.dedent`

```python
def dedent(text: str) -> str: ...
```

`textwrap.dedent(text)`, byte-exact against CPython 3.14's rewritten algorithm
(`Lib/textwrap.py`, gh-131792): the longest common leading-whitespace-run *string*
shared by every non-whitespace-only line is stripped from each line, and
whitespace-only lines normalize to empty. Tabs and spaces are distinct characters for
the common-prefix computation, exactly as the stdlib documents (`"  x"` and `"\tx"`
share no margin); never tab-expanded. `tors.dedent(s) is s` exactly when
`tors.dedent(s) == s`. The natural companion to
`extract_code_blocks`/`strip_code_fences` for re-indenting pulled-out code, and a
GIL-released primitive in its own right for any pipeline calling `textwrap.dedent` on
large text today.

**Version note**: `textwrap.dedent` was rewritten in CPython 3.14, and the rewrite
changed observable behavior, not just performance: a line consisting solely of some
*other* Unicode whitespace character (`\v`, `\f`, a non-breaking space, ...) is now
recognized as blank and normalized, where the pre-3.14 implementation only recognized
`[ \t]` as blank-line whitespace. `tors.dedent` ships the 3.14 behavior unconditionally
on every Python version it supports (3.12+), the same cross-version parity convention
`b64_decode` uses (see its docs above): on an older interpreter, `tors.dedent` and that
interpreter's own `textwrap.dedent` can diverge on inputs containing a non-space/tab
whitespace-only line. Ordinary space/tab indentation, the overwhelming common case, is
unaffected either way.

```python
tors.dedent("  a\n  b\n")
# "a\nb\n"
```

## `tors.repair_json`

```python
def repair_json(
    s: str,
    *,
    skip_json_loads: bool = False,
    ensure_ascii: bool = True,
    strict: bool = False,
    schema: dict[str, Any] | bool | JsonSchemaModel | None = None,
    salvage: bool = False,
    locale: str | dict[str, str] | None = None,
    deadline_ms: float | None = None,
) -> str: ...
```

Repairs malformed JSON from LLMs, APIs, logs, and user input, returning the
repaired document as a JSON string: a Rust port of the Python library
json_repair (Stefano Baccianella, MIT,
[github.com/mangiucugna/json_repair](https://github.com/mangiucugna/json_repair)),
based on upstream 0.63.4 plus 0.64.2's missing-opening-object-brace
recovery, with the differential parity oracle pinned to
json-repair==0.64.2: the upstream behavior corpus
is ported into `tests/test_json_repair_{core,schema,parity}.py`, and a
differential suite runs tors and json_repair over the same inputs, so the
pin is proven, not asserted. The repair parser handles the failure modes model output actually
exhibits: missing and trailing commas, unquoted keys and values,
single-quoted and curly-quoted strings, truncated containers, comments,
stray prose around the payload, Python-isms (`None`/`True`/`False`, tuple
literals), doubled quotes, and broken escapes. A top-level object missing
its opening `{` (`"": 0}` to `{"": 0}`) is recovered by prepending one
`{` when the whole input then decodes strict-valid (in `strict=True` that
raises `ValueError("Missing opening object brace in strict mode.")`
instead). In the default mode it
repairs instead of raising, whatever the input looks like.

**The fast path.** Unless `skip_json_loads`, a strict `json.loads`-parity
parse of the (fence-unwrapped, below) input runs first, and valid JSON
short-circuits the repair parser. The result is re-serialized through a
`json.dumps`-parity serializer either way, so valid-but-noncanonical input
normalizes (`{ "a" : 1 }` comes back as `{"a": 1}`), exactly like
upstream, which also re-dumps. Under a `schema` the probe does not
short-circuit: valid JSON is validated and repaired if noncompliant before
any fallback to the schema-guided parser, so a schema is enforced on clean
input too.

**The empty-string sentinel.** When nothing recoverable is found, the
repaired value is the empty string and `repair_json` returns the empty
string, not `"\"\""`: upstream's convention for never returning a bare
pair of quotes. The price is an ambiguity shared with upstream: a
legitimately repaired top-level empty-string value renders identically.
Check `result == ""` for "nothing recoverable". **Under `schema=` the sentinel
does not escape as a return**: the empty-string value is itself validated against
the schema, so a non-string-typed schema answers the same `ValueError` every other
nonconformant value does (an object schema: `"" is not of type "object"`):
"nothing recoverable" becomes a raise, not a sentinel. A string-typed
schema accepts it, an empty string being a valid string. Pinned by
`tests/test_json_repair_native.py`.

**The fence pre-pass.** Before anything else, the whole input is tested
against CommonMark's fenced-code-block grammar, the same single-block
unwrapping `tors.strip_code_fences` documents. If the trimmed input is
exactly one fenced block, its content is unwrapped and repaired: tilde
fences, closers longer than their openers, and indented fences are handled
by the grammar rather than by the repair parser's garbage-skip reaching the
same answer by accident, and fenced-but-valid JSON takes the fast path
instead of the repair parser. The pre-pass also recovers fenced top-level
scalars (a fence wrapping just `"hi"` yields `"hi"`) and composes with
missing-opening-brace recovery (a fence wrapping `"a": 1}` yields
`{"a": 1}`, or raises in `strict=True`) where upstream does not, listed
with the divergences below. A response with prose around a fence, or multiple blocks, is not the
single-block case; compose with `tors.extract_code_blocks` for those:

```python
tors.repair_json("{ 'name': 'Ada', 'role': 'admin', }")
# '{"name": "Ada", "role": "admin"}'

tors.repair_json('```json\n{"ok": true}\n```')
# '{"ok": true}'

# a multi-block response: pull the json blocks, repair each
blocks = tors.extract_code_blocks(response, lang="json")
repaired = [tors.repair_json(code) for _, code, _, _ in blocks]
```

**`skip_json_loads`** skips the upfront strict parse only, forcing the
repair parser even on valid JSON: upstream's knob for callers who already
know the input is broken. It does not skip the parser-internal suffix
probe: after a prose prefix, once a top-level container starts, the parser
still tries a targeted strict decode of the value from that point; that
probe is part of the repair parser proper and stays on, exactly as
upstream behaves. Nor does it skip the missing-opening-object-brace probe
(described above), which is likewise parser-internal.

**`ensure_ascii`** is the one `json.dumps` serialization knob carried over:
`True` (the default) escapes every non-ASCII codepoint as `\uXXXX` (astral
characters as surrogate pairs), `False` emits them verbatim. Upstream's
other pass-through kwargs (`indent`, `sort_keys`, ...) are not ported.

**`strict`** flips the documented leniencies into `ValueError`s at the
first structural ambiguity instead of repairing past them: duplicate keys,
empty keys, a missing `:` after a key, a missing opening `{` that a single
insertion would fix, an empty parsed value, an object that parses empty
but still carries characters, multiple top-level
elements, doubled quotes. The mode for input that should be valid and whose
first real defect you want named rather than patched. `strict=True`
together with `schema` raises
`ValueError("schema and strict cannot be used together.")`.

**`schema`** switches on schema-guided repair: the parsed value is aligned
to the schema (scalar coercions (`"4"` → 4, `"yes"` → `true`), fills for
missing values, defaults inserted for absent properties, extra properties
dropped where `additionalProperties` forbids them, union branches tried
until one validates), then validated in full, with failures raising
`ValueError` at the offending path (`"Expected string at $.name."`).
Accepts a JSON Schema dict, a boolean schema, or a pydantic v2 model (class
or instance): the model's `model_json_schema()` output is used directly,
with field `default`s and `default_factory`s injected into it (factory
first) and Enum-member defaults carried as their `.value`, so the
model → schema → LLM → repair → `Model.model_validate` agent loop needs no
manual schema step. Mutually exclusive with `strict` (above). See
`tors.repair_json_diagnostics` for the action-by-action log of everything
schema mode does.

**`salvage`** is the best-effort spelling of schema mode (upstream's
`schema_repair_mode="salvage"`, spelled as a bool): top-level fragments
that fail the schema are skipped until one validates, invalid array items
and extra properties are dropped rather than raised, and missing `required`
properties are filled from their subschema's `default`/`const`/`enum[0]`.
It requires a schema: `salvage=True` without one raises
`ValueError("salvage=True requires schema.")`.

**`deadline_ms`** (default `None` = unbounded) bounds the whole repair the
way `diff_opcodes`' `deadline_ms` does: a positive-finite-or-`None` budget
validated up front, `TimeoutError` on expiry. The clock starts at the top of
the call, so the fence pre-pass consumes the budget even though that one pass
is not interruptible. The `json.loads` fast-path attempt, the repair parser
(its dispatch loop, its number and comment runs, its whitespace runs, its
buffer edits, and its lookahead scans), the missing-opening-object-brace
probe (it checks the clock when it starts and then samples it across wide
containers and long strings, whitespace, and digit runs, so an expired
budget raises `TimeoutError` in both `strict` and non-strict modes instead
of finishing the whole-document probe first), and the schema alignment
layer all sample it. Work that finishes before a check observes expiry
returns normally; a stage that observes expiry part-way through raises
`TimeoutError` rather than finishing and returning a plausible-looking
answer. It is a DoS backstop for the pathological O(n²) empty-object span
classifier `tors` shares with upstream `json_repair` (the duplicate-key and
escaped-object buffer edits are linear, since the parser's buffer is a gap
buffer whose edits cost their own distance rather than the buffer length):
a bounded *abort*,
not a speed-up, since a completing parse is
byte-identical whether or not a deadline is set, and a benign large document
does not trip a generous budget (the deadline discriminates pathological
*shape*, not *size*). When a schema is passed, the budget bounds the schema
alignment layer too: the key-remap ladder, the union and type-union branch
retries, scalar coercion, missing-key fill, enum suggestion scoring, and
validation all sample the same clock, with the same soft bound (at most one
property or one union branch past expiry). The enum suggestion loop
reads the clock before every member's comparison and hands the clock's
remaining budget to each jaro-winkler score, so both the many-members axis
and the one-very-long-member axis are bounded: a wide enum of long members
raises `TimeoutError` within a small multiple of the budget instead of
running the loop to completion, and an expired clock raises — a `None`
suggestion on an expired clock would mask the timeout as a plain data
miss. The key-remap ladder's fuzzy tier samples the same way — a forced
clock read per property (short window-disjoint key comparisons never
consult a clock internally) plus the remaining budget handed to each
comparison — so the one-unknown-key-over-a-wide-schema axis is bounded
like the enum's, by the same design. It applies to all three spellings and is checked with
the GIL released, so `TimeoutError` is raised after reacquiring it, the
same shape as `diff_opcodes`, including the message:
`"<spelling> deadline exceeded: elapsed 101.2ms > deadline_ms 100.0ms"`.

Two limits. The bound is *soft*: the tight loops sample the clock
1-in-256, but every O(n) unit (a buffer edit, a long scan, a wide span
build, one validation pass — the validator crate's error-carrying
`validate` is the most expensive opaque unit, so the validity gate rides
its boolean API and `validate()` always reads the clock before it) forces
the very next check to read it, so at most one such unit
runs past an expired budget (measured worst overshoot ~8% at n=1M). And
when a schema is passed, the schema's own PRE-alignment phase — the
repairer's construction: the resolve walk, the root validator's
`validator_for` compile, the address-set walk, all eager and linear in
the schema's size — runs BEFORE the clock is armed (the budget attaches
to the constructed repairer, `mod.rs` arms it right after `new`), so a
wide schema's fixed phase is not deadlineable: ~0.5s at 100,000
properties, whatever the budget. The alignment layer that follows samples
the clock per property, so the phase is the overshoot's whole body for a
wide-schema call (a 5ms budget over a 100k-property schema raises at the
first ladder consult, ~0.5s in); making that phase interruptible is a
design change (the compile is the validator crate's one opaque call), not
a sampling one. The
schema alignment layer shares the same clock throughout, including the
salvage unwrap's nested repair: a `salvage=True` call inherits the
caller's budget inside the unwrap instead of restarting unbounded. And
it bounds CPU *time*, not native stack growth: a runaway continuation
recursion can still overflow the stack before the budget expires; that
class is depth-guarded separately (`MAX_NESTING`), not time-bounded.
Cost when unset: no clock reads on the valid-JSON fast path (only
predictable no-meter branches), and one predicted branch per dispatch turn
in the repair parser (measured ~+6% worst-case
on a multi-MB `skip_json_loads=True` parse). Cost when set: ≤2% on
top of that (the checks are sampled).

Argument contract: a non-`str` `s` raises `TypeError` (pyo3 extraction); a
`schema` that is not a dict, bool, model, or `None` raises
`ValueError("schema must be a JSON Schema dict, boolean schema, or pydantic
v2 model.")`; a bad `locale` (below) raises a `ValueError` naming it; a
lone surrogate in `s` raises `UnicodeEncodeError` at the argument boundary,
the same str-in convention every function here documents.

**GIL.** One detached native pass covers the fence pre-pass, the repair
parse, the schema alignment, and the validator compile. The GIL-held
residue is the caller-supplied `schema` dict walk (converted into the
internal value tree before the pass starts) and the return marshalling
after it: one string for this spelling; for `tors.repair_json_loads` and
`tors.repair_json_diagnostics`, the construction of the Python object tree
and the diagnostics list, O(result): the same disclosed marshalling class
the list-returning search functions document (see `tors.find_patterns_iter`'s
O(matches) note and [Performance](performance.md)).

**Divergences from upstream json_repair**, the complete list; the
differential suite pins everything else to json-repair==0.64.2:

- **Not ported**: `stream_stable`, the text repair log (superseded by
  `tors.repair_json_diagnostics`), the file and CLI flavors
  (`json_fd`/`load`/`from_file` and the CLI module), `json.dumps`
  pass-through kwargs beyond `ensure_ascii`, and the `schema_repair_mode`
  string (the `salvage=` bool instead).
- **`prefixItems` array repair guidance**: draft 2020-12 tuple schemas do
  not steer repair through `prefixItems`; only `items` is consulted when
  coercing or filling array members. Validation still honors
  `prefixItems` (through `prepare_for_validation` and the Rust
  `jsonschema` crate), so a tuple schema is enforced on the repaired value;
  only the repair hints are missing.
- **`x-json-repair-property-aliases`**: upstream 0.64.2's field-name
  lookup through the annotation a pydantic `ConfigDict(populate_by_name=True)`
  model carries is not ported; a schema is looked up by its `properties`
  keys alone.
- **Lone surrogates**: a `\uXXXX` escape that decodes to an unpaired
  surrogate becomes U+FFFD (a Rust string cannot hold a lone surrogate,
  and pyo3 could not return one anyway). Input text containing literal lone
  surrogates never reaches the parser: it raises `UnicodeEncodeError` at
  the argument boundary, the same str-in convention every function here
  documents.
- **Non-ASCII digits**: Unicode Nd digits beyond 0-9 (Arabic-Indic and
  friends) do not enter the number path: upstream's `str.isdigit` is
  Unicode-wide, tors's check is ASCII-only. Pure runs (like `"١٢٣"`) fail
  to repair on both sides; a non-ASCII digit leading ASCII digits
  (`"²5"`) makes upstream abandon the value where tors skips the mark and
  parses the digits, the one mixed-run shape where the classes differ.
- **Fenced top-level scalars and missing-opening-brace objects**: the fence
  pre-pass unwraps a single fenced block before parsing, so fenced top-level
  scalars recover where upstream returns `""`, and fenced objects missing
  their opening `{` (e.g. ```` ```\n"": 0}\n``` ````, `~~~\n"a": [1]}\n~~~`,
  ```` ```\n"a": {"b": 1}}\n``` ````) recover the whole object (and raise
  `ValueError` under `strict=True`) where upstream does not compose fence
  unwrapping with missing-opening-brace recovery.
- **Oversized integers**: the strict decode (the fast path and the
  missing-opening-brace recovery) has no CPython
  `sys.set_int_max_str_digits` cap, so `repair_json` emits the exact
  integer digits. Upstream's `json.loads`/`raw_decode` raises instead: its
  ordinary repair lane quotes the digits as a string, while its
  missing-opening-brace recovery returns `""` because the insertion is
  insufficient. The object-returning `repair_json_loads` and
  `repair_json_diagnostics` spellings still honor the interpreter's current
  digit cap when marshalling the exact integer to a Python `int`.
- **The validation boundary**: schema validation runs on the Rust
  `jsonschema` crate, so failure-message wording is that crate's, not
  Python `jsonschema`'s; a constrained schema position — an `enum` member
  value, `const`, `minimum`, `maximum`, `exclusiveMinimum`,
  `exclusiveMaximum`, or `multipleOf` — carrying an integer outside the
  exact-integer range (`i64::MIN`..=`u64::MAX`) refuses the schema
  outright with a `ValueError` naming the position's JSON pointer
  (e.g. `/properties/count/minimum`): compiled as `f64`, such a
  constraint cannot distinguish neighboring integers, so it would
  silently accept values the schema rejects, and tors refuses to guess
  rather than validate lossily (in-range integers — the whole
  `i64`/`u64` span — are exact and never refuse; schema floats keep the
  historical lossy-float reading, and the document's own huge integers
  are untouched); non-finite numbers under a schema raise `ValueError`
  where Python tolerates `NaN`; union branches are validated wrapped so
  `#/...` refs keep root scope (a pathological subschema-local `$defs`
  shadowing root `$defs` diverges). `format` is unasserted on both sides:
  upstream passes no `format_checker`, and tors matches it.
- **Deep nesting**: `ValueError("Input nesting exceeds the supported parser
  recursion depth.")` at 200 nested containers, where upstream raises an
  uncaught `RecursionError` at roughly its own recursion limit: the same
  failure normalized into the error catalog at a lower, pinned threshold.
  Nested empty or set-like objects that trigger an empty-object retry (for
  example `{{... 'x' ...}}`) spend one depth unit on `{` entry and one on the
  retry descent, so 100 nested retried objects are accepted and 101 raise the
  same `ValueError`.
- **Shared-reference schemas**: the schema walk visits every path, so a
  schema built from shared references (48 nested shared lists, depth 48)
  would expand exponentially; the walk caps container visits at the canon
  walk's 2,000,000-node ceiling and refuses past it with a catchable
  `ValueError` ("Input schema visits too many objects"). A legitimately
  large FLAT schema of the same node count is unaffected — the cap counts
  container visits, and a flat schema's cost is linear in the caller's own
  input.
- **On by default, tors-native**: key-typo remap, enum "Did you mean ..."
  suffixes,   date/uuid normalization, numeric extraction tiers, and the
  diagnostics output are extensions upstream does not have; see
  `tors.repair_json_diagnostics`. One consequence: on the strict fast path
  tors normalizes already-valid values (date formats, fold-matching key
  spellings, directly-declared `properties` and `allOf` members) where
  upstream's valid-JSON shortcut returns them untouched, matching what
  upstream's own repair lane does with `skip_json_loads=True`, so tors is
  self-consistent across its two lanes for everything except
  `oneOf`/`anyOf`-wrapped guidance, where the fast path does not guess
  which branch applies (upstream's fast path has the same
  reach).

**Async**: `await tors.aio.repair_json(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). The whole repair pass is one detached native pass (a 12 MiB damaged payload repairs in a 122 ms wall, ratio 0.08) whose documented measurements reach seconds and minutes on large inputs, so the tens-of-microsecond hop is noise on MB-scale documents; a KiB-scale LLM snippet repairs in microseconds, prefer the sync spelling there.

## `tors.repair_json_loads`

```python
def repair_json_loads(
    s: str,
    *,
    skip_json_loads: bool = False,
    strict: bool = False,
    schema: dict[str, Any] | bool | JsonSchemaModel | None = None,
    salvage: bool = False,
    locale: str | dict[str, str] | None = None,
    deadline_ms: float | None = None,
) -> dict[str, Any] | list[Any] | str | int | float | bool | None: ...
```

The `json.loads` drop-in spelling of `tors.repair_json`: the same repair
pipeline and the same knobs (`skip_json_loads`, `strict`, `schema`,
`salvage`; see `tors.repair_json`'s docs above), with the decoded object
returned directly instead of a re-serialized string, so a repaired document
goes straight into use with no `json.loads` round trip. There is no
`ensure_ascii` here because nothing is serialized. The empty-string
sentinel carries over as a real `""` return ("nothing recoverable",
ambiguous with a legitimately repaired top-level empty-string value, the
same collapse upstream's `loads` has). Under `schema=` the sentinel is
schema-validated instead: a non-string-typed schema turns "nothing
recoverable" into the same `ValueError` every other nonconformant value
raises; see `tors.repair_json`'s sentinel paragraph above.

```python
tors.repair_json_loads("{'users': [{'name': 'Ada',}]}")
# {'users': [{'name': 'Ada'}]}
```

**Async**: `await tors.aio.repair_json_loads(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). It is `tors.repair_json`'s exact pass with the decoded object marshalled out, so the same story holds: the hop is noise next to a multi-MB repair, real overhead next to a microsecond-scale KiB snippet; prefer the sync spelling on snippets, `tors.aio` on documents.

The two decoded spellings are total over surrogate-free input and agree with
the string spelling by construction: for any such `s` whose repair completes,
the value returned here equals `json.loads(tors.repair_json(s))` (the
empty-string sentinel counting as `""` on both sides). Raw lone surrogates
and deadline expiry keep their documented exceptions. When `json.loads`
refuses an oversized integer, both
decoded spellings raise that same `ValueError` while `repair_json` emits
the exact digits, as described above. Diagnostics applies the same guard
to oversized integers in action `from`/`to` payloads, so it can also refuse
when the repaired value itself no longer contains the integer. Shared
repair refusals carry the same `ValueError`, and neither decoded spelling
ever surfaces a `json.JSONDecodeError` or a `RecursionError`. Marshalling
a repaired tree is an iterative walk, so a deeply repaired document cannot
overflow the native stack on the way to Python objects.

## `tors.repair_json_diagnostics`

```python
def repair_json_diagnostics(
    s: str,
    *,
    skip_json_loads: bool = False,
    strict: bool = False,
    schema: dict[str, Any] | bool | JsonSchemaModel | None = None,
    salvage: bool = False,
    locale: str | dict[str, str] | None = None,
    deadline_ms: float | None = None,
) -> tuple[dict[str, Any] | list[Any] | str | int | float | bool | None, list[RepairAction]]: ...
```

The `(value, diagnostics)` spelling: `tors.repair_json_loads`'s exact
result paired with one `RepairAction` record (the `TypedDict` re-exported as
`tors.RepairAction`) per repair action taken. Upstream narrates
these actions to its `logging` facility; tors does not port that text log:
this function is the replacement, the same narration as data. Each record
carries `action` (from the closed vocabulary below), `path` (json_repair's
path spelling: `"$"`, `"$.key"`, `"$.items[3]"`), `detail` (one human
sentence), and, where the action has them, `from`/`to` (the value before
and after) and `suggestion`. The vocabulary:

| action | when it fires |
|---|---|
| `coerce` | a scalar is converted to the schema's type: `"4"` → 4, `"4.0"` → 4, `4` → `"4"`, `"1.5"` → 1.5, `"yes"`/`"on"`/`"1"` → `true` and `"no"`/`"off"`/`"0"` → `false`, a number to its truthiness |
| `fill` | a missing value (an object value slot that runs straight into `,` or `}`, e.g. `{"key":}`) is filled from the schema: `const`, else `enum[0]`, else `default`, else the type's empty value (`""`, `0`, `false`, `[]`, `{}`, `null`) |
| `insert_default` | a property absent from the object whose subschema declares `default` (and is not `required`) gets that default |
| `remap_key` | tors-native: a key matching no property is remapped to the closest property name; thresholds below |
| `suggest` | tors-native, report-only: a near-miss that was not auto-corrected: a key, an enum member, an ambiguous date, or a disclosed numeric-format assumption, per the four features below |
| `drop_property` | an extra property not covered by the schema is dropped (`additionalProperties` does not allow it) |
| `drop_item` | an array item is dropped: invalid under its item schema while salvaging, or beyond tuple-form `items` not covered by `additionalItems` |
| `unwrap_string` | a string value holding a JSON document is parsed and unwrapped to the object/array the schema expects (under salvage, repaired first if merely malformed) |
| `wrap_array` | a non-array value is wrapped in a single-element array to match an array schema |
| `fill_required` | salvage: a `required` property missing from the object is filled from its subschema's `default`/`const`/`enum[0]` |
| `format_date` | tors-native: a date/date-time string is normalized to the RFC 3339 form; below |
| `skip_fragment` | salvage: a top-level fragment that does not match the schema is skipped while hunting for one that does |
| `map_array_to_object` | salvage: a list with exactly the schema's property count is mapped onto those property names, in order |
| `unwrap_root_array` | salvage: a single-item root array `[{...}]` is unwrapped to `{...}` |

**Scope of the log (v1).** Parser-level repair narration (the syntax-layer
fixes `repair_json` performs without a schema) is not recorded yet, so a
schema-free call returns an empty list; the log covers schema-layer actions
and the tors-native suggestions below.

**Key-normalization ladder (deterministic tier).** A key that differs
from a property only by case or separator style (`first-name`,
`First Name`, `FIRST_NAME` → `first_name`) remaps with confidence 1.0
(the match is exact after folding, not a guess), so it fires even on
permissive schemas and on the valid-JSON fast path (the un-remapped shape
strands real data on a dead key while the property takes its default).
One guard keeps it safe: the rename is kept only when the value can live
under the target property (a speculative repair through it succeeds), so
an incompatible value keeps its original, already-valid key instead of
turning valid input into a coercion failure. This tier also reaches
`allOf` members (pydantic's inheritance shape); `oneOf`/`anyOf` stay
unreached on the fast path.

**Key-typo remap.** When an object key matches no `properties` entry and no
`patternProperties` pattern, tors scores candidates with `tors.jaro_winkler`
(exhaustively for schemas with up to 64 properties; above 64 properties, a
bounded signature index over 2–4 char prefixes/suffixes, first/last-char +
length buckets, and short-key buckets shortlists up to 32 candidates per
unknown key, prioritizing non-truncated buckets) and remaps it (`from` the
old key, `to` the new) only when the evidence is strong AND the alternative
is loss or failure: the best score is >= 0.75, it is unique (the second-best
more than 0.05 lower) and came from a non-truncated bucket on indexed
schemas, the target property is absent from the object, and either
`additionalProperties` is false (the key would otherwise be dropped) or the
target is in `required` (validation would otherwise fail). An exact
case-insensitive match scores a perfect 1.0. Below the remap bar (or when an
indexed winner comes only from a truncated bucket), a best score >= 0.60
still emits a report-only `suggest` diagnostic and falls through to upstream
semantics: no remap, no drop, the key keeps its spelling.

**Enum suggestions.** When a value fails an `enum` check (never `const`),
the `ValueError` gains " Did you mean '...'?" naming the closest string
enum member under the same jaro-winkler >= 0.60 threshold, plus a
`suggest` diagnostic. Enum values are never auto-remapped: a near-miss is
reported, not guessed.

**Date, time, and uuid normalization.** For string values whose subschema
declares `format: "date"`, `"date-time"`, `"time"`, or `"uuid"` (directly
or through an `allOf` member), accepted forms normalize: ISO dates
(`YYYY-MM-DD`, two-digit padded) and slash dates (`YYYY/MM/DD`,
padding-tolerant); date-times `<date>[T ]HH:MM[:SS[.frac]]` on either date
spelling; month-name forms (`March 15, 2024`, `15 March 2024`,
`15 Mar, 2024`, case-insensitive). Dates come out `YYYY-MM-DD`;
date-times come out `YYYY-MM-DDTHH:MM:SS[.frac]` (seconds always
emitted, the fractional part trimmed to its shortest exact form), and an
input that carried an offset (Z or ±HH:MM/±HHMM) normalizes to its UTC
instant with a `Z` rendering (`2024-03-15T14:30:00+0530` →
`2024-03-15T09:00:00Z`); a missing offset stays missing. `format: "time"`
gains seconds (`14:30` → `14:30:00`); `format: "uuid"` canonicalizes to
lowercase when the shape is a UUID (non-UUID strings pass through for
validation to judge). Numeric `X/Y/YYYY` (or `YYYY/X/Y`) forms coerce only
when a component over 12 disambiguates month from day; when both
candidates are 12 or under (`03/04/2024`) the date is ambiguous and gets a
`suggest` diagnostic instead of a guess. Invalid calendar dates
(month lengths, leap years) are left for validation. `format` is not
otherwise enforced: upstream passes no `format_checker`, and tors matches
it; this normalization is the one place `format` is consulted at all.

**Numeric coercion ladder and `locale`.** String values under an
`integer`/`number` property climb a four-tier ladder: (1) the whole
trimmed string parses; (2) the string minus unambiguous noise (underscores,
fullwidth and Arabic-Indic script digits, and, with a known locale, that
locale's own separators) parses; (3) exactly one number token in the prose
extracts (`"USD 50"` → 50, `"$1,234.56"` → 1234.56, `-"50"` → -50), with
percent suffixes read by the declared type (`"50%"` → 0.5 on `number`
fields, the fraction; → 50 on `integer` fields, the percent count); (4)
Auto mode's separator-ambiguity resolution, below. A dropped decimal
marker never extracts (`.5` on an integer field refuses, never 5), and
Python's unbounded integer semantics hold at any magnitude:
`"12345678901234567890123"` coerces exactly, never a saturating cast.

`locale=` tells tors which separator convention the model uses: a BCP 47
tag string (`"de-DE"`, case-insensitive, `-` or `_`; region variants like
`de-CH` carry their CLDR separators; Lakh-style grouping locales such as
`en-IN` are refused) or a dict `{"decimal": ..., "grouping": ...}` of
one-character separators for conventions the table does not carry. With a
known locale every form is deterministic: `"1,234"` reads 1.234 in German
and 1234 in English, by data rather than by guess. The default (`locale=None`,
Auto) assumes en-US for the separator-ambiguous shapes, but never
silently: both readings are extracted and filtered by the declared type
and the property schema, a single surviving reading is the deterministic
answer (silent), and when both survive the en-US reading wins with a
`suggest` diagnostic naming the discarded reading's `locale=` override
(`"1,234"` on a number field → 1234 plus `locale='de-DE'`). A single
separated number whose readings all fail the declared type refuses with
the retry-able hint (`pass locale='en-US' or 'de-DE' ...`); prose without
a single number gets the plain upstream refusal.

```python
value, diags = tors.repair_json_diagnostics(
    '{"count": "4"}',
    schema={"type": "object", "properties": {"count": {"type": "integer"}}},
)
# ({'count': 4}, [{'action': 'coerce', 'path': '$.count', ...}])
```

**Async**: `await tors.aio.repair_json_diagnostics(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). Same detached pass as `tors.repair_json`, with an O(actions) diagnostics list added to the residue, so the guidance is unchanged: prefer the sync spelling on KiB-scale snippets, `tors.aio` on MB-scale documents.

## `tors.JsonRepairer`

```python
class JsonRepairer:
    def __init__(self, *, ensure_ascii: bool = True) -> None: ...
    def push(self, chunk: str) -> str: ...
    def end(self) -> str: ...
    def snapshot(self) -> str: ...
    def reset(self) -> None: ...
```

The stateful incremental repairer for LLM token streams: the same repair
semantics `tors.repair_json` applies whole-text, applied chunk by chunk as
the tokens arrive. **Why it exists**: a token stream cannot call
`repair_json` per chunk. The engine owns the whole input and re-decides it
with lookahead and splices; re-running any whole-text pass per push re-parses
the accumulated text every time, the quadratic shape the
suture/repair-json-stream publish measures at ~15x the wall when the chunk
count quadruples. `JsonRepairer` is the streaming answer: one left-to-right
state machine (the container stack, the string/escape state, one pending
token), every chunk processed exactly once, nothing ever re-parsed: the total
work is linear in the total bytes at any chunk size (~4x wall per 4x input,
pinned; at a fixed 4KiB chunk size the machine streams 128KiB in 2.55ms and
512KiB in 10.87ms, ratio 4.26, ~2.1x per doubling, and the 128-push stream
costs 0.54x one whole-text repair of the same text). The documented
anti-pattern (a per-chunk re-parse) measures ~16x on the same pin and fails
it.

**The contract**. `push(chunk)` feeds one chunk and returns the text THIS
call newly emitted: canonical JSON with the stream's open state still open
(the delta; a pending number or bare word streams out when its run
terminates). `snapshot()` renders the current state closed: the pending
token resolved, the open string quoted shut, the open containers closed;
the result is loadable JSON at every point of the stream (the live-preview
shape), it never consumes anything, and `snapshot() == end()` on the same
prefix, always (pinned at every split position of the sweep corpus).
`end()` finalizes: the truncated-output heal; a second `end()` returns the
same text; `push` after `end()` raises `ValueError`; `reset()` restores a
fresh state. `push` returns the newly emitted text rather than the whole
document so far because a per-push whole-document return is itself
O(stream) marshalling per chunk: the same quadratic-per-chunk class the
linearity pin gates; concatenate the deltas to reconstruct the emitted
stream, and treat `snapshot`/`end` as the authority (a late repair that
retracts text — the dangling-member drop, the grouping-paren unwrap, the
empty-element retract, the array lane's stray-`...` and strictly-empty
item drops and the deferred-escape re-render, truncates or drains the
emitted stream behind the delta cursor).

**The deferred-escape strings** (the weekly-fuzz crash class): the
whole-text engine's two lanes decode `\f` and `\/` differently, and the
lane that decides is the one a stream cannot know at the string's own
close. The strict lanes (the whole-input `json.loads` fast path, the
repair parser's suffix probe) decode both through the canonical table;
the repair lane accepts neither: the backslash stays a literal
character in the value and the re-dump re-escapes it (`\f` to `\\f`,
`\/` to `\\/`), and the repair lane decides whenever the document is
cut, a paren opened anywhere, or the parse was otherwise repaired
mid-document. A string whose raw source holds one of those escapes (or
an odd backslash run of three or more, which the repair lane's run scan
collapses differently, or a misescaped non-active delimiter) therefore
does not commit its rendering at its own close: the rendering streams
verbatim, but the repairer holds the string's raw source as a
deferred-escape mark and resolves every mark at `end()`/`snapshot()`
close time, verbatim when the strict lanes decided (`["\f"]`,
`["\f%"]`, `{"\f\/%": 1}`, `["\f"]x` all keep), re-rendered through the
lib's escape normalization when the repair lane did (`["\f%"` heals to
`["\\f%"]`, `["\f", 1` to `["\\f", 1]`, `{"\f\/%": 1` to
`{"\\f\\/%": 1}`, `[[ "\f"]` to `[["\\f"]]`, `("\f")` to `"\\f"`,
`[tru, "\f"]` to `["tru", "\\f"]`). "Keep" means the strict lanes
decided and the mark resolves to the rendering as the canonical decode
spelled it, byte for byte where the escape table agrees with the
re-dump: the `{"\f\/%": 1}` keep example's emitted text is
`{"\f/%": 1}` because the canonical table MELTS the escaped solidus
(`\/` decodes to a bare `/` and the re-dump does not re-escape it --
the engine's own emitted bytes), while the `\f` stands; the mark never
re-writes such a keep, the canonical decode itself spelled it. The mark
flushes only at close
time: every separator keeps the rendering mid-stream, so the
distinction survives the separator (`["\f", 1` escapes while
`["\f", 1]` keeps), and it composes with the strictly-empty item drops,
the paren taint and multi-string documents (each string holds its own
mark); a string still OPEN at the cut is the same class — the cut's
repair lane always decides, so the in-flight content re-renders through
the same escape walk before the escape-tail rstrip (`["\f` to
`["\\f"]`, `["\/` to `["\\/"]`). The walk mirrors the engine's
smart-quote machinery: an ordinary `„` in the value pushes the lib's
low smart-quote span, and the odd backslash run's own delimiter then
joins the collapsed backslash as content instead of taking it into the
value (`["e„\\\"` repairs to `["e\u201e\\\""]`, where the plain
content collapses to `["e\""]`) — `„` is the only delimiter that
re-decides this way (`”`, a `\"` escape and a check-point `"` — the
lib's second pop arm, a plain `"` whose predecessor took the
default-append path — pop the span, spans nest),
and the drain also fires on a held partial escape at the cut
(`["\ud83d\u` repairs to `["\ufffd\\u"]` — the oracle keeping the
`\ud83d` escape, the documented lone-surrogate divergence). The same
smart-quote span machinery is whole-text-only where it meets a CLOSE
quote: a slow-path string (one holding a backslash) whose value holds
an ordinary `„` absorbs its span-active close quotes as content and
runs on (`["e„\\\"""` repairs to `["e\u201e\\\"\""]`), where the
linear stream closes at the quote (`["e\u201e\\\""]`) and the tail
re-synchronizes — the string re-synchronization class above. An escape
the two lanes decode
identically never defers: the
streaming decode's own table carries the repair lane's
`\x`-plus-two-hex-digits acceptance (`\x41` to `A`) beside the strict
set.

**The escaped own delimiter and the `'`-delimited spans**: the
streaming decode's escape table carries the lib's active-delimiter arm
— an escaped OWN delimiter decodes to the delimiter alone, the
backslash dropped (`['a\'` repairs to `["a'"]`, where the invalid-escape
spelling kept both, `["a\\'"]`). A `'`-delimited string always takes
the lib's slow-path string scan (the fast path is `"`-delimited only),
so the streaming decode carries its low smart-quote span machinery
whole: an ordinary `„` pushes (the `acc[-1] != "\\"` gate included —
a `„` hard on a backslash-ending value, the halved even run's own `\`
or a decoded `\u005c`, is plain content), an ordinary `”` pops, a
`\`+`"` escape pops, and a CHECK-POINT `"` pops — the lib's second pop
arm (`_scan_string_body`'s low-span `"` arm at the loop tail, examining
the char AFTER a default-appended one; a `"` whose predecessor took any
other arm — the `„` push, the `”` pop, an escape decode, a popped-`"`'s
own literal append — is the loop-top current char and does not pop).
While a span is ACTIVE the string cannot close: the own-delimiter quote
is content (`['e„b'` repairs to `["e\u201eb'"]`). The span-active close
with a follow-up quote/terminator ahead is the engine's
`_handle_right_delimiter_candidate` lookahead's to decide (the
even-odd delimiter scan closes the string there, `['e„b'c']` to
`["e\u201eb", "c'"]`) — the linear stream's documented divergence. A
`"`-delimited string's span-active close quotes keep the string
re-synchronization class above unchanged. And the bareword-key
comma-commit's paren tail (`{kf ,"="(kf , `) is the duplicate-key
dict-update class one lib step removed: the lib's whole-text lane
re-parses the paren's dangling bareword as a duplicate member key whose
update overwrites the member's value whole (`{"kf": ""}`), where the
linear stream keeps both members (`{"kf": "=", "kf": ""}`).

**The repair semantics** match the whole-text engine's on the classes a
stream can decide per character: single-quote and curly-quote delimiters
normalize to `"`; missing commas insert and trailing commas disappear
(deferred separators: the comma emits when the next member starts, so both
are correct with no rewriting); bare words and Python literals repair
(`None`/`True`/`False` to `null`/`true`/`false`, case-insensitively —
`TRUE`/`tRuE`/`NONE` too — other bare words to strings at their own
casing, the strict special floats `NaN`/`Infinity`/`-Infinity` kept at
their exact spellings); numbers follow the engine's run-and-rollback
lanes (`1e+` heals to `"1e"`, `1,000` to `"1,000"`, `12abc` to
`"12abc"`); an object-lane number run that absorbed a comma and rewound
at an alphabetic char splits at the `:` proving the post-comma text a
key — the value renders up to the comma, the post-comma text re-enters
the key lane (`{"a": 1,7Z: 8}` to `{"a": "1", "7Z": 8}`, the engine's
own classify_object_value_comma split); comments skip (top-level ones
exactly like the engine);
tuples and groupings split the engine's own way (`(1)` to `1`, `(1,)` to
`[1]`, `{"a": (1, 2)}` to `{"a": [1, 2]}`); a closer matching a frame
below the innermost one closes the levels between (`{"a": [1, 2}` to
`{"a": [1, 2]}`). The output is
canonical `json.dumps`-parity text (the same escape table, `ensure_ascii`
the same knob), so `end()` is byte-identical to `repair_json` on the same
total text for every class above: the chunk-boundary sweep suite
(`tests/test_json_repair_streaming.py`) streams every split position of
every corpus text through the repairer and diffs the end against the
whole-text engine, the oracle (`json-repair`, exact-pinned) covering the
repaired-complete case, and hypothesis streams random JSON documents
through random chunkings the same way. The array lane's item drops are
part of that claim: a cut whose open string holds the stray `...` run,
and a cut after a whitespace-followed strictly-empty item, both
reproduce the whole-text answer byte for byte (pinned in the machine's
own test module and exercised by the fuzz target's engine-parity gate).

**Partial literals, the decided case**: there is NO `tru` -> `true`
healing. The engine's own partial semantics decide, and the stream
reproduces them exactly: `repair_json("tru")` is `""` (a top-level word is
prose unless the whole input is one strict JSON value) and
`repair_json('{"a": tru')` is `{"a": "tru"}` (a bare word in a container is
a string), so a `tru` arriving at the end of a stream heals to the string
`"tru"` in context, or to the empty sentinel at a clean top level, and
never to a guessed `true`. Mid-stream the run is held back as a pending
token (a push returns the text emitted so far, `""` here), not passed
through raw. Deciding otherwise would break the end-equals-engine
differential this surface is tested with.

**The truncation heal** (`end`/`snapshot` on a cut-off stream): an open
string closes with `"` — its content rstrips first (Python's whitespace
set: `{"k": "a b ` heals to `{"k": "a b"}`, `{"k": "a\n` to `{"k": "a"}`,
the engine's own escape-tail heal), and a content holding a
repair-lane-divergent escape resolves it first through the repair lane's
own normalization — the cut's repair lane always decides, so the open
string's escapes re-render exactly like a closed deferred-escape
string's mark (`["\f` to `["\\f"]`, `["\/` to `["\\/"]`, `{"k": "x\n\f`
to `{"k": "x\n\\f"}` — the rstrip is the tail's, the mid-string
newline-escape stands); a closed string that ENDS the stream
on a newline-run loses the run (`{"k": "a\n"` to `{"k": "a"}`, a tab or a
mid-string newline passes); open containers close with their own brackets
— a still-open EMPTY container drops whole at an item position (`[[` to
`[]`, `[1, [` to `[1]`) and closes at a member-value position or the root
(`{"a": [` to `{"a": []}`), and an array's trailing strictly-empty member
drops with it (`[[], []` to `[[]]`, `[1, []` to `[1]`), the cascade
walking up the stack; the array lane's own item drops reproduce too —
the stray `...` (an item whose parse is the exact string `"..."` with
the parse ending on a `.`: the cut's open string ` [\r\r"...` to `[]`,
a bare number-run `[1, ...` to `[1]`, the closed `["..."]` element
staying) and the strictly-empty item whose next char is not a separator
(`[[] ,` to `[]`, `[[] , 1` to `[1]`, the comma directly after the
element keeping it — `JsonRepairer`'s streaming rule is LOCAL to the
element's own array's closing shape: a trailing separator where a value was
required drops it (`[[] ,]` to `[]`, `[1, [] ,]` to `[1]`, `{"a": [[] ,]}` to
`{"a": []}` — a trailing comma is never strict-valid, so neither fast path can
cover the array and the repair lane's skip fired), a proper close keeps it
matching batch `repair_json` on self-contained strict-valid documents and
valid-root-plus-garbage inputs (`[[] , 1]` to `[[], 1]`, `[true, [] , 1]`,
`[[] ]` to `[[]]`, `{"a": ["" , 1]}` to `{"a": ["", 1]}`, `[[] , 1] x` to
`[[], 1]`) — note that an ancestor or unrelated syntax error that forces batch
`repair_json` off its strict fast path onto its repair lane (such as
`{"a": [[] , []] ,}` or `{a: [[] , []]}`) drops whitespace-followed empty
elements even inside a properly closed inner array where `JsonRepairer` keeps
them — a cut root drops every mark still alive (`[[], [[] , 2], 3` to
`[[], [2], 3]`), a whitespace-held decision followed by anything but a
separator drops with the stall guard eating the whitespace (the char
re-parsing as the next member: `[[] x, 1]` to `["x", 1]`) or the char
itself (`[[]x]` to `[]`), and the paren taint never defers (a
paren-derived or paren-enclosed element drops on the first char,
whatever it is: `[() ]` to `[]`, `[([] , 1)]` to `[[1]]`, keeping only
for a directly-arriving `,`/closer: `[()]` to `[[]]`); the pending
number/word resolves by the same
rules
that terminate it mid-stream — through the literal table, so the special
floats' spellings heal to strings (`[NaN` to `["NaN"]`, where the
complete document keeps the float) and a number-born word drops its
stray leading sign (`{"a": -NaN` to `{"a": "NaN"}`) — the rewind-born
word further takes the string lane's entry skip, dropping the run's
leading non-alphanumeric garbage before the literal check (`[.t]` to
`["t"]`, `[.true]` to `[true]`, `[.5x]` to `["5x"]`, `[-.t]` to `["t"]`;
the strict `-Infinity` spelling keeps its float) — an element that
renders empty retracts whole (`[1, -` to `[1]`, the engine's falsy-nudge
rule), a missing value after `:` heals to `""`, a missing KEY drops the
whole pair (`{: 1}` to `{}`, the valid `{"": 1}` passing through
untouched), and a trailing separator disappears. The object-KEY lane
runs the string semantics too: an unquoted key attempt's leading
non-alphanumeric garbage drops at the commit (`{-ab: 1}` to
`{"ab": 1}`, `{.5: 1}` to `{"5": 1}`), and a whitespace holds the
attempt for the next char — it commits at its `:`, else it invalidates
and the key loop retries from the next word (`{a b: 1}` to `{"b": 1}`);
an attempt that strips to nothing drops the pair whole (`{-: 1` to
`{}`).
Escapes and surrogate
pairs are machine state: a backslash, a `\u` escape's hex digits, or the
two escapes of a surrogate pair may straddle chunks freely; a lone
surrogate escape decodes to U+FFFD, the engine's documented divergence
from the oracle.

**Top-level strings, the mid-stream vs end distinction**: a top-level
string is a provisional scalar, exactly like a number or a word: the
pushes emit nothing while it streams, and the snapshot is the end's own
answer (the pinned `snapshot() == end()` invariant). At `end()` the
commit equals the whole-text engine's: a completed strict double-quoted
string commits (`"hi"` to `"hi"`); a single-quoted one was prose to the
engine (`'hi'` to `''`). Mid-stream the two spellings are held
identically — the distinction is only ever visible in what `end()`
commits.

**Documented divergences** (the full list; the output stays valid JSON or
the empty sentinel in every case): the engine's deep string
re-synchronization (it terminates a damaged string at a structural closer:
`{"a": "hello}` to `{"a": "hello"}`) and doubled-quote/escape repair are
whole-text-only, the stream closing strings at the delimiter or at `end`;
the engine's in-container comment consumes the value after it
(`{"a": /*x*/ 1}` to `{"a": ""}`) where the stream skips the comment and
parses the value; whole-document missing-opening-brace recovery
(`"": 0}` to `{"": 0}`) needs lookahead to the end of the input to prove
one `{` insertion strict-valid, so the stream does not perform it (feed
whole documents to `repair_json` when that recovery matters); multiple
top-level values keep the first (the engine may
array-wrap: compose with `repair_json` when that matters); the fence
pre-pass is not streamed (feed unwrapped text, or compose with
`tors.extract_code_blocks`); a missing colon inserts one and keeps the
value where the engine's repair lane heals `{"a" 1}` to `{"a": ""}`; the
first-member dangling-key shape heals to `{}` where the whole-text
engine falls back to an array (`{"a"` to `["a"]`); the strict-vs-repair
split on trailing tails (the engine's REPAIR lane decides by the WHOLE
input: the complete document `{"a": "x\n", "b": 1}` keeps the string's
newline and `[NaN, 1]` keeps the float, but the cut `{"a": "x\n", "b": 1`
strips the newline and `[NaN, 1` quotes the float — the stream keeps the
strict spelling mid-document and matches only the tail-of-stream cases:
the string last before the cut, the word still in flight); the paren-with-
colon conversion (the engine turns a colon inside the parenthesized
container into an object: `("a": ` to `{"a": ""}`, the stream `"a"`); the
mismatched-closer garbage where the engine's whole-text close-up
re-decides earlier structure (both outputs valid); the comma-glue split's
optimistic residual (the object-lane comma-glue rewind SPLITS at the `:`
proving the post-comma text a key — `{"a": 1,7Z: 8}` to
`{"a": "1", "7Z": 8}`, the engine's own classify split — but the engine's
recoverable-value check needs the post-colon value's own tail to the
object's `}`, which a linear machine has not seen: a bare-word value whose
tail holds a quote before the close, or a cut before the close, keeps the
comma on the engine's side where the stream split — `{"a": 1,b: x"y}` to
the engine's `{"a": "1,b: x"}`, the stream `{"a": "1", "b": "x\"y"}`); the
word-swallow (a
bare word born at an array position runs past a mismatched closer in the
engine's reparse: `[1e}` to `[1, "e}"]`, the stream `[1, "e"]`); the
unquoted-value run's absorption (the engine's unquoted-value lane eats
container chars and internal whitespace into the string and re-decides
literal prefixes: `[{"b": undefined},]` to `[{"b": "undefined},"}]` where
the stream keeps `[{"b": "undefined"}]`; `[null x]` to `[null, "x"]`
where the stream gives `["null x"]`); the empty-object fallback's body
reparse (an object closing empty over a non-trivial colon-free body
re-parses the body as an array — the stream reproduces it only when the
body recovers nothing: `{]}` to `[]` and `{"a": {(]` to `{"a": []}` match,
while `{ x}` to the engine's `["x}"]` stays `{}` in the stream); duplicate
object keys (the dict update-in-place: `{"a": 1, "a": 2}` to `{"a": 2}`,
the stream keeps both members); the unquoted-value `}`-absorption without
the ws (a non-strict run VALUE at an object's close absorbs the object's
own `}` when the tail past it holds two chars before the next `}`:
`{"a": b}66` to the engine's `{"a": "b}66"}`, the stream `{"a": "b"}`); a
lone high surrogate escape followed by another escape (the engine's
whole-text string-repair lane re-decides the escape run: `["\ud83d\falsee"`
to the engine's `["\ufffd\\falsee"]`, the stream `["\ufffd\falsee"]`); the
missing-colon shape with a container where the colon was due (the engine's
object loop consumes the container-open as the colon-substitute and its
repair lane empties the array: `{"a" [[] , 1]}` to `{"a": []}`, the stream
`{"a": [[], 1]}`); the completed-paren taint on a later deferred element
(a paren anywhere kills both fast paths, so the repair lane decided:
`[(2), [] , 1]` to the engine's `[2, 1]`, the stream `[2, [], 1]`); the
comma-first tail after a valid root (the suffix probe is gated on
non-comma trailing content: `[[] , 1] ,` to the engine's `[1]`, the
stream `[[], 1]`); and the
compound missing-key shape no longer diverges (the key lane's string
semantics commit `{: 1, : 2}` to `{"1,": 2}` the engine's own way).

**Argument contract**: `push` takes exactly a `str` (`TypeError` otherwise;
a lone surrogate in it raises `UnicodeEncodeError` at the boundary, the
standard str-in convention); past the 200-container nesting cap `push`
raises `ValueError` with the engine's normalized message (`reset()` before
reuse); `push` after `end()` raises `ValueError`. The repairer owns mutable
native state: single-thread ownership, one repairer per stream, like a file
object.

**GIL**: each method's whole machine pass (`push`: O(chunk); `end`/
`snapshot`: the close-time render) runs under one `py.detach`; the GIL-held
residue is the O(delta) string return of `push` and the O(document) string
return of `end`/`snapshot`, the standard str-out marshalling class.

```python
r = tors.JsonRepairer()
r.push('{"name": "Ada", "tags": ["adm')
r.push('in", "act')
r.snapshot()
# '{"name": "Ada", "tags": ["admin", "act"]}'
r.end()
# '{"name": "Ada", "tags": ["admin", "act"]}'

r2 = tors.JsonRepairer()
r2.push('{"a": [1, 2')
r2.end()
# '{"a": [1, 2]}'

r3 = tors.JsonRepairer()
r3.push('Answer: {"score": 9.')
r3.end()
# '{"score": 9.0}'

r3.reset()
r3.push('[1, 2')
r3.end()
# '[1, 2]'
```

**Async**: the sync class is the streaming surface and needs no aio twin:
each `push` is O(chunk) microseconds (a token, a line), so a per-push
`asyncio.to_thread` hop would cost more than the work on every call (the
exact shape docs/async.md's KiB-scale guidance warns against), and the
caller's loop is free anyway: the pushes are plain sync calls inside the
async token loop. A whole-text async repair already exists as
`await tors.aio.repair_json(...)`; for a co-scheduled or CPU-heavy stream,
wrap the whole consume loop, not each push, in `asyncio.to_thread` in the
caller's code (see [Async use](async.md)).

Evidence: `src/json_repair/streaming.rs` (the machine, its decisions, and
the divergence list in the module docs) behind `src/py/json_repair.rs`'s
`JsonRepairer` (one `py.detach` per method); the sweep and linearity pins
live in `tests/test_json_repair_streaming.py`, the fuzz target replaying
arbitrary chunk sequences in `fuzz/fuzz_targets/json_repair_streaming.rs`.

## `tors.truncate_to_bounds`

```python
def truncate_to_bounds(
    text: str,
    max_chars: int,
    boundary: Literal["word", "sentence", "grapheme"] = "word",
) -> str: ...
```

Truncates `text` to at most `max_chars` codepoints, releasing the GIL across
the native work, cutting at the last word (default), sentence
(`boundary="sentence"`), or extended grapheme-cluster (`boundary="grapheme"`)
boundary at or before `max_chars`. `"grapheme"` and `"word"` stop once the
budget is exceeded (`O(max_chars)` prefix work on `"grapheme"` and pure-ASCII
`"word"`); `"sentence"` skips segmentation on terminator-free ASCII prefixes
and otherwise delegates to `unicode-segmentation`'s forward UAX #29 sentence
iterator stopping past `max_chars` (linear on normal prose, though a
terminator-bearing prefix or sentence extending past the limit can scan
further, inheriting upstream SB8's quadratic scan on pathological long
space/close runs after `.` / `ATerm`). The result never exceeds `max_chars`
codepoints:

- **`"word"` and `"sentence"`** compose `word_bounds`/`sentence_bounds` (the
  crate's own UAX #29 segmentation) so `text[:max_chars]` never cuts a word or
  sentence in half. Every cut point is also grapheme-cluster-safe: a
  word/sentence boundary that would split a cluster (Thai SARA AM, combining
  accents, ZWJ emoji sequences) is never used, so a combining mark is never
  separated from its base character. If no boundary fits at or before
  `max_chars` (a single word/sentence longer than the budget, or
  `max_chars == 0`), the fallback is a hard cut at the largest grapheme
  boundary `<= max_chars` (still cluster-safe, so it can land short of
  `max_chars` when the budget would otherwise split a cluster). The cut point
  is then trimmed of trailing whitespace — whole whitespace clusters only, so
  the trim never ends the result mid-cluster (a Prepend plus a no-break space
  is one cluster; its non-whitespace half keeps it whole) — avoiding dangling
  separator spaces left by `word_bounds` or `sentence_bounds` (UAX #29
  SB9–SB11).
- **`"grapheme"`** is a positional, cluster-safe hard cut at the largest
  extended grapheme-cluster boundary `<= max_chars` — never splitting
  combining marks, Thai SARA AM, ZWJ emoji sequences, or regional-indicator
  flag pairs — with **no ellipsis marker** and **no trailing-whitespace trim**
  (for a positional cut with a `…` marker, see `truncate_ellipsis` below).

`tors.truncate_to_bounds(s, n, boundary) is s` exactly when `s` already has
`<= n` codepoints (the `Cow` identity convention: zero allocation, zero
marshalling). `max_chars < 0` and an unrecognized `boundary` both raise
`ValueError` before any work runs.

```python
tors.truncate_to_bounds("cats are cute", 9)
# "cats are"
tors.truncate_to_bounds("One. Two. Three.", 10, boundary="sentence")
# "One. Two."
tors.truncate_to_bounds("cats are cute", 6, boundary="grapheme")
# "cats a"
```

**Async**: `await tors.aio.truncate_to_bounds(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.truncate_to_bytes`

```python
def truncate_to_bytes(
    text: str,
    max_bytes: int,
    boundary: Literal["word", "sentence", "grapheme"] = "grapheme",
    ellipsis: str = "",
) -> str: ...
```

Truncates `text` to at most `max_bytes` UTF-8 bytes, the wire/storage budget
shape (`utf8_byte_len`, not `len`), releasing the GIL across the native work.
The budget is bytes rather than codepoints, so a text whose codepoint count
fits can still be truncated: three CJK codepoints are nine bytes. The
`boundary` modes cut on the same UAX #29 machinery as `truncate_to_bounds`,
but every cut is measured in bytes, and `ellipsis` is appended verbatim after
the kept prefix, so the prefix budget is `max_bytes - utf8_byte_len(ellipsis)`.

- **`"grapheme"`** (default) is a positional, cluster-safe hard cut at the
  largest extended grapheme-cluster boundary whose byte offset fits the prefix
  budget, with **no** word/sentence awareness and **no** trailing-whitespace
  trim.
- **`"word"` and `"sentence"`** cut at the largest cluster-safe UAX #29
  word/sentence boundary whose byte offset fits (falling back to the largest
  grapheme-cluster boundary that fits), then trim trailing whitespace, whole
  whitespace clusters only, so the trim never ends the prefix mid-cluster.

Every mode keeps the result at or under `max_bytes` bytes and never splits a
grapheme cluster in the kept prefix: combining accents, Thai SARA AM, ZWJ emoji
sequences, and regional-indicator flag pairs stay whole or are dropped. Cluster
safety covers the kept prefix in the original text; `ellipsis` is appended byte
for byte without normalization or re-segmentation, so a bare combining mark or
ZWJ can join the final kept cluster rather than standing alone. The caller owns
the marker's shape. `"grapheme"` and pure-ASCII `"word"` stop
once the byte budget is exceeded; `"sentence"` skips segmentation on
terminator-free ASCII prefixes and otherwise delegates to
`unicode-segmentation`'s forward UAX #29 sentence iterator (linear on normal
prose, inheriting upstream SB8's quadratic scan on pathological long
space/close runs after `.` / `ATerm`).

`tors.truncate_to_bytes(s, n, boundary, ellipsis) is s` exactly when
`utf8_byte_len(s) <= n` (the `Cow` identity convention: zero allocation, zero
marshalling), so unlike the codepoint siblings a non-ASCII text is not the
identity merely because its codepoint count fits. Once truncation is required,
an `ellipsis` longer than `max_bytes` yields `""` (there is no result that can
fit), and an `ellipsis` of exactly `max_bytes` is returned on its own.
`max_bytes < 0` and an unrecognized `boundary` both raise `ValueError` before
any work runs; a lone surrogate in `text` or `ellipsis` raises
`UnicodeEncodeError`.

```python
tors.truncate_to_bytes("cats are cute", 12, boundary="word")
# "cats are"
tors.truncate_to_bytes("One. Two. Three.", 10, boundary="sentence")
# "One. Two."
tors.truncate_to_bytes("中文测试", 5)
# "中"
tors.truncate_to_bytes("abcdef", 5, ellipsis="…")
# "ab…"
```

**Async**: `await tors.aio.truncate_to_bytes(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.truncate_suffix_to_bounds`

```python
def truncate_suffix_to_bounds(
    text: str,
    max_chars: int,
    boundary: Literal["word", "sentence", "grapheme"] = "word",
) -> str: ...
```

Truncates `text` from the left to keep a suffix of at most `max_chars`
codepoints, releasing the GIL across the native work, cutting at the earliest
word (default), sentence (`boundary="sentence"`), or extended grapheme-cluster
(`boundary="grapheme"`) boundary at or after `len(text) - max_chars`.
`"grapheme"` and `"word"` run in strictly `O(N)` time (`O(max_chars)`
segmentation on pure-ASCII `"word"` after the ASCII check), while `"sentence"`
delegates to `unicode-segmentation`'s forward UAX #29 sentence iterator (linear
on normal prose, inheriting upstream SB8's quadratic scan on pathological long
space/close runs after `.` / `ATerm`). Uses `O(max_chars)` auxiliary memory,
and the result never exceeds `max_chars` codepoints:

- **`"word"` and `"sentence"`** keep whole trailing words or sentences rather
  than cutting mid-word or mid-sentence with `text[-max_chars:]`. Every cut
  point is intersected with extended grapheme-cluster boundaries (combining
  marks, Thai SARA AM, ZWJ emoji chains, and regional-indicator flag runs are
  never split) and must sit before the end of the last non-whitespace cluster
  (so a trailing newline or space segment after an oversized word falls back to
  a cluster-safe hard cut instead of trimming to `""`). If no boundary fits,
  the fallback is the smallest grapheme-cluster boundary
  `>= len(text) - max_chars` (an oversized final cluster that cannot fit yields
  `""`). Leading pure-whitespace grapheme clusters at the cut point are then
  trimmed — whole whitespace clusters only, so mixed clusters such as
  `" \u0301"` or `"\u0600\u00a0"` stay intact.
- **`"grapheme"`** is a positional, cluster-safe suffix hard cut at the
  smallest extended grapheme-cluster boundary `>= len(text) - max_chars` with
  **no ellipsis marker** and **no leading-whitespace trim**.

`tors.truncate_suffix_to_bounds(s, n, boundary) is s` exactly when `s` already
has `<= n` codepoints (the `Cow` identity convention: zero allocation, zero
marshalling). `max_chars < 0` and an unrecognized `boundary` both raise
`ValueError` before any work runs.

```python
tors.truncate_suffix_to_bounds("cats are cute", 9)
# "are cute"
tors.truncate_suffix_to_bounds("One. Two. Three.", 12, boundary="sentence")
# "Two. Three."
tors.truncate_suffix_to_bounds("cats are cute", 6, boundary="grapheme")
# "e cute"
```

**Async**: `await tors.aio.truncate_suffix_to_bounds(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.truncate_ellipsis`

```python
def truncate_ellipsis(text: str, max_chars: int) -> str: ...
```

The DB-column truncation shape: hard cut to at most `max_chars` codepoints plus
a U+2026 `…` marker, one GIL-released native pass, never mid-grapheme-cluster.
Unlike `truncate_to_bounds` there is no word/sentence awareness: a storage
bound is positional, not semantic, and the marker tells the reader the value
continues.

At most `max_chars - 1` codepoints are kept plus the one-codepoint marker, so
the result never exceeds `max_chars` (it falls short when cluster backoff
requires it: a cut landing inside a combining sequence, ZWJ emoji chain, or
regional-indicator flag pair snaps back past the whole cluster rather than
splitting it). On plain text the stored length is exactly the bound. No
trailing-whitespace trim: the cut is positional.

`tors.truncate_ellipsis(s, n) is s` exactly when `s` already has `<= n`
codepoints. `max_chars == 0` yields `""` (no room for even the marker; the
naive `value[:0] + "…"` spelling answers `"…"` here, exceeding a zero bound);
`max_chars < 0` raises `ValueError` before any work runs.

```python
tors.truncate_ellipsis("hello world", 6)
# "hello…"
```

**Async**: `await tors.aio.truncate_ellipsis(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.is_grounded`

```python
def is_grounded(
    claim: str,
    source: str,
    *,
    fuzzy: bool = False,
    threshold: float = 0.85,
    deadline_ms: float | None = None,
) -> bool: ...
```

Checks whether `claim` is grounded in `source`: a lexical check, not a
semantic/NLI one, and not a hallucination-detection model.

`fuzzy=False` (the default) is exact substring containment: the `memchr` crate's
SIMD-skipped two-way search (`memmem`, already a dependency), a byte-level find that is
UTF-8-boundary-safe by construction. `fuzzy=True` compares `claim` against
overlapping windows of `source` (stride `claim`'s length / 2) using the
only diffing engine already in the crate (the `similar` Myers engine backing
`diff_opcodes`), and reports whether the best window's region score —
`2 * matched_chars / (len(claim) + len(claim))`, the difflib ratio over
equal-length operands — reaches `threshold`. Every window is scored against
that claim-length denominator: a window truncated by the source's end (its
last, shorter window) is scored as the claim-length region it truncates —
the missing characters are mismatches, never a discounted
`len(claim) + len(window)` denominator, which would inflate a source that
just ends partway through the evidence above the identical evidence sitting
mid-source and make the verdict depend on where the evidence sits. The one
exception is a `source` shorter than the claim: there is nothing to window
over, so the whole source is the evidence and the score is one direct
difflib `2 * matched / (len(claim) + len(source))` ratio (the unwindowed
convention `tests/test_grounded.py` pins to exact difflib parity); the two
formulas agree at `len(source) == len(claim)`, so the boundary is continuous.
`fuzzy=True` is a
superset of `fuzzy=False`: an exact-containment floor runs first, so a claim present
verbatim in `source` is grounded before any windowing (independent of window alignment,
and before `deadline_ms` applies: a verbatim substring never times out). The windowed
score is consulted only when there is no exact match.

The floor guarantees the verbatim case unconditionally; near matches get a bounded
guarantee band instead of raw window luck: a same-length source region whose aligned
ratio is `r` is detected at any offset whenever `r >= max(0.75, threshold + 1/32)`:
a bounded refinement pass re-scans the best coarse windows at a fine stride, a
constant budget on top of the linear scan. One substitution in a 9+ character claim
clears the `0.85` default wherever it sits. Below `r = 0.75` detection is
best-effort (the recall floor of the DoS windowing), and a genuine region can be
evicted from the 64 refinement candidates by adversarial decoy text scoring higher —
64 DISTINCT decoy regions: windows with identical content dedup at admission (they
refine identically), so repetitive filler cannot starve a near match. That eviction
is the regime `deadline_ms` exists for (both limits are pinned in
`tests/test_grounded.py`).

Windowing, rather than one whole-string diff of `claim` against all of `source`, is
DoS discipline: the realistic RAG-grounding shape is a short claim against a
long retrieved passage, so bounding each diff's operands to roughly `claim`'s length
keeps the total work close to linear in `source`'s length instead of the O(source ×
claim) a single unwindowed diff would cost, and windows slide through one reusable
O(claim)-sized buffer, so a 12 MiB passage costs kilobytes rather than a
whole-source char vector, and an early exit stops consuming input mid-source.
`deadline_ms` (only accepted, and only
meaningful, when `fuzzy=True`) bounds the whole scan on top of that, the same
discretionary escape hatch `diff_opcodes`'s `deadline_ms` already has, checked after every window
diff, coarse and refinement alike: `TimeoutError`
on expiry naming the elapsed cost and the deadline, a positive-finite-or-`None`
precondition validated before any work runs. Even a single very large window's own
Myers search is itself deadline-bounded (`similar`'s `capture_diff_slices_deadline`),
so one pathological window cannot blow through the budget uninterrupted between checks.

An empty `claim` is vacuously grounded in anything on both paths. `threshold` must be
in `[0.0, 1.0]`.

```python
tors.is_grounded("cat", "the cat sat")
# True
tors.is_grounded(
    "the cat sat", "Lorem ipsum. The cats sit on mats today.", fuzzy=True, threshold=0.6
)
# True
```

**Async**: `await tors.aio.is_grounded(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). The default exact path is a memchr-class containment that finishes in microseconds even on MiB passages, pure overhead to hop; `fuzzy=True`'s windowed diff scan is linear in the source and is the shape a long retrieved passage makes millisecond-scale, where the hop is noise.

## `tors.highlight`

```python
def highlight(
    query: str,
    text: str,
    *,
    max_snippets: int = 3,
    max_chars: int = 400,
) -> GroundingResult: ...
```

Snippet-provenance grounding: WHERE in `text` the query's evidence sits —
the span-level provenance a search UI highlights and a citation deep-links
to. Returns a `GroundingResult` (a `TypedDict`): `snippets` — up to
`max_snippets` non-overlapping spans in position order, each a
`GroundingSnippet` (`text`, `start`, `end`, `score`) whose offsets are
Python str (codepoint) indices into the ORIGINAL `text`, so
`text[start:end]` is exactly `snippet["text"]` for every snippet — and
`score`, the best snippet's score in `[0.0, 1.0]` (`0.0` when there is no
overlap at all). This is a lexical overlap metric, not a semantic one: it
locates evidence, it does not judge answerability.

The scorer is ROUGE-W F1 (Lin 2004, "ROUGE: A Package for Automatic
Evaluation of Summaries", §3.2): a length-weighted longest common
subsequence over token sequences, recall-oriented ("does this span cover
the query's content") with a superlinear contiguity reward — terms
occurring as a contiguous run outrank the same terms spread through
filler — and the paper's Equation 15 normalization keeping every score in
`[0, 1]`. BLEU (Papineni et al. 2002) was considered and rejected for this
role: its precision-oriented, reference-anchored objective is gamed by a
one-word window and its 4-gram statistics are too sparse against a short
query.

A qualification that matters when comparing numbers: the WLCS fill runs in
a **max-on-match spelling**: Lin's Figure 3 forces a match cell to extend
the diagonal run, and tors replaces that forced-diagonal branch with `max`
against the skip options (Lin 2004, Eq. 15, with the forced-diagonal branch
replaced by max to preserve candidate monotonicity). The deviation is
deliberate: the forced diagonal is NOT monotone in the candidate (a match
cell forced to extend the run can strand accumulated credit when a later
token re-matches, so a text offered MORE source material could score LESS,
which would break the recall twin's contract). The max-on-match spelling
restores monotonicity (extending the text never lowers a coverage score,
pinned under Hypothesis attack), at the cost of compatibility: these scores
are **not bit-compatible with the official ROUGE package or the
`rouge-score` PyPI library** (the fills disagree on ~12% of random token
pairs). And because the DP keeps only two rows, it cannot represent
Pareto (value, trailing-run) states: the score is the max-on-match
recurrence, a greedy-run-weighted alignment score, not the literal
weighted-LCS optimum over all monotone matchings (a brute-force oracle
beats it on rare pairs; also pinned). Both deviations are documented
semantics, verified in the test suite, not bugs.

Tokens come from UAX #29 word boundaries (the same segmentation
`word_bounds` exposes), with one refinement: every character in the
Hiragana and Katakana blocks (U+3040–U+30FF), CJK Extension A
(U+3400–U+4DBF), the CJK Unified Ideographs (U+4E00–U+9FFF), Hangul
syllables (U+AC00–U+D7AF) and the CJK Compatibility Ideographs
(U+F900–U+FAFF) inside a word segment becomes its own token (UAX #29
keeps Katakana and Hangul runs joined, and unspaced CJK morphemes are
the standard IR per-character fallback), so text in those blocks anchors
at the same granularity the query does. The refinement does not reach
the CJK-family blocks outside those ranges: halfwidth Katakana
(U+FF66–U+FF9F), halfwidth Hangul (U+FFA0–U+FFDC) and Hangul jamo
(U+1100–U+11FF) runs stay one token, so such a run matches a query term
only whole: `ground_sentences("ｱｲｳｴｵ。", "ｳ")` scores 0.0 where the
fullwidth twin `ground_sentences("アイウエオ。", "ウ")` scores 1/3 (one
of the five run tokens matches; the contrast is pinned in
`TestCjkFilterCollateral`, `tests/test_ground_sentences.py`).
Matching case-folds and NFC-canonicalizes
(NFD accents match NFC queries); offsets land on token boundaries, which
never split a grapheme cluster, so the round-trip holds through CJK,
accents, ZWJ emoji and astral-plane text alike (pinned across all of
these by `tests/test_grounding.py`, and fuzzed for by
`fuzz_targets/grounding.rs`).

Selection: text tokens matching any query term form anchor runs; each run
expands to its UAX #29 sentence when a single sentence covers the whole run
and fits `max_chars` (the citation unit the ALCE baselines use — Gao et al.
2023, "Enabling Large Language Models to Generate Text with Citations");
otherwise the run's own token span stands, so a snippet never truncates a
matched word mid-token even when a UAX #29 sentence boundary splits it (the
standards' word and sentence rules can disagree — e.g. `"¸.À"` is one word
spanning two sentences). A snippet never exceeds `max_chars` unless a
single token is longer (a snippet always holds at least one token, even
under a budget smaller than that token). The top candidates are scored and
the greedy pass keeps the best-scoring non-overlapping set (the
attribution-report shape: different regions of a chunk support
different parts of an answer — RARR, Gao et al. 2022). The score is a
ranking signal, not an answerability verdict (Joren et al. 2024,
"Sufficient Context": sufficiency is a semantic judgment).

Pathological chunks are bounded: at most the first 16384 text tokens and
128 query terms are scanned, and at most 64 candidates reach the DP —
the DP itself is four reused row buffers sized over the candidate's
tokens (plus a lazily-grown shaping table), never an n·m matrix. An
empty or token-free query, an empty or token-free text,
and `max_snippets=0` return the empty result — degenerate input is a
valid answer, never an error; `max_chars=0` is a `ValueError`. Both
`max_snippets` and `max_chars` accept `__index__` int-likes, reject `bool`
with `TypeError`, and raise `ValueError` for negative (`max_snippets < 0`),
non-positive (`max_chars <= 0`), or out-of-range values.

```python
tors.highlight("torque spec", "The pump failed. The bushing torque spec was 42 Nm. Replaced.")
# {'snippets': [{'text': 'The bushing torque spec was 42 Nm. ', 'start': 17,
#                'end': 52, 'score': 0.44444444444444436}], 'score': 0.44444444444444436}
# (the score is exactly 4/9: 2 query terms, a 7-token sentence, one
# contiguous matched run — Equation 15's F1 collapses to 2k/(n+m) under the
# power-law shaping — printed through the DP's f64 arithmetic)
```

(The snippet's trailing space is the UAX #29 sentence convention
`sentence_bounds` documents: SB10/SB11 attach a terminator's trailing
space to the preceding sentence — the offsets are the sentence's, exactly
as documented above.)

**Async**: `await tors.aio.highlight(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). The capped grounding pass measures ~1 ms on a 2k-token chunk (docs/async.md's own thread-hop-territory threshold) and ~5.2-5.5 ms at document scale, so the hop is noise at chunk scale and up; a sentence-length text is a microsecond pass, prefer the sync spelling there.

## `tors.ground_sentences`

```python
def ground_sentences(
    text: str,
    query: str,
    *,
    max_chars: int | None = None,
) -> SentenceGrounding: ...
```

Sentence-level grounding batch: EVERY UAX #29 sentence of `text`, scored
against `query`, in position order: the bridge primitive a downstream NLI
verifier (MiniCheck/SummaC style) consumes. Returns a `SentenceGrounding`
(a `TypedDict`): `sentences`, one `GroundingSnippet`-shaped entry per
sentence (`text`, `start`, `end`, `score`), whose offsets are the
sentence's exact bounds (the tuples `tors.sentence_bounds(text)` returns)
as Python str (codepoint) indices into the ORIGINAL `text`, so
`text[start:end]` is exactly `sentence["text"]` for every sentence,
token-free sentences included, and `score`, the aggregate.

The per-sentence score is the same ROUGE-W F1 the snippet surface ranks
spans with (see `tors.highlight` above): one tokenization (UAX #29 words,
CJK per character, case-fold + NFC), one shaping, and the same
qualification applies (the monotone max-on-match recurrence, not
bit-compatible with the official ROUGE package or `rouge-score`). Note the
argument order: `ground_sentences(text, query)`, the OPPOSITE of
`highlight(query, text)`. The citation unit is the
sentence, the unit the attribution literature converged on (ALCE's
snippet-mode baselines measure citation quality per sentence: Gao et al.
2023, "Enabling Large Language Models to Generate Text with Citations"),
and the score is a RANKING signal, not an answerability verdict (Joren et
al. 2024, "Sufficient Context": whether a context suffices to answer is a
semantic judgment no lexical overlap score can make). Consumers needing
the verdict run their NLI model over the top-scored sentences.

The aggregate `score` is the best sentence's F1 (the MAX, not the mean)
for three reasons: it is the retrieval signal the bridge needs ("does SOME
sentence carry this query's evidence"; the argmax over units is exactly
how ALCE-style citation selection picks the evidence sentence); it mirrors
`highlight`'s own aggregate (the best snippet's score), keeping the
grounding family coherent; and it is stable under irrelevant additions (a
long document with one relevant sentence must not read as ungrounded
because the document is long, which a mean rewards forgetting). The mean is
deliberately not offered: "how much of this document is about the query"
is a different question, and `sentence_bounds` + a fold in Python
composes it trivially from the per-sentence scores.

An empty or token-free `query` scores every sentence `0.0` (the
segmentation is the answer's shape; the query only drives scores); an
empty text returns the empty result: degenerate input is a valid answer,
never an error. `max_chars` bounds each sentence's SCORED window: a
sentence longer than the budget is scored over its leading
token-boundary window (at least one token, `highlight`'s documented
floor), while its reported `start`/`end`/`text` still cover the WHOLE
sentence; the window's exact boundary (where the leading window cuts off)
is an implementation detail and deliberately not exposed: consumers get
the whole-sentence span and the window's score, which is the contract.
`None` (the default) scores whole sentences, and `max_chars` accepts
`__index__` int-likes while rejecting `bool` with `TypeError` and raising
`ValueError` for `<= 0` or out-of-range values. Pathological chunks are bounded: at most the first
16384 text tokens and 128 query terms are scanned (sentences past the cap
score `0.0`, their offsets and text still exact); the DP is four reused
row buffers plus a lazily-grown shaping table reused across sentences
(linear in sentence length, never an n·m matrix), and the total work is
linear in the text at a bounded query width.

```python
tors.ground_sentences(
    "The pump failed. The bushing torque spec was 42 Nm. Replaced.", "torque spec"
)
# {'sentences': [{'text': 'The pump failed. ', 'start': 0, 'end': 17,
#                 'score': 0.0},
#                {'text': 'The bushing torque spec was 42 Nm. ', 'start': 17,
#                 'end': 52, 'score': 0.44444444444444436},
#                {'text': 'Replaced.', 'start': 52, 'end': 61, 'score': 0.0}],
#  'score': 0.44444444444444436}
# (the middle sentence's score is exactly 4/9, the same Equation 15 F1
# highlight's example computes; the aggregate is the max of the three)
```

Against the installed alternative: the batch call prices the same job
`rouge_score`'s per-pair `RougeScorer.score` loop does (this document's
1,251 sentences against one query) at ~4-5x under its wall, ~5.7-6.1 ms
per `ground_sentences` call against ~25-28 ms for the loop, with
`highlight` at ~5.2-5.5 ms; the metrics differ by design (ROUGE-1/L
there, the ROUGE-W-shaped F1 here, the toy agreement on both sides),
`tools/bench_sota.py`, bands in [Performance](performance.md).

**Async**: `await tors.aio.ground_sentences(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). The batch runs the grounding pass over every sentence of the text (measured ~5.7-6.3 ms on a 1,251-sentence document, ~400 ms walls at 3 MiB of chatlog), so the hop is noise at any batch scale; a short paragraph is microsecond-scale, prefer the sync spelling there.

## `tors.grounding_coverage`

```python
def grounding_coverage(source: str, text: str) -> float: ...
```

Grounding recall / source utilization: what fraction of `source`'s tokens
does `text` actually utilize, the recall twin of `tors.is_grounded`
(the precision side: every claim supported). One float in `[0.0, 1.0]`,
the model-free operationalization of TRACe's uTilization metric (Friel,
Belyi & Sanyal 2024, "RAGBench: Explainable Benchmark for
Retrieval-Augmented Generation Systems", §3.2: document utilization =
`Len(U_i) / Len(d_i)`, the length of the utilized context spans over the
context's length; Adherence (`is_grounded`'s lane) is the framework's
precision metric). Where TRACe's U comes from an annotator's span
labels, this is the lexical approximation: U is the token overlap of
`text` with `source`.

The measure is ROUGE-W recall, Lin 2004's Equation 15 recall component
(`f^-1(WLCS / f(|source|))`) over the grounding family's own UAX #29
tokenization, with the same qualification `highlight`'s scorer carries:
the WLCS fill is the monotone max-on-match spelling (Lin's forced-diagonal
branch replaced by max, so adding text never lowers coverage), which is
deliberately NOT bit-compatible with the official ROUGE package or
`rouge-score`, and it is a greedy-run-weighted alignment score rather than
the literal weighted-LCS optimum, see the full note under
`tors.highlight`. It is not a difflib-style character coverage, for the
same reasons the snippet surface scores ROUGE-W: one tokenization and one
shaping shared with `highlight`/`ground_sentences`, so the precision and
recall surfaces never disagree about what a token is (a case-fold or
NFC/NFD difference matches; a character-level diff would count it
lost); and the weighted-LCS shaping rewards CONTIGUITY (a text quoting a
contiguous passage of the source outscores one scattering the same
tokens through filler, which is exactly the "actually utilized" signal
utilization annotates.

This is a lexical overlap signal, not a semantic one: it measures token
coverage, not whether the information was genuinely used. Identical
`text` and `source` are `1.0` (up to f64 rounding of the DP's
accumulation, within `1e-9`, pinned); disjoint, token-free, or empty
operands are exactly `0.0` (TRACe's ratio is undefined there, `0/0`,
and `0.0` is the conservative reading; pinned in
`tests/test_grounding_coverage.py`). Cost: the classic weighted-LCS DP,
`O(|S|·|T|)` time with `O(max(|S|, |T|))` DP scratch — four reused row
buffers (≤ ~512 KiB at the 16384-token cap) plus a lazily-grown
`f64::powf` shaping table (≤ ~128 KiB; ≤ ~640 KiB total, never a
materialized n·m matrix); at most the first 16384 tokens of each
operand are scanned, the denominator being the source tokens actually
scanned.

```python
tors.grounding_coverage("the quick brown fox jumps over the lazy dog", "the lazy dog jumps")
# 0.33333333333333337
tors.grounding_coverage("same words both sides", "same words both sides")
# 1.0
tors.grounding_coverage("alpha bravo charlie", "xray yankee zulu")
# 0.0
tors.grounding_coverage("", "text")  # either side empty: exactly 0.0
# 0.0
```

The score normalizes by the SOURCE's token count, so it is asymmetric in
the operands: `text` holding every source token in one contiguous run
scores `1.0` no matter how much extra material it carries, while the
same pair swapped scores the matched fraction, `f^-1(f(3)/f(5)) = 3/5`:

```python
tors.grounding_coverage("ba ce di", "ba ce di fo gu")
# 1.0
tors.grounding_coverage("ba ce di fo gu", "ba ce di")
# 0.6
```

Coverage is monotone in `text` (extending the text never lowers it) and
deliberately NOT monotone in the query: extending the query with a term
absent from the text lowers the score (the added term dilutes recall),
expected behavior, not a defect.

**Async**: `await tors.aio.grounding_coverage(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). The weighted-LCS DP is O(|S|·|T|) up to the 16384-token operand caps, milliseconds at page scale and seconds at the caps (~10-50 ms walls measured at 2 MiB + 1 MiB operands), so the hop is noise on document-scale operands; a sentence-or-paragraph pair is a microsecond pass, prefer the sync spelling there.

## `tors.grounding_report`

```python
def grounding_report(
    text: str,
    sources: list[str],
    query: str | None = None,
    *,
    threshold: float = 0.85,
) -> GroundingReport: ...
```

**WHAT**: the production grounding-report composition: per-sentence
grounding verdicts over a list of sources, plus the aggregate verdict.
The pipeline shape is the Deepchecks "Grounded in Context" framework's
(Gerner et al. 2025, "Grounded in Context: Retrieval-Based Method for
Hallucination Detection", arXiv 2504.15771): decompose the output into
statements, score each statement against the context, aggregate the
per-statement scores into one verdict. tors implements the shape with
its lexical layer, the paper's NLI entailment model (its step 5)
deliberately left as the handoff: the verdict here is a lexical-overlap
threshold, the same honest line `ground_sentences` draws (a lexical
overlap cannot judge entailment; consumers needing that run their NLI
model over the top-scored sentences).

Returns the report dict, every key present every time:

- `sentences`: one entry per UAX #29 sentence of `text`, position
  order, each `{"text", "start", "end", "best_source", "score",
  "grounded"}`. The offsets are the sentence's exact bounds (the tuples
  `tors.sentence_bounds(text)` returns, Python codepoint indices, so
  `text[start:end]` is exactly `sentence["text"]`).
- `best_source`: the index of the source holding the sentence's best
  alignment, earliest source winning ties; `None` when there is no
  alignment at all (no sources, or no source shares a token with the
  sentence), `score` `0.0` with it.
- `score`: that best alignment's ROUGE-W F1 in `[0.0, 1.0]`, the score
  `tors.highlight(sentence, source, max_snippets=1, max_chars=400)`
  itself reports (the sentence scored as the query at the family's
  default snippet budget), so a report sentence's score is exactly
  reproducible from the primitives.
- `grounded`: `score >= threshold` AND an alignment exists (no sources
  grounds nothing, even at `threshold=0.0`). `threshold` defaults to
  `is_grounded`'s documented 0.85 and must be in `[0.0, 1.0]`.
- `aggregate`: `{"grounded_ratio", "grounded", "sentences",
  "mean_score", "best_score", "coverage", "query_score"}`.
  `grounded_ratio` is the grounded fraction (`0.0` for no sentences),
  `grounded`/`sentences` the counts, `mean_score`/`best_score` the
  per-sentence score mean/max, `coverage` the text-level token
  utilization of `text` against the newline-joined sources
  (`tors.grounding_coverage(text, "\n".join(sources))`: what fraction
  of the output's own tokens the sources supply, the recall reading
  that complements the per-sentence precision lens; `0.0` with no
  sources), and `query_score` the optional query's `ground_sentences`
  aggregate (the best sentence's F1 against the query: WHICH grounded
  sentence reads first; `0.0` when `query` is `None`. An empty-string
  `query=""` pins to that same `0.0` — for the scoring, `query=""` and
  `query=None` are identical).

**WHY this shape**: the decomposition-then-verification pipeline is
what makes long contexts tractable for a verifier (the paper's own
motivation: an NLI encoder with a 512-token window cannot score a
whole response against a whole context, so each claim gets its own
small premise set); tors's report hands the consumer that same
structure with the lexical scores in place, so the cheap pass ranks
and filters (which sentences, which sources, at what threshold) before
the expensive model runs. The aggregate is deliberately plural (ratio,
counts, mean, best, coverage, query lens) rather than one number: a
single significant ungrounded sentence is invisible in a mean but
blunt in `grounded_ratio`, while the mean answers "how much of this
text is supported" and `coverage` catches wholesale fabrication the
per-sentence alignment can miss.

**HOW**: `sources` is a list of strings (an empty entry is legal and
aligns nothing). Degenerate inputs are pinned shapes, never errors: an
empty text returns the all-empty report (empty sentence list, every
aggregate key at 0.0); no sources grounds nothing (every
`best_source` `None`, `grounded` `False`, `grounded_ratio` and
`coverage` `0.0`).

```python
text = "The pump failed. The bushing torque spec was 42 Nm. Replaced."
tors.grounding_report(text, ["Service log: the bushing torque spec was 42 Nm."], query="torque")
# {'sentences': [{'text': 'The pump failed. ', 'start': 0, 'end': 17,
#                 'best_source': 0, 'score': 0.16666666666666669, 'grounded': False},
#                {'text': 'The bushing torque spec was 42 Nm. ', 'start': 17,
#                 'end': 52, 'best_source': 0, 'score': 0.8750000000000003,
#                 'grounded': True},
#                {'text': 'Replaced.', 'start': 52, 'end': 61,
#                 'best_source': None, 'score': 0.0, 'grounded': False}],
#  'aggregate': {'grounded_ratio': 0.3333333333333333, 'grounded': 1,
#                'sentences': 3, 'mean_score': 0.3472222222222223,
#                'best_score': 0.8750000000000003,
#                'coverage': 0.6363636363636365, 'query_score': 0.25}}
```

**Async**: `await tors.aio.grounding_report(...)` runs this under
`asyncio.to_thread` (see [Async use](async.md)). The report's cost is
linear in (sentences x sources) highlight passes (each bounded by the
family's query cap and the 400-char budget, the source re-tokenized per
pair), milliseconds at page scale and hundreds of milliseconds at
document scale, so the hop is noise on document-scale inputs; a
one-sentence text is a microsecond pass, prefer the sync spelling
there.

## `tors.similarity_ratio` / `tors.get_close_matches`

```python
def similarity_ratio(a: str, b: str, *, deadline_ms: float | None = None) -> float: ...


def get_close_matches(
    word: str,
    possibilities: Iterable[str],
    n: int = 3,
    cutoff: float = 0.6,
    *,
    deadline_ms: float | None = None,
) -> list[str]: ...
```

`difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()` and `difflib.get_close_matches()`'s
shapes at native speed, over the same Myers engine `diff_opcodes` uses.
`similarity_ratio` is `2.0 * M / T` (`T = len(a) + len(b)`, both in character units)
with `M` the matched-character total over the Myers equal-ops, difflib's own formula
but over a different alignment: difflib's `M` comes from its longest-match recursion,
which anchors a match and splits the surrounding change around it, so on
repeated-pattern inputs its `M` can be smaller than the maximal one. The pinned
divergence rows (`tests/test_similarity.py`): `"ppp"` vs `"pwpp"`, difflib `4/7`
(its anchored `"pp"` splits the insert, `M = 2`) vs tors `6/7` (`M = 3 = LCS`);
and `"qpqpq"` vs `"qpwqpq"`, difflib `6/11` (the anchored rotated equal block
`"qpq"`, a non-minimal insert+delete split, `M = 3`) vs tors `10/11` (`M = 5 =
LCS`). tors's `M` is always valid — the equal ops spell a common subsequence,
so `M <= LCS(a, b)` (structural, pinned as a size ladder in
`tests/test_similarity.py`) — and it is maximal on the forced-alignment
classes (identical, empty, pure insert/delete with differing flanks) and
measured exactly maximal through the ladder's 512-char octave, but it is
BOUNDED-maximal, not guaranteed maximal: from the 1024-char octave upward the
bounded middle-snake search can accept a good non-minimal split and score
slightly UNDER the true LCS ratio (measured: 0.7043 vs the true 0.7107 on
3000-char random strings, a ~1% undercount; in the pinned ladder the
undercounts start at 1024, worst observed ratio 0.972 at n=1024 over a
26-symbol alphabet, held above an empirical 0.9 drift-guard floor that is
NOT a contract). There is no lower bound on `M` past the search's limits;
see `src/diff_impl.rs`'s module docs for
exactly what the engine does and does not guarantee, and the size-ladder
property test in `tests/test_similarity.py` for the pinned bounded
property. So the two
ratios agree exactly wherever the alignment is forced (identical operands, empty
pairs, disjoint alphabets, pure insert/delete with differing flanks) and are both
valid but may diverge on repeated-flank contexts. difflib's anchored `M` is also
direction-dependent (`similarity_ratio` is symmetric; difflib's `ratio()` is not, in
general). `("", "")` is `1.0`, the convention both engines share.

A third divergence class sits past difflib's `autojunk` threshold: with the default
`autojunk=True` — the spelling `get_close_matches` uses internally and cannot turn
off — any element appearing more than `len(b)//100 + 1` times in a `b` of 200+
elements is junked before matching, so plain difflib's ratio collapses on such
inputs (`"y" + "x"*300` vs `"x"*300`: difflib `0.0`) while tors keeps the
un-heuristic'd answer (`0.9983…`), exact agreement holding with `autojunk=False` —
the oracle's spelling above (`tests/test_similarity.py` pins the threshold).

`get_close_matches` accepts any `Iterable[str]` for `possibilities` (`list`,
`tuple`, `set`, `frozenset`, `dict` keys, generators, or custom iterables).
`str`, `bytes`, and `bytearray` (including subclasses) raise `TypeError` to
prevent silent character splitting or empty-bytes no-ops. Non-`list`/non-`tuple`
iterables (including `list`/`tuple` subclasses) are bounded by a batch-size
backstop and raise `ValueError` if they yield too many items; materialize larger
inputs as a `list` or `tuple` to bypass the generic-iterable cap. It keeps every
candidate scoring `similarity_ratio(candidate, word)
>= cutoff` and returns the top `n` sorted by score descending, then by the candidate
string descending: `heapq.nlargest`'s tuple order, the stdlib's own tie-break (`ac`
sorts after `ca`, so `get_close_matches("ab", ["ac", "ca"], 2, 0.5)` returns `["ca",
"ac"]`). Returned elements are the original candidate objects, not copies. `n <= 0`
and a `cutoff` outside `[0.0, 1.0]` raise `ValueError` with difflib's exact
message, the offending value interpolated (`"n must be > 0: 0"`, `"cutoff must
be in [0.0, 1.0]: -0.5"`, measured against the running stdlib on 3.12–3.15;
`n` is taken signed at the pyo3 boundary precisely so every `n <= 0` case lands
in `except ValueError` identically to difflib's own). An empty `possibilities`
iterable returns `[]`.

`deadline_ms` bounds the whole call: every candidate's diff for `get_close_matches`,
one pair's diff for `similarity_ratio`: under one shared clock; `TimeoutError` on
expiry names the elapsed cost and the deadline, `None` (the default) is unbounded, and
an enormous-but-finite budget saturates to unbounded rather than erroring.

```python
tors.similarity_ratio("kitten", "sitting")
# 0.6153846153846154
tors.get_close_matches("appel", ["ape", "apple", "peach", "puppy"])
# ['apple', 'ape']
```

**Async**: `await tors.aio.similarity_ratio(...)` and `await tors.aio.get_close_matches(...)` run under `asyncio.to_thread` (see [Async use](async.md)). A two-short-string ratio is a microsecond call the hop outruns; the bulk sweep is where the twin pays, measured ~65 ms walls over 13,900 x 664-char candidates with the whole per-candidate Myers sweep detached (worst GIL gaps 10.6-11.3 ms of those 64.2-71.7 ms walls, ratio 0.15-0.18).

## `tors.levenshtein` / `tors.jaro` / `tors.jaro_winkler`

```python
def levenshtein(a: str, b: str, *, deadline_ms: float | None = None) -> int: ...
def jaro(a: str, b: str, *, deadline_ms: float | None = None) -> float: ...
def jaro_winkler(a: str, b: str, *, deadline_ms: float | None = None) -> float: ...
```

The classic edit-distance/similarity metrics CPython has no stdlib spelling of
(`difflib`'s ratio is not a metric: see above; every real spelling is third-party).
All three operate on character sequences (Rust `char`s, i.e. Unicode scalar values:
the same unit a Python `str` index addresses), so an emoji or a combining-mark
sequence costs what its codepoint count says, not its UTF-8 byte count.

`levenshtein(a, b)` is the unit-cost edit distance (insert/delete/substitute each cost
1) as an `int`: `levenshtein("kitten", "sitting") == 3`. Symmetric; `("", "")` is
`0`; one empty operand is the other's character count. Implemented
as a two-row DP (O(len(b)) space, not a full O(n·m) matrix), so memory stays
linear in operand size even on adversarial multi-megabyte inputs; identical
operands short-circuit to `0` via a single equality scan, without entering the DP at
all.

`jaro(a, b)` is the Jaro similarity in `[0.0, 1.0]` (higher is more similar): a
flag-based matching window of `max(|a|, |b|)//2 - 1`, transpositions counted over the
matched subsequences, `(m/|a| + m/|b| + (m - t)/m) / 3`. `("", "")` is `1.0`; one
empty operand is `0.0`. `jaro_winkler(a, b)` is `jaro(a, b)` plus a common-prefix
boost: `jaro + l * 0.1 * (1 - jaro)`: applied only when the Jaro score is `> 0.7`,
with `l` the common-prefix length capped at 4 characters; the `0.1` scale, the `4`-char
cap, and the `> 0.7` threshold are the standard convention from the original papers
(also `strsim`'s exact spelling, used as the differential oracle for all three
functions). Known literature vectors: `jaro("MARTHA", "MARHTA") == 17/18 ≈ 0.944`,
`jaro_winkler("MARTHA", "MARHTA") ≈ 0.961`.

All three are O(n·m) worst case; `deadline_ms` bounds the DP/matching pass with a
check once per row (Levenshtein) or per phase/1024 outer steps (Jaro), the same
DoS-discipline shape as `diff_opcodes`'s: `TimeoutError` on expiry naming the elapsed
cost and the deadline, `None` (the default) unbounded, an enormous-but-finite budget
saturating to unbounded.

```python
tors.levenshtein("kitten", "sitting")
# 3
tors.jaro_winkler("MARTHA", "MARHTA")
# 0.9611111111111111
```

**Async**: `await tors.aio.levenshtein(...)`, `await tors.aio.jaro(...)`, and `await tors.aio.jaro_winkler(...)` run under `asyncio.to_thread` (see [Async use](async.md)). Each is a quadratic DP over the operand lengths: the hop costs more than the call on the word/name-scale pairs these metrics usually see, and is noise on the multi-KB and adversarial multi-MB operands the two-row DP and `deadline_ms` exist for.

## `tors.fuzzy_align_tokens`

```python
def fuzzy_align_tokens(
    query: Sequence[str],
    haystack: Sequence[str],
    *,
    token_threshold: float = 0.8,
    min_score: float = 0.0,
    include_ops: bool = False,
    deadline_ms: float | None = None,
) -> TokenAlignment | None: ...
```

Locates the haystack token span that best aligns with the full `query` token
sequence, allowing character-level typos inside tokens and gaps inside the span
while leaving leading and trailing haystack tokens free. Both `query` and
`haystack` are caller-tokenized `Sequence[str]` values (tokenization and case
folding stay outside this function), and `None` is returned when the haystack
holds no positive evidence for the query.

```python
class TokenAlignmentOp(TypedDict):
    kind: Literal["match", "substitute", "delete", "insert"]
    query_index: int | None
    haystack_index: int | None
    cost: float

class TokenAlignment(TypedDict):
    start: int
    end: int
    score: float
    cost: float
    operations: list[TokenAlignmentOp] | None
```

**Return fields**:

- `start`, `end`: half-open indices into `haystack`, so `haystack[start:end]` is
  the aligned span.
- `cost`: total alignment cost in unit gaps (`0.0` for an exact occurrence).
- `score`: normalized quality `(len(query) - cost) / len(query)` in `(0.0, 1.0]`.
- `operations`: `None` when `include_ops=False`; otherwise the ordered list of
  `TokenAlignmentOp` records for `haystack[start:end]` whose `cost` values sum
  to `cost`.

**Operation kinds** (when `include_ops=True`):

- `"match"`: identical tokens aligned at cost `0.0`.
- `"substitute"`: different tokens aligned at their normalized character-distance
  cost when accepted by `token_threshold`, or at unit cost `1.0` when rejected.
- `"delete"`: a query token with no haystack counterpart (`haystack_index` is
  `None`, cost `1.0`).
- `"insert"`: an interior haystack token with no query counterpart
  (`query_index` is `None`, cost `1.0`).

**Token similarity and `token_threshold`**:

Two different tokens `a` and `b` are compared using unit-cost Levenshtein
distance over Python `str` characters (Unicode scalar values):

```text
similarity(a, b) = 1 - levenshtein(a, b) / max(len(a), len(b))
cost(a, b)       = round(levenshtein(a, b) / max(len(a), len(b)), 6)
```

Costs and thresholds are evaluated in exact fixed-point parts per million
(`1e-6` resolution). This is normalized edit distance, not `tors.similarity_ratio`
(which uses `2.0 * M / T` over matching blocks). A pair substitutes at its
normalized cost only when `similarity(a, b) >= token_threshold`; otherwise it is
a hard mismatch of unit cost `1.0`.

- `0.8` (default): accepts a 1-character typo in words of 5 or more characters
  (`"colour"` vs `"color"`, similarity `0.833333`) while rejecting 4-digit year
  confusions (`"2024"` vs `"2025"`, similarity `0.75`) and unrelated boundary
  tokens (`"hello"` vs `"zebra"`).
- `0.75`: allows 1-character OCR typos on 4-character tokens.
- `1.0`: exact tokens only; skips pattern preparation and all character-distance
  work.
- `0.0`: unthresholded; every differing pair uses its continuous normalized
  distance.

**Scoring, selection, and `min_score`**:

- Spans are ranked deterministically by `(cost ascending, span length ascending,
  start ascending)`.
- `min_score` (in `[0.0, 1.0]`, default `0.0`) sets the minimum accepted score.
  Comparison uses exact fixed-point arithmetic, so a score sitting exactly on
  `min_score` is accepted.
- Empty `query`, empty `haystack`, a zero-score best alignment, or a score below
  `min_score` returns `None`. Scalar validation always runs before empty-input
  early return.

**Complexity, memory, and limits**:

- Exact contiguous occurrences normally take an `O(n + m)` leftmost KMP scan
  over interned token IDs and emit match operations directly without a traceback
  matrix.
- Otherwise, Sellers' semi-global DP evaluates `O(m * n)` token-DP cells using
  `O(m)` rolling DP state for `m = len(query)` and `n = len(haystack)`.
- Per-pair character distance runs `O(haystack token chars)` Myers bit-vector DP
  directly over `&str` when the **query token** has at most 64 characters and
  `O(token chars * max_dist)` banded DP for longer query tokens. Candidate pairs
  that clear the `O(1)` length and edit-budget prefilters are memoized per call
  in an optional flat table (up to 65,536 `u32` entries / 256 KiB) when token
  repetition warrants it, and character distance is skipped completely when
  `token_threshold=1.0`.
- Transient per-call memory holds `O(m + n)` interned token IDs, the `O(m)`
  rolling DP columns, and when `token_threshold < 1.0`, one prepared pattern per
  unique query token, the optional up-to-256 KiB flat pair table, and a lazy
  per-column `Vec<char>` only when a query token exceeds 64 characters.
- `include_ops=True` adds a bounded global traceback over the selected span
  (whose length is at most `2 * m - 1`, independent of `n`). If the traceback
  would require more than `4,194,304` cells (4 MiB), the call refuses before
  allocating with `ValueError` carrying `.kind == "traceback_limit_exceeded"`.
  Retrying with `include_ops=False` keeps the linear-memory path.

**Deadlines**:

`deadline_ms` bounds the whole call cooperatively (`None` by default,
unbounded). Checks run during preparation (interning and pattern setup), the
exact-match scan, every 65,536 DP/character work units across Stage 1, Stage 2,
and the traceback walk, every 1,024 characters inside Myers for long haystack
tokens, banded character-distance rows, and the return gates. Expiry discards
partial results and raises `TimeoutError` naming the elapsed time and the
deadline.

**Validation and errors**:

- `TypeError`: `query` or `haystack` is a bare `str`, `bytes`, generator, set,
  mapping, or non-sequence; any item is not a `str`; or `token_threshold`,
  `min_score`, or `deadline_ms` is not numeric.
- `ValueError`: `token_threshold` or `min_score` is non-finite or outside
  `[0.0, 1.0]`; `deadline_ms` is non-finite or `<= 0.0`; a custom sequence
  yields more than 1,000,000 items; or `include_ops=True` exceeds the 4,194,304
  traceback cell cap (`.kind == "traceback_limit_exceeded"`).
- `UnicodeEncodeError`: any token contains a lone UTF-16 surrogate.
- `TimeoutError`: `deadline_ms` expires before the call finishes.

```python
tors.fuzzy_align_tokens(["colour", "fox"], ["the", "quick", "color", "fox"])
# {'start': 2, 'end': 4, 'score': 0.9166665, 'cost': 0.166667, 'operations': None}
tors.fuzzy_align_tokens(["colour", "fox"], ["the", "quick", "color", "fox"], include_ops=True)
# {'start': 2, 'end': 4, 'score': 0.9166665, 'cost': 0.166667, 'operations': [{'kind': 'substitute', 'query_index': 0, 'haystack_index': 2, 'cost': 0.166667}, {'kind': 'match', 'query_index': 1, 'haystack_index': 3, 'cost': 0.0}]}
tors.fuzzy_align_tokens(["2024"], ["2025"]) is None
# True
tors.fuzzy_align_tokens(["2024"], ["2025"], token_threshold=0.75)
# {'start': 0, 'end': 1, 'score': 0.75, 'cost': 0.25, 'operations': None}
```

**Async**: `await tors.aio.fuzzy_align_tokens(...)` runs this under
`asyncio.to_thread` (see [Async use](async.md)).

```python
await tors.aio.fuzzy_align_tokens(["colour", "fox"], ["the", "quick", "color", "fox"])
# {'start': 2, 'end': 4, 'score': 0.9166665, 'cost': 0.166667, 'operations': None}
```

The full semi-global DP evaluates `O(m * n)` token cells (plus memoized per-pair
character distance when `token_threshold < 1.0`) for a query of `m` tokens and a
haystack of `n` tokens, while the exact-match fast path is `O(n + m)`. A short
token list finishes in microseconds where the thread hop dominates; a
document-scale haystack with a multi-token query is where the async twin pays
off.

## `tors.quote` / `tors.quote_plus` / `tors.unquote` / `tors.unquote_plus`

```python
def quote(text: str, safe: str = "/") -> str: ...
def quote_plus(text: str, safe: str = "") -> str: ...
def unquote(text: str) -> str: ...
def unquote_plus(text: str) -> str: ...
```

`urllib.parse.quote` / `quote_plus` / `unquote` / `unquote_plus`, byte-exact, for `str`
input (the stdlib's `bytes`-in/`encoding=`/`errors=` overloads are out of scope: the
encode side is always strict UTF-8, the decode side always `errors="replace"`). The
stdlib's own spellings are pure Python: a GIL-held regex/loop over the whole string;
these are one `py.detach`ed native pass each.

`quote(text, safe="/")` never percent-encodes ASCII letters, digits, or `_.-~` (the RFC
3986 unreserved set, the stdlib's `_ALWAYS_SAFE`), plus the ASCII members of `safe`;
every other byte of `text`'s UTF-8 encoding becomes `%XX` with uppercase hex. `safe` is
byte-level and ASCII-only, exactly like the stdlib's own `safe.encode("ascii", "ignore")`
normalization: a non-ASCII `safe` member is silently dropped (`tors.quote("é", "é") ==
"%C3%A9"`, not `"é"`), and `%` in `safe` is honored like any other byte (stays literal).
`quote_plus(text, safe="")` is not "quote, then replace `%20` with `+`": the stdlib
quotes with `" "` appended to `safe` (so a space never encodes at all) and then replaces
every `" "` with `"+"`; the observable difference is a literal `+` in `text`, which
escapes to `%2B` unless the caller puts `+` in `safe` (`tors.quote_plus("a+b") ==
"a%2Bb"`).

`unquote(text)` decodes `%XX` (either hex case) as UTF-8 with `errors="replace"`
(an invalid sequence becomes one or more U+FFFD, CPython's maximal-subpart rule); a `%`
not followed by two hex digits (`%zz`, a trailing `%`, `%e` at end of input) stays
verbatim. It also reproduces the stdlib's `_asciire` fragmentation exactly: each maximal
ASCII run is unquoted and UTF-8-decoded independently, with non-ASCII segments passed
through verbatim: so a multi-byte escape interrupted by a non-ASCII character is not an
escape at all (`tors.unquote("%Cé3") == "%Cé3"`), and an escape split across an
ASCII/non-ASCII boundary decodes as two independently-replaced fragments
(`tors.unquote("%C3é%A9") == "�é�"`, not `"é"`). `unquote_plus(text)` replaces
every `+` with a space before unquoting (order is semantics, not an
implementation detail), so an escaped `%2B` survives as a literal `+` while a raw `+` becomes a space
(`tors.unquote_plus("%2B") == "+"`, `tors.unquote_plus("+") == " "`).

On text the call leaves byte-for-byte unchanged, all four return the
original input object: `quote`/`quote_plus` when no byte needs encoding, `unquote` when `text` has no
`%`, `unquote_plus` when `text` has neither `+` nor `%`: CPython's own fast-path idiom,
zero allocation, zero copy, zero marshalling. `unquote`'s borrow is narrower than a plain
equality check would suggest: an input whose every `%` is invalid hex (`"%zz"`) decodes
to an equal-but-new string in the stdlib, not the original object, and `tors.unquote`
matches that residue exactly rather than widening the identity lane past parity.

**Known deviation: lone (unpaired) surrogates.** pyo3's `str` argument extraction
(`PyUnicode_AsUTF8AndSize`) requires the whole input to be valid UTF-8 up front, which a
lone surrogate codepoint never is. `quote`/`quote_plus` are unaffected in practice: the
stdlib's own encode-based implementation raises the identical `UnicodeEncodeError` for
such input, so the two still agree, but `unquote`/`unquote_plus` diverge: CPython's
`unquote` only UTF-8-encodes the ASCII runs it is about to percent-decode and passes
every non-ASCII character (surrogates included) through untouched, so it never raises
for a lone surrogate anywhere in `text`. `tors.unquote`/`tors.unquote_plus` raise
`UnicodeEncodeError` for any `text` containing a lone surrogate, even one nowhere near a
`%` escape, because the whole-string extraction fails before the Rust core ever runs.
This is a real, narrow parity gap (native Rust `&str`/`String` cannot represent an
unpaired surrogate at all, so silently downgrading to `errors="replace"`-style
substitution at the boundary would corrupt the character rather than reproduce it):
callers who round-trip `surrogateescape`-decoded text (e.g. from `os.fsdecode`) through
`unquote` should be aware of it.

```python
tors.quote("café/data", "/")  # "caf%C3%A9/data"
tors.quote_plus("a b+c")  # "a+b%2Bc"
tors.unquote("caf%C3%A9%20data")  # "café data"
tors.unquote_plus("a+b%2Bc")  # "a b+c"
```

## `tors.chunk_text`

```python
def chunk_text(
    text: str,
    max_chars: int,
    *,
    overlap: int = 0,
    boundary: Literal["word", "sentence"] = "word",
) -> list[tuple[int, int]]: ...
```

**Async**: `await tors.aio.chunk_text(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

The context-window/RAG packing primitive: boundary-aware chunking of `text` into
`(start, end)` pairs in Python `str` index (codepoint) units, each chunk at most
`max_chars` codepoints, cut at word or sentence boundaries wherever the budget
allows: `truncate_to_bounds`'s own cut rule (the largest boundary end within the
budget, a grapheme-safe hard cut when a single word/sentence exceeds it) applied
repeatedly, with the whole-text bounds computed once, GIL-released. Every cut is also
grapheme-cluster-safe, so `max_chars` can be exceeded only in the pathological case of
a single grapheme cluster (e.g. an oversized ZWJ emoji chain) wider than the remaining
budget: a covering chunker cannot drop content, so that one chunk goes out past
`max_chars` rather than split the cluster; ordinary text never hits this.

**`overlap=0`** (the default): the original lossless-partition contract, unchanged;
chunks are non-empty, contiguous, strictly increasing, cover `[0, len(text))`, and
joining the slices reproduces the input exactly.

**`overlap > 0`**: each chunk after the first starts `overlap` codepoints before the
previous chunk's end, SNAPPED to the nearest `boundary`, never mid-word or
mid-sentence, so a fact split across a cut is still whole in at least one chunk (the
RAG-retrieval shape). This trades the lossless-join guarantee for genuine shared
content between consecutive chunks; every chunk's own `<= max_chars` and
boundary-safety invariants still hold regardless. `overlap` must be `< max_chars`
(`ValueError` otherwise: an overlap at least as large as the budget means no forward
progress is possible). A chunk shorter than the requested `overlap` silently
degrades to zero overlap for just that one transition rather than stall or violate
the budget, a documented degradation under the one invariant that never breaks:
forward progress (the chunk count can never exceed the codepoint count). The
overlap is declined the same way — zero overlap for that one transition — when
taking it would not buy new context: if the re-cut from the snapped start would
land a span strictly inside the previous chunk (the same text embedded twice),
the next chunk starts at the previous chunk's end
instead, so a chunk is never contained in its predecessor.

The 2026 systematic chunking study prices this knob end to end: across paired
configurations on Natural Questions, adding 10-20% overlap did not improve
retrieval (`|Δ BERTScore| <= 0.004`, EM differences `<= 0.001`) while chunk
count and index size inflated by exactly `1/(1 - r)` (Bennani & Moslonka 2026,
"A Systematic Analysis of Chunking Strategies for Reliable Question
Answering", arXiv 2601.14123, Finding F1), so its recommendation is
`overlap = 0` unless you have evidence your retriever benefits from boundary
redundancy. That is why every member of this family defaults to `overlap=0`,
and `tors.chunk_overlap_cost` returns the inflation factor for any ratio you
are considering. The same study's method finding (sentence/structure-aware
chunking beats token chunking: sentence ≈ semantic > token) is what
`boundary="sentence"`, `chunk_by_sentences`, and `chunk_hierarchical`'s
default hierarchy implement.

`max_chars < 1` or `overlap < 0` raise `ValueError`; an unrecognized `boundary` raises
`ValueError` (the `truncate_to_bounds` spelling). `chunk_cdc`'s byte-level sibling:
`chunk_text` is the semantic/embedding-pipeline chunker (word/sentence-aware, sized
for a context window), `chunk_cdc` is the storage/sync chunker (content-defined byte
boundaries, sized for dedup). Both compose naturally with `merkle_root`/`merkle_diff`
for integrity-checked chunks on top of either strategy.

The return marshalling is `O(chunks)` 2-tuples of ints: the plain-`Vec` list
class, at chunk-count scale rather than segment-count scale.

```python
tors.chunk_text("cats are cute and cats are fun", 12)
# [(0, 8), (8, 17), (17, 26), (26, 30)]
tors.chunk_text("cats are cute and cats are fun", 12, overlap=3)
# [(0, 8), (5, 17), (14, 26), (23, 30)]
```

## `tors.chunk_text_iter`

```python
def chunk_text_iter(
    text: str, max_chars: int, *, overlap: int = 0, boundary: Literal["word", "sentence"] = "word"
) -> Iterator[tuple[int, int]]: ...
```

`chunk_text`'s streaming twin, the `word_bounds`/`word_bounds_iter` shape: the whole
scan runs once under `py.detach` at iterator construction, and each `__next__` holds
the GIL only to build one 2-tuple, rather than marshalling the whole result into a
`list` under one GIL hold. Same sequence, same argument contract as `chunk_text`;
prefer it over the list API once a document chunks into the hundreds of
thousands of pieces, where the marshalling cost dominates.

The argument contract includes error precedence, stated here once for the whole
chunking family (every list/`_iter` pair: `chunk_text`, `chunk_by_words`,
`chunk_by_sentences`, `chunk_by_paragraphs`, `chunk_by_lines`, and each one's `_iter`
twin): a `text` that fails UTF-8 conversion (a lone-surrogate `str`, buildable in
CPython, impossible in UTF-8) raises `UnicodeEncodeError` before any
count/overlap `ValueError`, identically in both spellings. The list functions take
`text` as an already-converted argument, so the conversion error always fires first
there; the `_iter` twins borrow the text before validating counts, so they raise the
same error on the same call: the two spellings of a function never disagree on
which error type a bad call raises (the one message-level divergence, a lone
surrogate in both `text` and `boundary`, is frozen by test: both spellings raise
`UnicodeEncodeError`, the list reporting the text's surrogate and the iter the
boundary's, pyo3 extracting `boundary` ahead of the iter body but after the list's
`text` extraction). For `chunk_text`/`chunk_text_iter` the
unrecognized-`boundary` `ValueError` comes last of all, after the count/overlap
checks, in both spellings.

```python
list(tors.chunk_text_iter("cats are cute and cats are fun", 12))
# [(0, 8), (8, 17), (17, 26), (26, 30)]
```

## `tors.chunk_by_words`

```python
def chunk_by_words(
    text: str, words_per_chunk: int, *, overlap: int = 0
) -> list[tuple[int, int]]: ...
```

**Async**: `await tors.aio.chunk_by_words(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

The unit-count twin of `chunk_text`: instead of a character budget, each chunk spans
exactly `words_per_chunk` consecutive word tokens, not `word_bounds`'
raw segment count. `word_bounds` follows UAX #29 exactly, which gives an inter-word
space run its own segment (`"one two"` is three segments: `"one"`, `" "`, `"two"`, the
same convention `word_count` already carries): grouping *raw* segments here would
silently mean "`words_per_chunk` roughly halved" for ordinary space-separated prose,
the opposite of what a caller reaching for `words_per_chunk=100` (a "~100 word chunk"
for an embedding budget) wants. So this filters to segments carrying at least one
non-whitespace codepoint first, and only then windows over what remains: a "word" is
a real token, and whitespace between two tokens *inside* one chunk still rides along
naturally (each chunk's span is a contiguous slice of the original text between two
real absolute offsets). `(start, end)` codepoint offsets span the first included word
token's start through the last included token's end, not through any trailing
whitespace after it, so unlike `chunk_text`'s covering-partition contract,
non-overlapping chunks here are not necessarily contiguous. The final chunk may hold
fewer than `words_per_chunk` tokens when the total doesn't divide evenly. `overlap`
words repeat at the start of the next chunk. (On overlap's documented price:
the 2026 systematic study measured no retrieval gain from 10-20% overlap
against its exact `1/(1-r)` index inflation, arXiv 2601.14123, Finding F1;
`overlap=0` is this family's default recommendation and
`tors.chunk_overlap_cost` prices the factor.) Empty text, or text with no word tokens
at all, returns `[]`.

`words_per_chunk < 1` or `overlap < 0` raise `ValueError`; `overlap >= words_per_chunk`
raises `ValueError`: the chunk stride is `words_per_chunk - overlap` tokens, and
unlike `chunk_text`'s character-granularity overlap this stride is always `>= 1` by
construction once validated, so forward progress needs no runtime fallback.

Cost at document scale: one streaming UAX #29 word walk fed straight into the
windowing state machine, with no intermediate bounds list. Pure-ASCII text takes a
byte-level fast path that skips the grapheme work entirely (WB3 keeps `\r\n`
together, ASCII's only grapheme join, so every ASCII word boundary is already a
cluster boundary); any other text builds the one-bit-per-codepoint grapheme
boundary bitmap once and merges the segments that share a mid-cluster edge while
streaming, so no chunk edge can land inside a cluster. Measured on 12 MiB of prose
(min-of-N, `tools/bench_chunking.py`): ~52 ms, with the child's peak RSS topping
out ~2 MiB over a corpus-only baseline (the returned spans plus the scan's
transients). Before the streaming rewrite the call
materialized the whole `word_bounds` list plus a grapheme boundary index and merged
them in a second pass: ~160 ms and ~90 MiB transient on the same input; the original
spelling built a `HashSet` of every grapheme boundary plus a whole-text `Vec<char>`
unconditionally: ~1.9 s and ~500 MiB.

```python
tors.chunk_by_words("one two three four five six seven", 3)
# [(0, 13), (14, 27), (28, 33)]
tors.chunk_by_words("one two three four five six seven", 3, overlap=1)
# [(0, 13), (8, 23), (19, 33)]
```

## `tors.chunk_by_words_iter`

```python
def chunk_by_words_iter(
    text: str, words_per_chunk: int, *, overlap: int = 0
) -> Iterator[tuple[int, int]]: ...
```

`chunk_by_words`' streaming twin, the same `chunk_text_iter` shape: one detached
whole-text pass at construction, one 2-tuple per `__next__`, identical sequence to
the list API.

```python
list(tors.chunk_by_words_iter("one two three four five six seven", 3))
# [(0, 13), (14, 27), (28, 33)]
```

## `tors.chunk_by_sentences`

```python
def chunk_by_sentences(
    text: str, sentences_per_chunk: int, *, overlap: int = 0
) -> list[tuple[int, int]]: ...
```

**Async**: `await tors.aio.chunk_by_sentences(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

`chunk_by_words`' sentence-count twin (`sentence_bounds`'s UAX #29 segmenter): each
chunk spans `sentences_per_chunk` consecutive sentence segments, `overlap` sentences
repeated. Same argument contract, same empty-input answer, same
forward-progress-by-construction guarantee as `chunk_by_words`.

```python
tors.chunk_by_sentences("One. Two. Three. Four. Five.", 2)
# [(0, 10), (10, 23), (23, 28)]
```

## `tors.chunk_by_sentences_iter`

```python
def chunk_by_sentences_iter(
    text: str, sentences_per_chunk: int, *, overlap: int = 0
) -> Iterator[tuple[int, int]]: ...
```

`chunk_by_sentences`' streaming twin, the same `chunk_text_iter` shape.

```python
list(tors.chunk_by_sentences_iter("One. Two. Three. Four. Five.", 2))
# [(0, 10), (10, 23), (23, 28)]
```

## `tors.chunk_by_paragraphs`

```python
def chunk_by_paragraphs(
    text: str, paragraphs_per_chunk: int, *, overlap: int = 0
) -> list[tuple[int, int]]: ...
```

**Async**: `await tors.aio.chunk_by_paragraphs(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

`chunk_by_words`/`chunk_by_sentences`'s paragraph-count twin: each chunk spans
`paragraphs_per_chunk` consecutive paragraphs, `overlap` paragraphs repeated. A
paragraph boundary here is a run of 2+ consecutive newlines (`\r\n` counts as one
unit, matching `tors.normalize`'s own CR/CRLF folding): the same "2+ newlines
survive as the paragraph gap" convention `normalize`'s own pipeline already uses (it
collapses 3+ down to exactly 2, never below). **This is a heuristic, not a Unicode
Standard segmentation** (there is no UAX for paragraphs, unlike UAX #29 for
words/sentences): a single `\n` is ordinary content, not a break. A
leading or trailing blank-line run is trimmed rather than emitted as an empty
paragraph; text with no qualifying run at all is one paragraph. Unlike the
word/line twins, paragraphs have no content filter here: a whitespace-only
paragraph is emitted as a chunk (only fully-empty spans are dropped), so an
overlapping pair of chunks can share blank content. Same argument contract,
same empty-input answer, same forward-progress-by-construction guarantee
as `chunk_by_words`/`chunk_by_sentences`.
No retrieval or LLM-quality claim is made for any chunking strategy in this family:
tors guarantees the mechanical contract (correct boundaries, genuine overlap, the
right knobs).

```python
tors.chunk_by_paragraphs(
    "First paragraph here.\n\nSecond paragraph here.\n\nThird paragraph here.", 2
)
# [(0, 45), (47, 68)]
```

## `tors.chunk_by_paragraphs_iter`

```python
def chunk_by_paragraphs_iter(
    text: str, paragraphs_per_chunk: int, *, overlap: int = 0
) -> Iterator[tuple[int, int]]: ...
```

`chunk_by_paragraphs`' streaming twin, the same `chunk_text_iter` shape: one
detached whole-text pass at construction, one 2-tuple per `__next__`, identical
sequence to the list API, same argument contract (the family-wide error-precedence
paragraph in `chunk_text_iter`'s section included). Like every `_iter` spelling it
has no async twin (an iterator is not an awaitable shape; see [Async use](async.md)). It exists for the same reason as the other `_iter` twins:
the list retains every Python tuple at once (`word_bounds` on 12 MiB of prose
produces 3.67M spans; its shared chunked marshalling yields the GIL during
construction but does not reduce that peak; see [Performance](performance.md)),
and a paragraph-heavy corpus (a multi-MiB article dump or report batch, one
blank line per record) is in that piece-count class, chunking into hundreds of
thousands of pieces.

```python
minutes = (
    "Attendees: Ada, Grace, Edsger.\n\n"
    "Grace: parser rewrite halves latency.\n\n"
    "Edsger: spec drift question, unresolved.\n\n"
    "Next sync moves to Thursday."
)

list(tors.chunk_by_paragraphs_iter(minutes, 2))
# [(0, 69), (71, 141)]: 4 paragraphs, 2 chunks of exactly 2; the blank-line
# gap between chunks belongs to neither (chunk 2 starts at "Edsger")
list(tors.chunk_by_paragraphs_iter(minutes, 2, overlap=1))
# [(0, 69), (32, 111), (71, 141)]: overlap repeats whole paragraphs;
# (32, 111) is "Grace: parser rewrite halves latency.\n\nEdsger: spec drift
# question, unresolved."
```

## `tors.chunk_by_lines`

```python
def chunk_by_lines(
    text: str, lines_per_chunk: int, *, overlap: int = 0
) -> list[tuple[int, int]]: ...
```

**Async**: `await tors.aio.chunk_by_lines(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

`chunk_by_words`/`chunk_by_sentences`/`chunk_by_paragraphs`'s line-count twin: each
chunk spans `lines_per_chunk` consecutive lines, `overlap` lines repeated at the start
of the next chunk. A line break is a `\n`, a lone `\r`, or a `\r\n` pair counted as
one unit (the same CR/CRLF folding convention `chunk_by_paragraphs` and `normalize`'s
own pipeline use; `str.splitlines`' exotic separators (`\v`, `\f`, NEL, LS, PS)
are not breaks here). A line counts as a line only when it carries at least one
non-whitespace codepoint, the same real-token discipline `chunk_by_words` applies to
word segments: blank lines neither count toward `lines_per_chunk` nor split a chunk's
interior; they ride along inside a chunk's span exactly as inter-word whitespace
rides along in `chunk_by_words`, so `lines_per_chunk=200` means 200 content lines.
"Non-whitespace" is definitional here: the Unicode `White_Space` property
(`char::is_whitespace`), under which an NBSP-only line is blank and
U+001C–U+001F (FS/GS/RS/US) count as line content, diverging from
Python's `str.isspace()` (which treats those four as whitespace) and from
`str.splitlines` (which even breaks on them; tors does not).
`(start, end)` codepoint offsets span the first included line's start through the
last included line's end (not through the trailing break after it, so unlike
`chunk_text`'s covering-partition contract, non-overlapping chunks here are not
necessarily contiguous); a trailing break at end of text yields no trailing empty
line. The final chunk may hold fewer lines when the total doesn't divide evenly.
Empty text, or text with no content lines at all, returns `[]`. Same argument
contract, same empty-input answer, same forward-progress-by-construction guarantee
as its siblings.

The line-oriented-text shape this exists for: one message per line (a chat thread),
one record per line (a log), one cue per block. Cost at document scale: one
byte-level walk: `memchr2` hops between break bytes behind an 8-byte inline
density window before each hop (so dense break runs never pay a hop), the
real-line whitespace filter folded into the same pass, a per-codepoint fallback
for non-ASCII segments, and ASCII certification batched as one 4 KiB stride per
~50 segments (a sliding certificate over the whole scan, not a per-segment
`is_ascii` check). The structure is a trade against the simpler whole-text
`is_ascii` gate a sparse scan could use (interleaved best-of-N, 12 MiB):
+0.1-1.0 ms on pure-ASCII densities (`chunk_by_lines` ~0.45 ms on prose and
~2.2 ms on a one-line-per-~80-bytes log against the gate's ~0.4 and ~1.2-1.3 ms;
`chunk_by_paragraphs` ~1.5 vs ~1.3 ms on that log) and ~1-3 ms on a CJK-dense log
(~21 vs ~20 ms by-lines, every segment taking the fallback; the by-paragraphs
cell pays the most, ~12 vs ~9 ms, and wobbles ~10-12.5 ms with binary code layout
across rebuilds). What it buys: ~4x on break soup (~10 vs ~42 ms; the gate has no
density guard), ~16x on mixed text (~0.46 vs ~7.6 ms; one non-ASCII byte no longer
forfeits the document to a per-codepoint decoder), and the same wins on
`chunk_by_paragraphs`' soup cell (~22 vs ~54 ms). Outputs are differential-pinned
identical across all of these shapes; O(text) time, O(1) memory beyond the output,
no segmentation walk and no grapheme boundary
index at all, unlike `chunk_by_words`/`chunk_by_sentences`: every split lands
strictly between a break character and adjacent content, so the split point is
structurally grapheme-safe with nothing to check.

```python
log = "INFO boot\nINFO ready\n\nWARN disk at 90%\nERROR io failure\nINFO retry ok\n\nINFO shutdown"

tors.chunk_by_lines(log, 2)
# [(0, 20), (22, 55), (56, 84)]: 6 content lines, 3 chunks of exactly 2; the
# blank between chunks 1 and 2 falls in the gap (chunk 2 starts at "WARN"),
# while the blank inside the final chunk rides along, never counted
tors.chunk_by_lines(log, 2, overlap=1)
# [(0, 20), (10, 38), (22, 55), (39, 69), (56, 84)]: overlap repeats whole
# lines; (10, 38) is "INFO ready\n\nWARN disk at 90%", blank riding along
```

## `tors.chunk_by_lines_iter`

```python
def chunk_by_lines_iter(
    text: str, lines_per_chunk: int, *, overlap: int = 0
) -> Iterator[tuple[int, int]]: ...
```

`chunk_by_lines`' streaming twin, the same `chunk_text_iter` shape: one detached
whole-text pass at construction, one 2-tuple per `__next__`, identical sequence to
the list API. Like every `_iter` spelling it has no async twin (an iterator is not
an awaitable shape; see [Async use](async.md)). It exists for the
same reason as the other `_iter` twins: the list retains every Python tuple
at once (`word_bounds` on 12 MiB of prose produces 3.67M spans; its shared
chunked marshalling yields the GIL during construction but does not reduce
that peak; see [Performance](performance.md)), and a line-oriented corpus (a
multi-MiB log or transcript) is in that piece-count class, chunking into
hundreds of thousands of pieces.

```python
list(tors.chunk_by_lines_iter(log, 2))
# [(0, 20), (22, 55), (56, 84)]
```

## `tors.chunk_hierarchical`

```python
def chunk_hierarchical(
    text: str,
    max_chars: int,
    separators: Sequence[str | None] | None = None,
    *,
    overlap: int = 0,
    overlap_boundary: Literal["grapheme", "word"] = "grapheme",
) -> list[tuple[int, int]]: ...
```

**Async**: `await tors.aio.chunk_hierarchical(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

Priority-ordered fallback chunking: the `chunk_text`/`chunk_by_*` family's
fourth shape, and the pattern LangChain's `RecursiveCharacterTextSplitter`
popularized: a list of separator levels, coarsest first, tried in order for
each chunk, falling back to the next level only when the coarser one has no
in-budget cut over the current window.

`separators=None` (the default) uses tors's own accurate hierarchy:
heading → paragraph → sentence → word → a grapheme-safe raw cut, always
the final, unconditional fallback (this never fails to produce a chunk);
it reuses the same UAX #29 segmenters `chunk_by_sentences`/
`chunk_by_words` do, rather than LangChain's own naive literal guesses
(`"\n\n"`, `". "`, `" "`).

The heading level is what makes this structure-aware for markdown:
its cuts sit at ATX heading lines, so **a section's content never merges
across a heading of higher rank**. Each cut lands *before* the heading —
the heading itself rides with the section that follows it (the chunk that
starts at a heading includes the heading text), and the newline run
between a section's content and the next heading is dropped between
chunks, the same convention the paragraph level applies to blank-line
runs (and when a heading follows a blank-line run, its cut *is* that
paragraph gap's cut: the two levels agree exactly where both can cut;
the heading level's addition is the single-newline case the paragraph
level cannot see). A heading-bearing document under a whole-document
budget comes back as its sections, not one giant chunk: the
final-chunk-runs-untrimmed exception is a size concession, and the
heading level's structural contract outranks it. The level's scope is
deliberately ATX-only for v1, verified against the markdown the
`tors.documents` engines actually emit — pdf_oxide's
`StructType::markdown_prefix` writes `"# "`…`"###### "`, anydoc's
markdown renderer writes `"#".repeat(level) + " "`, and
html-to-markdown-rs's `HeadingStyle::default()` is `Atx` — so setext
underlines (`===`/`---` runs under a paragraph line) are excluded, as are
every line that is not shaped `0-3 spaces, 1-6 '#', space/tab/EOL`:
`#no-space`, a 7-hash run, an escaped `\#`, a blockquote's `> # x`, a
list item's `- # x`, 4-space indented code, and any mid-line hash are
ordinary content, and a heading-shaped line inside a fenced code block
(``` fences, CommonMark §4.5's own state machine, shared with
`extract_code_blocks`) is code. The level is gated: text with no `#` byte
anywhere never realizes it (a one-pass `memchr` probe is the only cost
heading-free input adds), so heading-free text chunks identically to
paragraph → sentence → word. Precedence is budget > heading > paragraph >
sentence > word: the heading level bounds sections, the budget still
bounds oversized sections (split at the finer levels), and the
grapheme-safe raw cut stays the unconditional last fallback.

`separators=[...]` is a caller-supplied sequence (a list or a tuple) of
literal strings, not regex
(a documented scope line: literals are LangChain's own default
too, cover the motivating markdown-header case completely, and avoid
reopening the regex-semantics question `re` support was already declined
over), coarsest first, e.g. `["\n## ", "\n\n", ". ", " "]` for
markdown-header-aware chunking. Any `Sequence` of literals and `None` entries
is accepted: `("\n", None)` behaves identically to `["\n", None]`, while
`str`, `dict`, `set`, and other non-`Sequence` inputs (generators included)
raise `TypeError` at argument extraction. A custom sequence replaces the default
hierarchy for the levels it specifies, but the grapheme-safe raw cut is
still always appended as the final fallback regardless; unlike LangChain,
no trailing `""` sentinel is required (one is accepted and ignored if
supplied).

An entry in that sequence may also be `None`: it splices the default
hierarchy's accurate levels in at that position, the mix an
all-literal list could not express before. `["\n", None]` is
line → heading → paragraph → sentence → word → raw cut, the
line-oriented-text shape (a chat thread, one message per line, never split
mid-line) whose oversized-line fallback is the real UAX #29 sentence/word
segmenter rather than the `". "`/`" "` literal guesses an all-literal
`["\n", ". ", " "]` pins it to: a `". "` match after `"U.S."` is not a
sentence boundary, and the naive list severs `"U.S. team"` where the
spliced hierarchy does not. `[None]` is identical to `separators=None`.
The reserved literal `"heading"` is the heading level itself — the
explicit opt-in for custom hierarchies: `["heading", None]` is heading →
paragraph → sentence → word → raw cut, the markdown-RAG shape (sections
bounded by headings, oversized sections split at accurate sentence/word
boundaries); the word is reserved, so a literal split on `"heading"` is
not expressible (spell it in different case if you truly need the word).
Cost: every level (each of the default walks, each distinct custom
literal) pays its one whole-text walk at most once per call, and only when a
window consults it: levels are built at their first consultation (the window
loop walks the list strictly through `find_map`, in priority order), so a
budget that answers every window at the paragraph level never runs the
sentence or word walks at all, and a `["\n", None]` thread whose every line
fits the budget builds none of the spliced levels. Duplicate entries, `None`
or a repeated literal, are recognized at slot construction and skipped, inert
(identical levels can never change the answer; the first occurrence of a level
always dominates its duplicate), so `[None] * 100` costs what `[None]` does
(~0.75 ms of thread CPU at a 2000-codepoint budget over 6 MiB of prose, the
paragraph walk alone) and `[" "] * 100` what `[" "]` does (~9 ms wall). Two
former spellings paid
more: before the dedup, every duplicate entry re-paid the walks plus ~45 MiB
of cut vectors per duplicate on a 6 MiB document, a caller-controlled
unbounded cost (`[None] * 100` measured 17.2 s and +3,120 MiB of peak RSS,
`[" "] * 100` 790 ms and +1,560 MiB, OOM shapes); and between the dedup and
the lazy levels the walks were paid once per call even when no window ever
consulted them, a single-chunk budget over 6 MiB spending ~176 ms building
levels that supplied zero cuts. Both closed, by the construction-time dedup
and the first-consultation deferral.

**Rust API note**: `tors-core` 0.6.0 changed the public Rust
`chunk_hierarchical(text, max_chars, separators, overlap)` signature so
`separators` takes `Option<&[Option<&str>]>` (the type the `None`-entry
splice requires) instead of `Option<&[&str]>`. Python callers are
unaffected: an all-literal list behaves identically under either spelling.

**Unlike `chunk_text`, this is not a lossless covering partition**: at
every level except the raw cut, the separator itself is dropped between
chunks: the chunk ends where the separator starts, the next chunk begins
where it ends, the same convention `chunk_by_paragraphs` already applies
to blank-line runs. A caller splitting on a marker wants it gone, not
duplicated. That holds at the end of the document too: the
final-chunk shortcut (the whole remainder fits the budget, so the chunk
runs to the end untrimmed) answers the separator-skip question first, so
a window that OPENS on a separator match is never emitted — not even as
the untrimmed final chunk. A trailing separator run therefore survives
only as a suffix of a content-bearing chunk, and an all-separator
document chunks to zero chunks. (The one shape where separators
visibly survive whole: a WHOLE-document budget emits the entire text as
its single untrimmed final chunk, so there is no boundary to drop
anything at and every interior separator rides inside it — the drop
convention acts only at chunk boundaries.)

`overlap` snaps the next chunk's start backward to the nearest GRAPHEME
boundary at or before the target, not necessarily a semantic
paragraph/sentence/word boundary the way `chunk_text_overlapping`'s
single-hierarchy overlap snap is (a documented simplification of the
general multi-level case). A target at or before the chunk's own start
silently degrades to zero overlap for just that one transition, the same
snap-collapse `chunk_text` already applies — and so does an overlap whose
re-cut would land the next chunk strictly inside its predecessor (the same
text twice, no new context): the transition falls back to the zero-overlap
cut instead, so ends always strictly advance. (The knob's documented
default: the 2026 systematic study found no retrieval gain from 10-20%
overlap against its exact `1/(1-r)` index inflation, arXiv 2601.14123,
Finding F1; `overlap=0` is the family default and
`tors.chunk_overlap_cost` prices the factor.)

`overlap_boundary="word"` opts the snap into word-aware tails for
exactly the embedding-pipeline shape a mid-word tail start is a rough
edge for. The composition order is: grapheme snap, then word snap, then
the decline-the-snap lookahead. The grapheme candidate lands first (never
mid-cluster), then the snap moves further back to the nearest UAX #29
word boundary at or before it — the same word-bounds level the default
hierarchy already builds: realized lazily at the first snap that consults
it, shared with any window that descends to it (never a second walk), and
for a hierarchy with no word level at all (an all-literal custom list)
the same one-off word-bounds level is built at the first snap instead. A
mid-word tail therefore starts at its word's first codepoint; when the
word level has no boundary in the snap-back range (dense CJK runs, Thai
without a dictionary, one long token) the plain grapheme candidate is
kept, and at `overlap=0` the mode is accepted and is a no-op (no snap
site ever runs). The word-snapped candidate then goes through the
decline-the-snap lookahead unchanged — it may reach back to or past the
previous chunk's start, in which case the transition degrades to zero
overlap exactly as a grapheme candidate reaching that far would: no chunk
is ever contained in (or duplicated across) its predecessor. Unknown
values raise `ValueError` naming the closed set `('grapheme', 'word')`,
unconditionally at the argument boundary (an irrelevant knob never errors
late).

`max_chars < 1` or `overlap < 0` raise `ValueError`; `overlap >= max_chars`
raises `ValueError`. Empty `text` returns `[]`. An empty `separators` sequence
is legal and skips straight to the raw-cut fallback for every chunk. Every
level's cut candidates are additionally grapheme-cluster-safe (the same
Thai SARA AM / combining-mark fix applied crate-wide), including custom
literal separators.

Cost at document scale: one scan per consulted level (each level's walk or
literal search runs at most once per call, at the first window that consults
it: the default hierarchy's paragraph/sentence/word walks, or one literal
search per distinct custom separator), so levels no window descends to are
never scanned at all: a custom hierarchy that never matches under a
whole-document budget is one codepoint count and nothing else, so not even
the literal's own scan runs. The final-chunk exit answers one
extra question — could a separator match open at the exit's start — and a
cheap necessary-condition pre-test over the unrealized level specs keeps
that answer free whenever no separator could possibly open there (a text
that does not begin with one of the literal separators, under the default
hierarchy always: a paragraph-gap cut cannot begin at codepoint 0), so the
whole-document cells below keep their zero-build exit; a text that DOES
open with a separator match pays the hierarchy's first search there (the
skip question needs the level), once, memoized. The default
hierarchy adds one more lazily-paid pass: the heading level's `#`-byte
gate probe (~0.12 ms at 12 MiB, `memchr`, once per call at the first
heading-site consultation — a level realization, the scan itself, or a
demotion check), which heading-free text answers "no heading can exist"
without ever building the level. The one other whole-text
structure is the grapheme
boundary index, a one-bit-per-codepoint bitmap built lazily, only when a
realized level has cuts to filter, a window needs the raw-cut fallback, or
`overlap` snaps; on pure-ASCII text the index is two SIMD byte scans instead
of a segmentation walk, and a call that realizes no level with cuts and never
falls back or snaps builds none of it. Measured on 12 MiB prose (min-of-3,
`tests/test_performance.py` and `tools/bench_chunking.py`): a whole-document
budget (`max_chars` at or above the text's length) consults no level at all
and costs ~0.1 ms whatever the hierarchy, default, custom, or `None`-spliced
(formerly ~340 ms for the default hierarchy); a 2000-codepoint budget whose
windows are all served by the paragraph level costs ~1.2 ms (formerly ~350 ms:
the eager build paid the sentence and word walks no window consulted); budgets
that genuinely descend pay the walks they use, ~190 ms at a 600-codepoint
budget (paragraph plus sentence), ~400 ms at 100 (all four levels of the
default hierarchy — heading, paragraph, sentence, word — plus a 20x
denser chunk loop: the word walk ~130 ms plus sentence walk ~190 ms, the
accurate UAX #29 segmentation the function exists to provide). The laziness
prices consultation, it does not skip walks the answer needs.

No retrieval or LLM-quality claim is made for any chunking strategy in
this family: tors guarantees the mechanical contract (correct boundaries,
genuine overlap, the right knobs). This
is additive: `chunk_text`/`chunk_by_words`/`chunk_by_sentences`/
`chunk_by_paragraphs`/`chunk_by_lines` remain the right choice for the
common case; `chunk_hierarchical` is for custom, format-aware, or
multi-granularity needs those simpler functions can't express.

```python
md = "# Title\nSome intro text here.\n## Section\nMore content in this section."
tors.chunk_hierarchical(md, 60, ["\n## ", "\n\n", ". ", " "])
# [(0, 29), (33, 70)]  ->  "# Title\nSome intro text here." / "Section\nMore content in this section."

thread = (
    "Nathan: kicking off the sync.\n"
    "Priya: We briefed the U.S. team on the numbers. "
    "They asked for a follow-up meeting. The budget holds.\n"
    "Nathan: done."
)
tors.chunk_hierarchical(thread, 60, ["\n", None])
# [(0, 29), (30, 78), (78, 131), (132, 145)]
#  -> whole lines where they fit; the oversized Priya line falls to real
#     sentence boundaries ("on the numbers. " / "meeting. The budget holds.")

tors.chunk_hierarchical(thread, 40, ["\n", ". ", " "])[1]
# (30, 55)  -> "Priya: We briefed the U.S"; the naive ". " list severs the name
tors.chunk_hierarchical(thread, 40, ["\n", None])[1]
# (30, 69)  -> "Priya: We briefed the U.S. team on the "; the splice does not

tors.chunk_hierarchical(thread, 24, [None]) == tors.chunk_hierarchical(thread, 24)
# True: [None] is separators=None

md = (
    "# Guide\n\nIntro paragraph for the guide.\n\n"
    "## Setup\n\nBody of the setup section, long enough to matter.\n\n"
    "## Usage\n\nTail section."
)
tors.chunk_hierarchical(md, 10_000)
# [(0, 39), (41, 100), (102, 125)]
#  -> the sections come back separate even under a whole-document budget:
#     each chunk starts at its own heading ("# Guide...", "## Setup...",
#     "## Usage..."); a section wider than max_chars would still split at
#     paragraph/sentence/word levels (budget > heading > paragraph > ...).
tors.chunk_hierarchical(md, 10_000, ["heading", None]) == tors.chunk_hierarchical(md, 10_000)
# True: the "heading" sentinel + splice is the default hierarchy spelled out.
```

## `tors.chunk_markdown`

```python
def chunk_markdown(
    text: str,
    max_chars: int,
    *,
    overlap: int = 0,
) -> list[MarkdownChunk]: ...
```

**Async**: `await tors.aio.chunk_markdown(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

Section-aware top-level Markdown chunking into offset-only `MarkdownChunk`
dicts. Each chunk stays at or below `max_chars` Unicode codepoints (with
`overlap` also measured in codepoints), except for the two single-unit
exceptions documented below. Each dict is
`{"start": int, "end": int, "section_path": tuple[str, ...]}`: `start` and
`end` are Python `str` index (codepoint) offsets whose slice
`text[start:end]` is the verbatim chunk, and `section_path` is the enclosing
ATX heading titles outermost first (`()` for preamble content before the first
heading). There is no `text` key, so time and memory stay `O(N + C)` even under
high overlap (`overlap = max_chars - 1`), where copying chunk text would be
quadratic. Every chunk satisfies `0 <= start < end <= len(text)`, and starts
and ends strictly advance. `MarkdownChunk` is a `TypedDict` re-exported from
`tors` for typing; it is type-only and is not listed in `tors.__all__`.

The block grammar is a top-level 0 to 3-space CommonMark and GFM subset:

- ATX headings (0 to 3 leading spaces, 1 to 6 `#` followed by a space, tab,
  or end of line) build the section path. Optional closing `#` runs are
  stripped when CommonMark allows them, and raw inline Markdown is preserved
  verbatim in the title. Empty headings (`##`, `## ###`) close open headings at
  the same or deeper level without pushing `""` onto `section_path`. Setext
  headings are not recognized.
- Fenced code blocks (backtick or tilde fences) and GFM pipe tables are atomic
  blocks. An unclosed fence runs through EOF as one code block; a table
  requires a header row, a matching pipe-separated alignment delimiter row, and
  contiguous body rows.
- Blockquotes (`> `) and 4-space indents stay prose; list markers cannot open
  fences, while 0 to 3-space continuation fences and 0 to 3-space GFM pipe
  header+delimiter pairs (including `- | a |` followed by `- | - |`) are
  treated as atomic blocks.
- Prose is a run of contiguous non-blank lines that are not headings, fences,
  or tables. Blank-line separators between blocks are trimmed from chunk
  edges. When oversized prose follows a heading, the heading rides with its
  opening sentence or word prefix if that prefix fits the remaining budget;
  heading-only sections emit heading-only chunks, and duplicate sibling
  headings stay distinct sections that never share overlap.

Oversized prose splits at UAX #29 sentence boundaries first, then word
boundaries, then whole grapheme clusters. Overlap is word-aligned, confined to
one section, never repeats an atomic block or heading line, declines after an
oversized predecessor or when it would stall, land inside its predecessor, or
push a multi-codepoint grapheme cluster past `max_chars`, and keeps strict
forward progress at `overlap = max_chars - 1`.

Single-unit budget exceptions: a fenced code block or GFM pipe table wider than
`max_chars` is emitted alone as one oversized chunk so structure is never cut,
and a single grapheme cluster wider than `max_chars` is likewise kept whole.
Callers that need a tighter character ceiling can post-split oversized atomic
blocks with `chunk_text` (which still preserves a single grapheme cluster wider
than its budget).

`max_chars` and `overlap` follow the shared `__index__` protocol (`bool` raises
`TypeError`, `int`-like `__index__` values are accepted, and out-of-range values
raise `ValueError`), validated before the empty-text return: `max_chars < 1`
raises `ValueError` starting with `"max_chars must be >= 1"`, `overlap < 0`
raises `ValueError` starting with `"overlap must be >= 0"`, and
`overlap >= max_chars` raises `ValueError` starting with
`"overlap must be < max_chars"`. Empty or whitespace-only text (using Unicode
`White_Space`, where `U+001C-U+001F` count as content, matching
`chunk_by_lines`) returns `[]` after validation. A lone surrogate in `text`
raises `UnicodeEncodeError` before budget validation, matching the strict UTF-8
text surfaces.

GIL model: streaming block scanning and packing run under one `py.detach`
directly in codepoint units; the return marshalling builds offset-only dicts
with interned keys, one cached Python string per distinct heading title, and
one cached tuple per section path, and yields the GIL at most once per ~7 ms
(sampled at 4,096-item boundaries) so high-chunk-count calls (`max_chars=1`
over a large Markdown document) do not starve a co-resident event loop.

Complexity is linear in the input document for the block scan and packing.
Oversized prose splitting delegates to `sentence_bounds` and `word_bounds`, so
it inherits the note `chunk_text` and `chunk_hierarchical` carry: linear on
normal prose, with `unicode-segmentation` 1.14.0's upstream UAX #29 SB8
quadratic scan on pathological long `Close`/`Sp` runs after `.` / `ATerm`;
bound untrusted input sizes before calling.

```python
md = "# Guide\n\nIntro paragraph.\n\n## Setup\n\nInstall the package."
chunks = tors.chunk_markdown(md, 40)
# [{'start': 0, 'end': 25, 'section_path': ('Guide',)},
#  {'start': 27, 'end': 57, 'section_path': ('Guide', 'Setup')}]

[md[c["start"]:c["end"]] for c in chunks]
# ['# Guide\n\nIntro paragraph.', '## Setup\n\nInstall the package.']

tors.chunk_markdown("alpha beta gamma delta epsilon zeta", 18, overlap=6)
# [{'start': 0, 'end': 17, 'section_path': ()},
#  {'start': 11, 'end': 23, 'section_path': ()},
#  {'start': 17, 'end': 35, 'section_path': ()}]

await tors.aio.chunk_markdown(md, 40)
# same chunks as tors.chunk_markdown(md, 40)
```

## `tors.chunk_to_budget` / `tors.chunk_to_offsets`

```python
def chunk_to_budget(
    text: str,
    token_counter: Callable[[str], int],
    *,
    max_tokens: int,
    overlap: int | float = 0,
) -> list[tuple[int, int]]: ...

def chunk_to_offsets(
    text: str,
    token_offsets: Sequence[tuple[int, int]],
    *,
    max_tokens: int,
    overlap: int | float = 0,
) -> list[tuple[int, int]]: ...
```

**Async**: `await tors.aio.chunk_to_budget(...)` and
`await tors.aio.chunk_to_offsets(...)` run these under `asyncio.to_thread`
(see [Async use](async.md)).

Token-budget chunking measured in the caller's own tokens: the packing
primitive for LLM context windows, where the budget is a model's real token
limit and a character proxy (`chunk_text`) is not good enough. The design is
the segment-then-pack shape semchunk popularized
([isaacus-dev/semchunk](https://github.com/isaacus-dev/semchunk)) and the
LangChain/LlamaIndex token splitters ship, over tors's own UAX #29
segmenters: cut `text` at sentence boundaries (a sentence whose own measured
count exceeds `max_tokens` is re-cut at word boundaries; a single word still
wider than the whole budget goes out whole (a covering chunker cannot split
below its finest boundary), then greedily pack consecutive segments into
chunks whose measured token count fits `max_tokens`. Returns `(start, end)`
pairs in Python `str` index (codepoint) units: `text[start:end]` is the
chunk. Empty text returns `[]`; text that fits whole returns one chunk.

Two spellings, two measurement shapes:

- **`chunk_to_budget`** takes the counter as a Python callable. It is called
  with one CANDIDATE CHUNK's text per packing decision, never once per
  boundary (O(segments) calls total, each counting at most one chunk's worth
  of text), so counters that merge tokens across spaces or boundaries are
  measured exactly as the emitted chunk will be, which is what makes the
  per-chunk budget invariant hold for every counter. The counter must return
  an `int` >= 1 for every non-whitespace sentence (`0` on a non-whitespace
  sentence, `0` on every sentence of a non-empty text — such as
  whitespace-only text under a word-count tokenizer — a negative count, or an
  unreasonably large value raise `ValueError`: a counter measuring no tokens
  on real content makes the budget contract meaningless). Whitespace-only
  sentence segments (such as blank lines separating Markdown paragraphs, e.g.
  `"Paragraph one.\n\nParagraph two."`, or a trailing blank line) are allowed
  to measure `0` tokens under word-count tokenizers (`len(text.split())`) and
  ride along inside adjacent chunks without failing. A non-int return raises
  `TypeError`; a counter that raises propagates its exception
  unchanged. This is the `CompiledLemmaDict`-style measured exception to the
  stateless doctrine: a caller-supplied callable inside the packing.
- **`chunk_to_offsets`** takes the token spans PRE-COMPUTED: a sequence of
  `(start, end)` codepoint pairs, one per token, sorted and
  non-overlapping (HuggingFace tokenizers' `Encoding.offsets` is this
  shape after filtering zero-width spans (HF special tokens emit
  `(0, 0)`); gaps are allowed, and untokenized text such as inter-token
  whitespace measures 0 tokens). A span's token count is the number of
  token pairs fully contained in it, so the packing is additive and exact
  with no callback anywhere.

`overlap` repeats trailing context into the next chunk: an `int` token count
in `[0, max_tokens)` or a float ratio in `[0, 1)` (resolved as
`floor(ratio * max_tokens)` tokens). The next chunk starts at the trailing
segment boundary whose span back to the closed chunk's end measures at least
the requested overlap: the RAG-retrieval shape where a fact split across a
cut is still whole in the next chunk. The shared content is counter-relative:
the overlap is certified by the same measurement the packing used, so a
counter that certifies a whitespace run as a token can make the overlap a
whitespace run. The overlap is declined for a
transition when it cannot buy new context (a chunk shorter than the
requested overlap, or a re-cut that would land a span strictly inside its
predecessor): that one transition degrades to zero overlap rather than
stall, loop, or emit the same text twice: the same forward-progress
discipline `chunk_text`'s overlap applies. Chunks are non-empty, strictly
increasing in both start and end, cover to the end of the text, and each
fits the budget per the same measurement the packing used; with
`overlap=0` they are a contiguous lossless covering partition. (The knob's
documented default, family-wide: the 2026 systematic study found no
retrieval gain from 10-20% overlap against its exact `1/(1-r)` index
inflation, arXiv 2601.14123, Finding F1; `tors.chunk_overlap_cost` prices
the factor.)

`max_tokens < 1`, an out-of-range `overlap` (either spelling), or a
mis-shaped `token_offsets` sequence raise `ValueError` before any packing
runs; a non-callable `token_counter` raises `TypeError`. An int beyond the
i64 range the binding extracts (`max_tokens=10**30`) raises pyo3's own
`OverflowError` at extraction instead, the `truncate_to_bounds`-identical
pattern for every i64-typed size argument here, a clean Python error, never
a panic. Text beyond `u32::MAX` bytes (4 GiB, the codepoint→byte offset
grid the packing resolves spans through) also raises `ValueError` before
any work runs, rather than silently truncating offsets.

GIL model, stated honestly because the two spellings differ: **`chunk_to_budget` is NOT
GIL-free**: its counter is Python and can only run under the GIL. The
O(text) native half (the codepoint grid, the UAX #29 sentence segmentation,
and each substantial oversized-sentence word re-cut) runs under
`py.detach`; the counter is then invoked back-to-back under a steadily held
GIL, so a slow counter dominates the call and holds the GIL for its
duration, exactly as it would in pure Python. Holding it steadily is
deliberate: re-acquiring the GIL per callback increments CPython's
`switch_number` faster than a waiting thread can escalate to
`gil_drop_request`, which starves a co-resident event loop for the whole
callback pass. Steady holding leaves CPython's own fair handoff working for
bytecode counters, and a periodic detached yield at
`max(2 * sys.getswitchinterval(), 2 ms)` covers counters that never enter
the eval loop (builtins such as `len`, native tokenizers), so the worst
heartbeat gap tracks a small multiple of the interpreter's switch interval
rather than the call. A counter that releases the GIL itself (blocking I/O,
a native extension using `Py_BEGIN_ALLOW_THREADS`) is schedulable on its own
released windows. `tests/test_gil_release.py` pins both bands; for a call
that must not touch the loop's thread at all, run the packing on a thread
you control (`tors.aio.chunk_to_budget`) or use the GIL-free spelling below.
**`chunk_to_offsets` is the GIL-free choice for
hot paths**: the O(tokens) argument walk under the GIL, then the whole pack
detached end to end, with the family's usual O(chunks) 2-tuple marshalling
after. Like every chunker here, neither makes a retrieval-quality promise:
the cost/benefit study at [arXiv:2410.13070](https://arxiv.org/abs/2410.13070)
("Is Semantic Chunking Worth the Computational Cost?") found expensive
splitting strategies not consistently worth their cost over simpler ones;
this surface ships the cheap mechanical contract (boundary-safe packing
under an exact token budget) and leaves the strategy to the caller.
Against the installed alternative: `chunk_to_offsets` packs the same
1 MiB, 200-token-budget, overlap-20 corpus in ~22 ms where
`semchunk.chunk` (`offsets=True`, the same whitespace counter) takes
~42-44 ms (~1.9x), the two outputs agreeing on the shared invariant
(every chunk within budget, the text tiled) though not on windows
(`tools/bench_sota.py`; bands in [Performance](performance.md)).

```python
def word_counter(text: str) -> int:
    return len(text.split())  # the docs' counter; any tokenizer callable works

text = "One. Two. Three. Four."
tors.chunk_to_budget(text, word_counter, max_tokens=2)
# [(0, 10), (10, 22)]  -- "One. Two. " | "Three. Four."
tors.chunk_to_budget(text, word_counter, max_tokens=2, overlap=1)
# [(0, 10), (5, 17), (10, 22)]  -- "One. Two. " | "Two. Three. " | "Three. Four."
tors.chunk_to_budget("a b c d e f g h", word_counter, max_tokens=3)
# [(0, 6), (6, 12), (12, 15)]  -- a sentenceless run: word-boundary fallback

spans = tors.word_bounds(text, filter="non_whitespace")
tors.chunk_to_offsets(text, spans, max_tokens=4, overlap=2)
# [(0, 10), (5, 17), (10, 22)]  -- the same shape, measured from spans
```

## `tors.chunk_cdc`

```python
def chunk_cdc(
    data: bytes, *, min_size: int = 4096, avg_size: int = 16384, max_size: int = 65534
) -> list[tuple[int, int]]: ...
```

**Async**: `await tors.aio.chunk_cdc(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

FastCDC 2020 content-defined chunking, one GIL-released native pass: `(start, end)`
**byte** spans (not codepoints: unlike every other segmentation function here, this
operates on raw bytes, not text) partitioning `data` exactly: `end` exclusive, the last
span's `end == len(data)`, no gaps or overlaps.

Content-defined chunking's whole point over fixed-size splitting: cut points are chosen
by local content (a rolling hash over a sliding window), not a fixed stride, so a small
edit near the start of `data` only perturbs the 1-2 chunks nearest the edit; every
chunk further away reappears unchanged, just shifted by the edit's byte delta. Fixed-size
chunking has no such property: an insertion reshuffles every boundary after it. This is
the natural upstream of `tors.merkle_root`/`tors.merkle_diff`'s `list[bytes]` argument
for a byte-level dedup/incremental-sync pipeline (chunk, then hash each chunk into the
tree): same framing `tors.finalize`'s normalize-then-hash dedupe gate already
established at the whole-document level, extended to sub-document granularity.

Empty input returns `[]`. Input shorter than `min_size` returns exactly one chunk
covering the whole input (the underlying algorithm's own documented special case).
Deterministic: the same bytes at the same parameters always cut at the same offsets.

`min_size`/`avg_size`/`max_size` must satisfy the wrapped `fastcdc` crate's own
documented bounds: each even; `min_size` in `[64, 1_048_576]`, `avg_size` in `[256,
4_194_304]`, `max_size` in `[1024, 16_777_216]`, and `min_size <= avg_size <=
max_size`, checked and raised as `ValueError` before any chunking runs. The crate itself
only `debug_assert!`s these bounds, a no-op in a release build, so an out-of-range call
would otherwise silently misbehave rather than error: tors validates them itself at the
argument boundary instead, the same discipline `is_grounded`'s `threshold` and
`truncate_to_bounds`' `max_chars` already apply. Defaults are the crate's own documented
example values, not independently chosen.

```python
tors.chunk_cdc(b"hello world " * 10_000)
# [(0, 65534), (65534, 120000)]
```

## `tors.chunk_overlap_cost`

```python
def chunk_overlap_cost(overlap: float) -> float: ...
```

**WHAT**: the chunk family's overlap knob, priced: the index-inflation
factor `1 / (1 - overlap)` for an overlap ratio in `[0.0, 1.0)`. The
2026 systematic chunking study (Bennani & Moslonka 2026, "A Systematic
Analysis of Chunking Strategies for Reliable Question Answering",
arXiv 2601.14123, Finding F1) measured that adding 10-20% overlap did
NOT improve retrieval (`|Δ BERTScore| <= 0.004`, EM differences
`<= 0.001`) while chunk count and index size inflated by exactly
`1 / (1 - r)` (their worked example: `r = 0.2` is 1.25x more chunks,
ingestion time and storage), and recommended `overlap = 0` unless you
have evidence your retriever benefits from boundary redundancy. That is
why every member of the chunk family defaults to `overlap=0`; this
function prices whatever ratio you are considering anyway.

**WHY a function and not a comment**: the cost is not linear in the
overlap and not intuitive at the top of the range (0.5 is 2x, 0.9 is
10x, 0.99 is 100x), so a caller tuning `overlap` by feel against a
storage budget benefits from the exact factor, and the domain's edge
(`overlap >= 1` is infinite inflation: a chunker whose overlap equals
its budget never advances, and the index it would build is infinite) is
the asymptote named in the error rather than an `inf` silently flowing
into a size estimate.

**HOW**: `overlap` must be a finite float in `[0.0, 1.0)`; negative
values, values at or past 1.0, and `NaN` raise `ValueError` naming the
asymptote. Pure float arithmetic: no GIL release (the work is strictly
less than the argument extraction around it, the `simhash_distance`
zero-detach class), and no `aio` twin for the same reason.

```python
tors.chunk_overlap_cost(0.0)
# 1.0
tors.chunk_overlap_cost(0.2)
# 1.25
tors.chunk_overlap_cost(0.5)
# 2.0
tors.chunk_overlap_cost(0.75)
# 4.0
```

## `tors.chunk_quality`

```python
def chunk_quality(
    chunks: Sequence[tuple[int, int]],
    text: str,
    *,
    tau: int = 0,
) -> ChunkQuality: ...
```

**WHAT**: the two intrinsic chunk-quality metrics of the adaptive-
chunking study (de Moura Júnior, Lelong & Blangero, "Adaptive Chunking:
Optimizing Chunking-Method Selection for RAG", LREC 2026, arXiv
2603.25333, the `ekimetrics/adaptive-chunking` reference implementation)
computed over
the caller's own chunk spans: the `(start, end)` tuples any member of
the chunk family returns, or any hand-built spans. Returns
`{"integrity": float, "cohesion": float}`, both in `[0.0, 1.0]`, both
keys always present.

- `integrity` is the study's **Block Integrity**: the fraction of the
  text's UAX #29 sentences (the suite's own segmentation, the same
  bounds `sentence_bounds` publishes, standing in for the study's
  annotated gold blocks) that NO chunk boundary crosses. A boundary
  crosses a sentence when it falls strictly inside the sentence's span,
  farther than `tau` codepoints (the tolerance, default 0, for
  segmenter jitter) from BOTH edges. A boundary exactly at a sentence
  edge is never a crossing; sentence-sized chunks score 1.0 by
  construction.
- `cohesion` is the study's **Intra-Chunk Cohesion** as tors's
  dependency-free LEXICAL PROXY: the mean Dice coefficient
  (`shingle_dice`'s exact quantity, `2|A ∩ B| / (|A| + |B|)` over the
  width-3 word-shingle sets, the same UAX #29 tokenization and
  case-fold+NFC matching form the near-duplicate family uses) between
  each sentence and its containing chunk, averaged over the
  (sentence, chunk) pairs that exist (containment is the assignment; a
  sentence no chunk contains contributes to neither metric, its damage
  is `integrity`'s).

**The honest caveat, stated because the names invite the comparison**:
the study's ICC scores sentence-to-chunk similarity with EMBEDDING
cosine similarity. tors's version is a different, weaker, but usable
signal: it rewards chunks whose sentences share surface vocabulary and
penalizes chunks that stitch unrelated sentences together, but it
cannot see topical continuity that shares no words (a pronoun-heavy
continuation scores low), it inherits the shingle family's empty-set
conventions (a sentence shorter than the shingle width has an empty
shingle set; two empty sets score 1.0, exactly one empty 0.0), and its
numbers are NOT comparable to the paper's. What it buys is that the
metrics run with no model, no network, and no dependency beyond the
crate's own segmenters and shingle hashes, so a chunking-config sweep
can gate on them per document, in milliseconds, the way the study's
selector does.

**Degenerate shapes, pinned**: an empty chunk list or an empty text
gives `{"integrity": 1.0, "cohesion": 0.0}` (no boundary crosses
anything, vacuously; no sentence-chunk pair exists, the conservative
0/0 reading, the same convention `grounding_coverage` pins). A span out
of `text`'s range or with `start > end` raises `ValueError`; `tau < 0`
raises `ValueError`.

**The `chunks` walk's bound, stated because it is a limit**: the spans
walk refuses past 2,000,000 spans with `ValueError` — but the bound is
the documents scale, not a config-list ceiling, because the honest
population here is the chunk family's own output (a 9.9 MB document at
a 50-codepoint budget is ~220,000 spans, and the family's perf targets
sit at 12 MiB documents); the cap is the runaway-iterator backstop
(~32 MB of 16-byte spans), never a legitimate-call ceiling.

```python
text = "The pump failed. The bushing torque spec was 42 Nm. Replaced."
tors.chunk_quality(tors.chunk_by_sentences(text, 1), text)
# {'integrity': 1.0, 'cohesion': 1.0}
tors.chunk_quality([(0, 61)], text)
# {'integrity': 1.0, 'cohesion': 0.31746031746031744}
tors.chunk_quality([(0, 30), (30, 61)], text)
# {'integrity': 0.6666666666666667, 'cohesion': 0.2857142857142857}
tors.chunk_quality([], text)
# {'integrity': 1.0, 'cohesion': 0.0}
```

(The second call: one chunk covering everything, so nothing is crossed;
the middle sentence's shingles all ride inside the chunk's (Dice 2/3)
while the flanking sentences' sets are mostly new material to the chunk
(Dice 2/7) or empty outright ("Replaced." has fewer tokens than the
shingle width: the exactly-one-empty convention scores 0.0), and the
mean of 2/7, 2/3, 0 is 0.3174. The third call: the boundary at 30 cuts
the middle sentence, span (17, 52), and integrity pays for it.)

**Async**: `await tors.aio.chunk_quality(...)` runs this under
`asyncio.to_thread` (see [Async use](async.md)). The pass is one
segmentation plus one shingle pass per chunk and sentence, linear in
the text, milliseconds at page scale and tens of milliseconds at MiB
scale, so the hop is noise on document-scale inputs; a short paragraph
is a microsecond pass, prefer the sync spelling there.

## `tors.content_hash`

```python
def content_hash(obj: JSONValue, *, spec: ContentHashSpec = "python") -> str: ...
```

`ContentHashSpec` is defined in `python/tors/_types.py` and re-exported as
`tors.ContentHashSpec`.

The object content hash: the lowercase-hex SHA-256 of the object's
**canonical form**. The keyword-only `spec` argument picks the canonical
form from a closed two-value set:

- `spec="python"` (the default) hashes the stdlib-compatible canonical
  form: `json.dumps(obj, sort_keys=True, separators=(",", ":"))` with
  `json.dumps`'s defaults `ensure_ascii=True` and `allow_nan`, so the
  oracle is the stdlib itself, total and always available.
- `spec="jcs"` hashes the RFC 8785 (JSON Canonicalization Scheme) form:
  raw UTF-8 strings with only the JSON-forced escapes, ECMA-262 number
  spellings, UTF-16 code-unit key order, and integers only inside the
  I-JSON safe range `-(2**53 - 1)..=2**53 - 1`. It is byte-identical with
  `hashlib.sha256(canonical_json_jcs(obj).encode("utf-8")).hexdigest()`
  and raises the same refusals `canonical_json_jcs` does (see its section
  below): `ValueError` for NaN/infinity, unsafe integers, and duplicate
  key names, `TypeError` for non-str dict keys and unsupported value
  types, `UnicodeEncodeError` for lone surrogates. The subclass-hook and
  protocol-nesting paragraphs below describe the shared walk and hold for
  both specs; the GIL model for `spec="jcs"` is documented under
  `canonical_json_jcs` below. The paragraphs about `json.dumps` parity
  (dict-key coercion and sort order, the escape table, float repr, int
  precision, delegated sorts) are `spec="python"` lanes.

The set is closed: exactly two fixed byte formats, deliberately not
configurable beyond them (a hash surface must mean one byte format per
spec forever, or every previously-computed digest silently changes
meaning; see [Design and scope](design.md)). `spec` is validated before
`obj` is walked: an unknown name raises `ValueError` naming the closed
set, a non-str or `None` spec or a positional `spec` raises `TypeError`.

Under `spec="python"`, the canonical form is EXACTLY

```python
import json

json.dumps(obj, sort_keys=True, separators=(",", ":"))
```

with `json.dumps`'s defaults `ensure_ascii=True` and `allow_nan`, so the
oracle is the stdlib itself, total and always available:

```python
import hashlib
import json

hashlib.sha256(
    json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
).hexdigest()
```

`tors.content_hash(obj)` returns that string, byte-identical — for
surrogate-free input where `json.dumps` succeeds; where `json.dumps`
rejects (mixed unsortable keys, over-limit ints, circular references) both
sides raise the same exception type, and lone-surrogate `str` input is the
documented exclusion below — pinned
differentially against the oracle over every contract below
(`tests/test_content_hash.py`) and literal-pinned at the byte level
crate-side (`src/canon_impl.rs`). Deterministic by construction: any dict
key order yields the same hash; the one exception is a dict with distinct
NaN keys: NaN never compares equal to NaN, so their output order is
timsort's own rather than a mathematical property (the delegated-sort
paragraph below), and each ordering still hashes exactly as the
`json.dumps` oracle spells it, the parity that matters. An equal-value
`list` and `tuple` hash identically (tuples serialize as lists,
recursively).

**The type contract.** Leaves: `str` (lone-surrogate strings excluded —
they raise `UnicodeEncodeError` where `json.dumps` succeeds, the
documented divergence below), `int` (arbitrary precision), `float`,
`bool`, `None`. Containers: `list`, `tuple`, `dict`. Anything else raises
`TypeError` naming the type (`set`, `frozenset`, `bytes`, `bytearray`,
`range`, `memoryview`, `MappingProxyType`, custom `Mapping`s, custom
classes, plain `Enum`, views, iterators alike). The static `JSONValue`
alias (defined in `python/tors/_types.py` and re-exported as
`tors.JSONValue`) uses covariant structural `Sequence` and mapping protocols
for caller ergonomics (so typed `dict[str, str]` or `list[int]` values pass
strict type checkers without casts); it is therefore statically wider than
the runtime `list`/`tuple`/`dict` container check, which remains enforced
via `TypeError`. Circular references raise `ValueError` on both sides
(`json.dumps`'s own marker semantics: a
shared sibling is fine, only a true cycle raises). One scoped exception-type
divergence: *doubly* invalid input — a circular dict that also carries a
non-coercible key — raises `ValueError` from `json.dumps` (its per-pair
check interleaves coercion and cycle detection) and `TypeError` from
`content_hash` (all keys of a dict are coerced before its values are
walked); single-defect inputs raise the same type on both sides.

**Dict keys: coercion, then json's own sort order.** Non-str keys are
coerced exactly as `json.dumps` coerces them: `1` -> `"1"`, `True` ->
`"true"`, `None` -> `"null"`, `1.0` -> `"1.0"`, `nan`/`inf` -> `"NaN"`/
`"Infinity"`. Keys are sorted BEFORE stringification — all-int keys come
out in numeric order (`2` before `10`), where the same digits as str keys
sort lexicographically (`"10"` before `"2"`). The exotic key shapes — any
float key, big-int keys, mixed int/float, NaN keys, and any
str/int-SUBCLASS key (whose overridden rich comparison `json.dumps`'s
sort honors) — are sorted by delegating to CPython's own `list.sort` over
the dict's own `(key, value)` items: the very tuples `json.dumps` sorts,
the same timsort, so the output order matches the running interpreter
byte-for-byte, including the corners no reimplementation would dare: two
distinct NaN objects legally coexist as dict keys, and their output order
is timsort's behavior, not a mathematical property. Mixed unsortable key
types (`{1: ..., "a": ...}`) raise the sort's own `TypeError`,
byte-identical with `json.dumps`'s; non-coercible key types (`tuple`,
`bytes`, ...) raise `TypeError` naming the key type.

**Strings: the `ensure_ascii` escape table.** Inside a string the raw
bytes are exactly printable ASCII (U+0020-U+007E) minus `"` and `\` — the
forward slash is never escaped. Everything else is escaped: `\"`, `\\`,
the five short escapes `\b` `\t` `\n` `\f` `\r` (U+0008/9/A/C/D), `\u00XX`
lowercase for the other controls and for DEL (U+007F is outside printable
ASCII), `\uXXXX` lowercase for all non-ASCII, and astral codepoints as
surrogate-pair escapes: `chr(0x1F600)` -> `"\ud83d\ude00"`. Every
codepoint U+0000-U+007F and the BMP/astral boundary codepoints are pinned
as values and as dict keys.

**Floats: Python's own repr, never reimplemented.** Finite floats are
materialized via Python's float `repr` during the walk (tors does not
reimplement float formatting — exact by construction, `0.1` is `"0.1"`,
`1e16` is `"1e+16"`, `5e-324` is `"5e-324"`, `sys.float_info.max` is its
full 17-digit spelling). Non-finite values use json's `allow_nan`
literals: `NaN`, `Infinity`, `-Infinity`.

**Ints: arbitrary precision.** The i64 fast path covers
`-(2**63)`..`2**63-1` (a storage read plus fixed-buffer decimal digits;
measured 4.8ns per int against 29.3ns for the repr call, ~6x), and
everything beyond falls back to Python's own `int`->`str`, so the
interpreter's `sys.set_int_max_str_digits` limit raises `ValueError`
identically on both sides.

**Why the emitter is hand-written.** No maintained crate emits this byte
format: `serde_json` and `orjson` both output raw UTF-8 for non-ASCII
strings with their own escape rules and no `ensure_ascii` mode at all.
The contract here is the stdlib's exact wire format, so the emission is
tors's own ~150 lines (`src/canon_impl.rs`) rather than a dependency that
approximates it. Nothing else is hand-rolled where a crate exists: the
hash is `sha2`, the hex is `const_hex`, and every float/int spelling is
Python's own.

**The surrogate divergence (documented, pinned).** A `str` holding lone
surrogates — value or key, exact or subclass — raises `UnicodeEncodeError`
("surrogates not allowed") from the standard str borrow, the crate-wide
boundary every str-in surface here documents, where `json.dumps` ACCEPTS
lone surrogates (it emits `\udXXX` escapes for them). Real astral text
(valid surrogate pairs) hashes with full parity. The other divergence
lanes: the walk is iterative, so tors accepts nesting deeper than
`json.dumps`, which `RecursionError`s at an interpreter-version-dependent
depth — bounded by the untrusted-input ceiling (`MAX_TOTAL_DEPTH`
150k total frames exact+protocol, `MAX_WALK_NODES` 2M visited objects;
100k exact levels hash, 200k raises `RecursionError`); and mixed
exact+protocol interleavings diverge by construction (json counts every
container against one C budget, tors counts only protocol frames against
the interpreter budget), pinned as a documented divergence, not parity.

**Subclass hooks run to completion under the GIL.** A dict subclass's
`.items()` and a list/tuple subclass's `__iter__` are pulled to completion
before the child walk begins; a hook yielding an unbounded stream aborts
with a generic `ValueError` (the per-container bound is a DoS backstop, its
value deliberately not leaked), bounded never infinite. Treat
`content_hash` as trusted-input-only for subclass instances with
attacker-controlled hooks — the same posture `json.dumps` itself has
(it materializes unboundedly and would spin forever). The same
trusted-input-only posture covers depth/breadth beyond a modest envelope
(depth on the order of 10-20k frames, visited objects on the order of
200-500k nodes): the untrusted-input ceiling (`MAX_TOTAL_DEPTH` 150k total
frames exact+protocol, `MAX_WALK_NODES` 2M visited objects; 100k exact
levels hash, 200k raises `RecursionError`) is test-fitted to the pinned
superset lane, not to an adversarial wall/RSS budget — a 149k-deep exact
tree still holds tens of MiB GIL-held before the ceiling fires.

**Protocol nesting past ~1000 is unsupported.** Subclass containers are
counted against `sys.getrecursionlimit()` and raise `RecursionError` at the
cap. CPython 3.12+'s stdlib C-stack budget is looser (a legit 2k-deep subclass
chain hashes under `json.dumps` at ~100k frames on 3.14 while tors raises at
~1000) — a deliberate conservative divergence, same error class, tighter
boundary, never a silent hash. Exact nesting is the deep lane (100k levels
hash); protocol nesting is the parity lane up to the interpreter limit.

**Delegated sorts are bounded.** Exotic-key dicts (any float/big-int/
mixed/NaN/subclass key) sort by delegating to CPython's own `list.sort`
over live `(key, value)` tuples — O(n log n) Python comparisons plus one
hash entry and one tuple per key, all GIL-held (≈100 MiB for 1M exotic
keys). Past `MAX_DELEGATED_SORT_KEYS` (100k) keys in one dict, or
`MAX_TOTAL_DELEGATED_PAIRS` (500k) delegated pairs walked in one call, the
walk refuses with a generic `ValueError`. Dict *subclasses* whose keys are
all exact `str` (or exact `int`/`bool`, with no two keys comparing equal —
a `True`/`1` tie sorts by value in the interpreter's timsort) sort natively
in Rust on the same fast paths the exact lane uses, so a 100k-str-key
`Counter`/`OrderedDict`/`defaultdict` hashes without touching the delegated
bounds; subclass keys of any other type keep the delegated lane and its
bounds. The str and int/bool fast paths
take no interpreter sort and cost nothing against these bounds.

**GIL model.** The object walk runs under the GIL (the standard
arg-walk class scaled to an object, O(tree): one borrow plus copy per
str, one i64 read per int; `spec="python"` spells leaves here too, one
`repr` call per float, while `spec="jcs"` reads a bare f64 and spells
numbers during the detached emission); the
canonical-form emission, the SHA-256, AND the owned tree's teardown run
under one `py.detach` (the tree moves into the detached closure, so no
deep-tree `Drop` tail holds the GIL after the digest), streaming into the
hasher. Under `spec="python"`, at 12 MiB of the records corpus the walk's
worst heartbeat gap measured 23-32ms of 42-60ms walls (the stdlib
spelling holds ~the whole wall: ratio 1.00 inline vs tors's 0.45-0.60;
`tests/test_gil_release.py`), and the wall race with the full stdlib
expression is a measured dead heat at 64 KiB-12 MiB
(`tests/test_performance.py`): the value is the GIL release and the
parity guarantees, not raw speed over the C encoder. At 1 MiB the wall
stays within 1.5x the stdlib expression (`tests/test_content_hash.py`'s
wall-ceiling pin); the exotic-key delegated sort (`list.sort` over live
objects) is the known slow lane versus the str/int fast paths.

```python
a = {"title": "Q3 outage report", "severity": "high", "tags": ["grid", "north"]}
b = {"tags": ["grid", "north"], "severity": "high", "title": "Q3 outage report"}
tors.content_hash(a) == tors.content_hash(b)
# True: equal content, any key order, one dedup key
tors.content_hash(a)
# '558be2127fa557b06ffd3dd0735697e14022546c969c6c37b01cf6278a178cf2'

request = {"model": "guss-9", "messages": [{"role": "user", "text": "Summarize the Q3 report."}]}
tors.content_hash(request)
# 'b0df18f8e089f15fb56fa51c241151213e67b82e7b656de29b1bafedb3785464'
```

**Async**: `await tors.aio.content_hash(...)` for either spec (see
[Async use](async.md)). The GIL-held walk is only part of the wall; the
canonical-form emission and the SHA-256 run detached, and on a large
object tree that detached tail is exactly the work an async caller wants
off the event loop: the 12 MiB heartbeat measurements in
`tests/test_gil_release.py` are why the pair is wrapped. A small dict
hashes in microseconds, call the sync spelling directly there.

## `tors.canonical_json_jcs`

```python
def canonical_json_jcs(obj: JSONValue) -> str: ...
```

The RFC 8785 (JSON Canonicalization Scheme) canonical JSON text of
`obj`: the exact byte string a signing or content-addressing peer
reproduces in every JCS implementation, in any language. Where
`content_hash`'s default spec pins Python's own `json.dumps` wire format
(above), this function pins the cross-language one: the same compact
separators and sorted keys, but raw UTF-8 strings, ECMA-262 number
spellings, and UTF-16 code-unit key order.

**Strings: raw UTF-8, the JSON-forced escapes only.** Text is emitted as
its UTF-8 bytes with no `ensure_ascii`, no Unicode normalization (neither
NFC nor NFKC), and no escaping of `/`, `U+007F`, or any non-ASCII
codepoint. The escapes are exactly `\"`, `\\`, `\b`, `\t`, `\n`, `\f`,
`\r`, and the remaining C0 controls as lowercase `\u00xx`. Valid Unicode
noncharacters (`U+FDD0`-`U+FDEF`, `U+nFFFE`, `U+nFFFF`) pass through
verbatim: RFC 8785 normalizes nothing away, and a JCS peer in another
language emits them the same way, so accepting them is what keeps the
bytes interoperable, not an oversight. A `str` holding a lone surrogate
(value or key) raises `UnicodeEncodeError`: UTF-8 cannot spell it, so no
canonical form exists (the crate-wide str-borrow boundary).

**Numbers: ECMA-262 spellings.** Finite doubles are spelled the way
ECMAScript's `Number.prototype.toString` spells them (RFC 8785
§3.2.2.3's rule): `-0.0` is `"0"`, `0.1` is `"0.1"`, `1e20` is
`100000000000000000000`, `1e21` is `1e+21`, `1e-7` is `1e-7`. `NaN` and
infinity raise `ValueError`: they are not valid JSON and JCS defines no
literal for them. Python `int` values must sit inside the I-JSON safe
range `[-(2**53 - 1), 2**53 - 1]`; `±2**53` and beyond (and any integer
needing more than 64 bits) raises `ValueError`. Outside that range not
every integer has an exact double representation, so rejecting the whole
range prevents platform-dependent precision loss. `bool` is checked before
`int`, so `True` is `true`, never `1`.

**Objects: UTF-16 code-unit key order, `str` keys only, duplicates
refused.** Keys sort by their UTF-16 code units (the ECMAScript and JCS
order), which differs from codepoint order exactly at the astral plane:
`U+1F600` sorts BEFORE `U+E000`, because its UTF-16 spelling `D83D DE00`
is two code units that both sit below `E000`. Keys must be `str` (a
non-str key raises `TypeError` naming the type; there is no coercion
lane here, unlike the default `content_hash` spec), and a duplicate key
name raises `ValueError`. `list` and `tuple` serialize identically as
`[...]`.

**Bounds, subclasses, cycles: the shared walk.** The object walk shares
`content_hash`'s iterative, GIL-held resource envelope: `dict` subclasses are
read through their overridable `.items()` unconditionally (even when concrete
storage is empty, unlike `spec="python"`'s `json.dumps` short-circuit),
list/tuple subclasses through `__iter__`, active-ancestor cycle markers raise
`ValueError`, and the depth, visited-node, and per-container bounds are the
untrusted-input ceilings the `content_hash` section documents. Key sorting
and duplicate detection run during the detached emission on per-object frame
state, so a nested child object's key order never disturbs its parent's.

**GIL model.** The walk runs under the GIL; canonical-form emission
(including number spelling) and the owned tree's teardown run under one
`py.detach`, the same shape `content_hash` documents: a multi-MiB tree's
emission does not hold the GIL. A direct sync call still occupies the
caller's own turn, so use the async spelling below for an event loop.

```python
import hashlib

tors.canonical_json_jcs({"b": 2, "a": 1})
# '{"a":1,"b":2}': keys sorted, compact separators, no whitespace

tors.canonical_json_jcs({"z": 1, "é": 2, "😀": 3})
# '{"z":1,"é":2,"😀":3}': keys sorted by UTF-16 code unit
# (U+007A, U+00E9, U+D83D U+DE00)

tors.canonical_json_jcs({"？": 1, "😀": 2})
# '{"😀":2,"？":1}': U+1F600's first UTF-16 unit (D83D) sits below
# U+FF1F's single unit (FF1F), so the astral character sorts FIRST
# even though its codepoint (U+1F600) is the larger one; codepoint
# order would flip the pair

tors.canonical_json_jcs([-0.0, 0.1, 1e20, 1e21, 1e-7, 2**53 - 1])
# '[0,0.1,100000000000000000000,1e+21,1e-7,9007199254740991]': ECMA-262
# spellings, -0.0 collapsed to 0, 2**53 - 1 the integer ceiling

obj = {"name": "café", "qty": 3, "price": 1.25, "tags": ["a", "b"]}
tors.canonical_json_jcs(obj)
# '{"name":"café","price":1.25,"qty":3,"tags":["a","b"]}'
tors.content_hash(obj, spec="jcs") == hashlib.sha256(
    tors.canonical_json_jcs(obj).encode("utf-8")
).hexdigest()
# True
```

**Async**: `await tors.aio.canonical_json_jcs(...)` runs under
`asyncio.to_thread` (see [Async use](async.md)), the same wrap the
`content_hash` section above describes: the walk is the GIL-held part,
the detached emission is the tail worth hopping on a large tree, and a
tiny dict is a direct sync call.

## `tors.merkle_root`

```python
def merkle_root(chunks: list[bytes]) -> str: ...
```

A domain-separated SHA-256 Merkle root over `chunks`, as lowercase hex, one
GIL-released native pass wrapping the `rs_merkle` crate. Leaves hash as
`SHA-256(0x00 || chunk)`; internal (two-child) nodes hash as `SHA-256(0x01 ||
left || right)`: the RFC 6962 / Certificate Transparency convention.

**Why this is tors's own hasher, not the wrapped crate's built-in one.**
`rs_merkle`'s default `Sha256Algorithm` has NO domain separation: its
`hash()` is plain undifferentiated `SHA-256(data)`, and its default
`concat_and_hash` feeds `SHA-256(left || right)` through that same
function; verified directly against the crate's vendored source
(`hasher.rs`'s default `concat_and_hash`, `algorithms/sha256.rs`'s `hash`,
rs_merkle 1.5.0), not just its docs. With no domain byte anywhere, a leaf
hash and an internal-node hash live in the same output space: exactly the
ambiguity behind **CVE-2012-2459**, the Bitcoin Merkle-tree bug class where a
forged proof can present an internal node's hash as though it were some
leaf's digest. `merkle_root`/`merkle_diff` don't expose proof generation
yet, but the hash scheme is part of the root's output contract from v1
regardless: roots are meant to be computed once and compared/stored across
calls, and changing the scheme later would silently change every
previously-computed root. It needs to be correct now, not patched in when
proof generation is added.

An unpaired left node at any layer is **promoted** unchanged to the next
layer (rs_merkle's own default `concat_and_hash`, its `None => *left` arm),
never duplicated against itself. Duplication is Bitcoin's original
convention and the actual mechanism CVE-2012-2459 exploited: two
differently-shaped chunk lists (one a duplicate-padded version of a shorter
one) could otherwise produce the same root; promotion is the standard
mitigation and matches RFC 6962. A single chunk's root is just its own leaf
hash: no internal node is built for it.

Deterministic and order-sensitive: the same chunks in the same order always
produce the same root; reordering changes it (this is a Merkle tree, not an
order-insensitive digest/set hash). An empty `chunks` list raises
`ValueError("root of no chunks")`: no non-arbitrary root value exists for
it, and returning some fixed sentinel hash risks being mistaken for a real
chunk's digest by a caller comparing roots. A non-`list` argument or a
non-`bytes` list entry raises `TypeError`.

```python
tors.merkle_root([b"a", b"b", b"c"])
# "36642e73...e6c021ec1"  (hex-encoded SHA-256, RFC 6962-style domain-separated)
```

## `tors.merkle_diff`

```python
def merkle_diff(chunks_a: list[bytes], chunks_b: list[bytes]) -> list[int]: ...
```

Indices where `chunks_a[i] != chunks_b[i]`, one GIL-released native pass.
Comparison is over chunk digests, the same `0x00`-prefixed leaf hash
`merkle_root` uses at a fixed 32-byte cost per index, rather than raw chunk
contents. Every index at or beyond the shorter list's length is reported:
there is no counterpart chunk to compare against there, so a length
mismatch is, in full, "differs at every trailing index," not a partial
answer. Two empty lists diff to `[]`.

This does **not** walk a tree. With both chunk lists held
locally as random-access arrays, hashing each chunk once already answers
"does chunk `i` differ" in O(1) per index afterward: a flat scan over the
digest arrays does exactly the work a tree walk would, without needing one.
A Merkle tree's "skip identical subtrees without transferring them" payoff
matters when the comparison itself is expensive to perform per index (e.g.
over a network); not here, where the O(n) hashing pass already is the
entire cost. `merkle_root` still builds a real tree: that's its actual
job; `merkle_diff` just doesn't need one to answer this particular
question. Argument contract matches `merkle_root`'s: a non-`list` argument
or a non-`bytes` list entry raises `TypeError`.

```python
tors.merkle_diff([b"a", b"b", b"c"], [b"a", b"X", b"c"])
# [1]
tors.merkle_diff([b"a", b"b"], [b"a", b"b", b"c", b"d"])
# [2, 3]: every trailing index beyond the shorter list's length
```

## `tors.md5_hex` / `tors.sha1_hex` / `tors.sha256_hex` / `tors.sha512_hex` / `tors.hmac_sha256_hex` and the `_digest` twins (`tors.md5_digest` / `tors.sha1_digest` / `tors.sha256_digest` / `tors.sha512_digest` / `tors.hmac_sha256_digest`)

```python
def md5_hex(data: str | bytes) -> str: ...        # 32 lowercase hex chars
def sha1_hex(data: str | bytes) -> str: ...       # 40
def sha256_hex(data: str | bytes) -> str: ...     # 64
def sha512_hex(data: str | bytes) -> str: ...     # 128
def hmac_sha256_hex(key: str | bytes, data: str | bytes) -> str: ...  # 64

def md5_digest(data: str | bytes) -> bytes: ...   # 16 raw digest bytes
def sha1_digest(data: str | bytes) -> bytes: ...  # 20
def sha256_digest(data: str | bytes) -> bytes: ...  # 32
def sha512_digest(data: str | bytes) -> bytes: ...  # 64
def hmac_sha256_digest(key: str | bytes, data: str | bytes) -> bytes: ...  # 32
```

The one-shot hashing primitives a text pipeline keeps reaching for, each
algorithm in two output spellings over ONE digest computation: the
lowercase-hex `_hex` names and the raw-digest-bytes `_digest` names. The
hex spellings are the cache-key/ETag/request-ID shapes: webhook signature
verification and API auth (`hmac_sha256_hex`, the GitHub/Stripe/Slack
HMAC-SHA-256 convention), ETag and Content-MD5 checks against object
stores (`md5_hex`), quick content compares and legacy-interop digests
(`sha1_hex`), and dedup-cache keys / content addressing
(`sha256_hex`/`sha512_hex` — the same engine `finalize`'s hash tail and
`merkle_root`'s leaves use, without the normalize stage). The digest
spellings serve the call sites that want the bytes themselves: signature
schemes that base64-encode the digest, key-derivation chains that feed a
digest back in as a key, certificate/content thumbprints, advisory-lock
ints sliced off the front — see
[Raw digest bytes](#raw-digest-bytes-the-_digest-spellings). Every
algorithm is the maintained RustCrypto implementation (`md-5`, `sha1`,
`sha2`, `hmac`); nothing is hand-rolled, the same dependency policy as the
rest of the crate. Byte-identical to the stdlib spellings in both output
shapes —
`tors.sha256_hex(data) == hashlib.sha256(data).hexdigest()`,
`tors.sha256_digest(data) == hashlib.sha256(data).digest()`,
`tors.hmac_sha256_hex(key, data) == hmac.new(key, data,
hashlib.sha256).hexdigest()` — and internally one computation:
`tors.sha256_hex(data) == tors.sha256_digest(data).hex()`. All pinned by
exact differentials over hypothesis corpora plus the primary-source
known-answer vectors (RFC 1321, FIPS 180-4, RFC 4231's every
HMAC-SHA-256 case) in `tests/test_hash.py`.

**`md5_hex`/`md5_digest` and `sha1_hex`/`sha1_digest` are
checksum/legacy-interop primitives, never security primitives — either
spelling.** Both are broken and have been since the 2000s: practical md5
collisions date to 2004, sha1's first public collision to 2017 (Google's
SHAttered). Use them for Content-MD5, S3 ETags, cache-busting,
rsync-style quick compares — never for signatures, certificates, or
password handling. The security side of this surface is
`sha256`/`sha512`/`hmac_sha256`, either spelling. The HMAC key is held
in memory for the call and is not zeroized on return — the same posture
as the stdlib `hmac`/`hashlib` spelling, which likewise keeps key
material in ordinary memory.

**str input is its UTF-8 bytes, on purpose.** `hashlib` raises TypeError on
str and makes every caller spell `s.encode("utf-8")` first; tors takes the
str directly — `tors.sha256_hex(s) == hashlib.sha256(s.encode("utf-8"))
.hexdigest()` — because the str-in convention is crate-wide (`normalize`,
`finalize`, the segmentation family). A str holding lone surrogates
therefore raises `UnicodeEncodeError` at the argument boundary, the same
crate-wide contract. bytes input is exactly `bytes`: `bytearray` and
`memoryview` raise TypeError rather than being copied, the bytes-in
family's immutable-buffer doctrine (`b64_encode_bytes`,
tests/test_b64.py) — callers holding one wrap it first,
`tors.sha256_hex(bytes(buf))`, then hash. Any input length is legal, empty included (the
empty-input digests are pinned known-answer vectors); there are no
ValueError paths on this surface.

**Stateless one-shot only — streaming/incremental hashing is out of
scope by charter.** No hash object, no streaming update surface: every
spelling here hashes its whole input in one call, and tors is stateless
by charter ([Design and scope](design.md)), so a `hashlib`-style
constructor object is exactly the persistent-handle shape that charter
cuts (the two measured exceptions, `CompiledPatterns` and
`CompiledLemmaDict`, exist for per-call re-materialization costs a digest
object doesn't have: `hashlib.sha256()` construction is O(1)). A caller
hashing a stream hashes chunk digests and combines them (the
`merkle_root` shape, or a running HMAC chain over chunks); for incremental
feeding, `hashlib`'s object API is the right tool and is not duplicated.

**GIL model.** The argument borrow (zero-copy for ASCII/cached str, for
bytes always; on the two-argument HMAC spellings the one-time O(input)
UTF-8 materialization applies independently per str argument, so two
non-ASCII str inputs pay two materializations — the measured HMAC wall
cells use bytes key+data, equivalently the ASCII zero-copy lane) runs
under the GIL; the whole digest computation — update
and finalize, plus the O(digest-size) hex formatting on the `_hex`
spellings — runs under one `py.detach`. The GIL-held residue is the
marshalling of one short hex string (the `_hex` names) or one fixed-size
`PyBytes` of 16/20/32/64 bytes (the `_digest` names — the
`b64_decode` bytes-return class). The honest
comparison with `hashlib`, measured (Apple Silicon, min-of-3):
CPython's `hashlib` releases the GIL for digest updates of 2048+ bytes
(the `_hashopenssl` threshold), so at multi-MiB sizes the stdlib is
loop-friendly too and tors's GIL release is uniformity, not a latency
win; below the threshold `hashlib` holds the GIL but a sub-2048-byte
digest is microseconds, immaterial either way. On raw throughput the
OpenSSL engines (hardware SHA extensions) win or tie at engine-dominated
  sizes — sha256 12 MiB ~4-5ms (tors) vs ~4ms (hashlib), ratio ~1.1-1.2x
  (absolute figures move with box and load; the band is the statement),
  sha1 ~1.06-1.11, md5 and sha512 dead heats — recorded, not hidden. The wall
  wins tors can assert are the sizes this surface exists for, where
  per-call overhead dominates the engine: hashing a short ASCII str at 0.40-0.54
  of `hashlib.sha256(s.encode("utf-8")).hexdigest()` (the encode is a real
  cost the stdlib makes you pay; non-ASCII str pays a one-time O(input)
  UTF-8 materialization, so the win narrows there), and HMAC at request-signature sizes at
  ~0.31 of even the stdlib's fastest one-shot spelling
  (`hmac.digest(key, data, "sha256").hex()`). Full tables:
  [Performance](performance.md).

  **No `deadline_ms`.** Every deadline-bearing primitive in this crate
  protects against an adversarial-input superlinear blowup. This surface
  has no such shape: hashing cost is linear in the input length, with no
  superlinear structure for an adversary to feed — a caller already
  controls the one lever that bounds the cost (how many bytes they pass).

**No `tors.aio` twin.** The hashing family is absent from
`tors.aio._WRAPPED` on the module's own size discipline: a one-shot
digest over the inputs this surface exists for (cache keys, request
signatures, webhook bodies) is a microsecond-scale call, and the
`asyncio.to_thread` hop costs tens of microseconds, more than the call
itself (see [Async use](async.md)). A coroutine that does hash a
multi-MiB payload wraps manually, `await asyncio.to_thread(tors.sha256_digest, blob)`;
the GIL is released for the digest either way, so the wrap buys the loop
its wall clock back and nothing else.

### Raw digest bytes: the `_digest` spellings

The five `_digest` names return the digest as raw `bytes` — the same
engines, the same single detach, the same contracts as their `_hex`
twins (str input is its UTF-8 bytes; exactly-`bytes` in, so
`bytearray`/`memoryview` raise TypeError — wrap first, `bytes(buf)`;
a lone surrogate raises
UnicodeEncodeError at the borrow; any key length legal, empty included;
the key borrowed and validated before the data) —
without the hex tail. One digest computation per call, two output
spellings to choose from; `tors.md5_digest(x)` is exactly
`bytes.fromhex(tors.md5_hex(x))`.

The raw bytes are what a second consumer layer wants, the shapes a
hex string forces to decode first:

- **Base64 webhook signatures.** The webhook schemes that sign with
  HMAC and *base64*-encode the digest (not hex) need
  `hmac_sha256_digest`: `urlsafe_b64encode` over the raw 32 bytes is
  the signature, verified with `hmac.compare_digest` (below).
- **Key derivation chains.** A labelled subkey is a digest fed back in
  as an HMAC key — `hmac_sha256_digest(hmac_sha256_digest(root,
  label), data)` — the HKDF-style extract/expand shape; a hex string
  would have to be decoded before every link.
- **Content/certificate thumbprints and digest-sliced ints.** A
  stable identifier for an arbitrary name — an advisory-lock int
  (`int.from_bytes(sha256_digest(name)[:8], "big")`) or a thumbprint
  key — is a slice or re-encoding of the raw bytes.

`md5_digest` and `sha1_digest` carry their twins' warning verbatim:
checksum/legacy-interop only, never security. And the streaming
boundary above is the whole family's: the `_digest` spellings are
one-shot too — there is no incremental feeding surface on either
spelling, by charter.

A base64-signature webhook verification, the `hmac_sha256_digest`
shape (the secret is the bytes after the `whsec_` prefix; the signed
content is `"{msg_id}.{timestamp}.{payload}"`; the verify compare is
`hmac.compare_digest`, never `==`):

```python
import base64
import hmac as hmac_module
import tors

secret = base64.b64decode("whsec_3f9d2a8c".partition("_")[2])
signed_content = (
    "msg_5fXn0.1731634200."
    '{"event":"invoice.paid","id":"evt_88213","amount":4200}'
).encode("utf-8")

signature = base64.urlsafe_b64encode(tors.hmac_sha256_digest(secret, signed_content))
# b'q8IyxOXFC_mgdZj-GSqtTl2vj3eTIgMM0HQQ-FfRQVw='

hmac_module.compare_digest(
    signature,
    base64.urlsafe_b64encode(tors.hmac_sha256_digest(secret, signed_content)),
)
# True
```

A digest-sliced advisory-lock int (the stable-identifier shape: a
64-bit int for an arbitrary resource name):

```python
import tors

lock_id = int.from_bytes(tors.sha256_digest("tenant:42:resource:7")[:8], "big")
# 15284293306093710542
```

A labelled derivation chain (the extract-then-expand shape: the label
derives an intermediate key, the data expands it — both links consume
the raw digest bytes):

```python
import tors

root = b"root-key-material"
subkey = tors.hmac_sha256_digest(
    tors.hmac_sha256_digest(root, "tors/db-session-key"), "user:42"
)
subkey.hex()  # the 32 raw bytes, hex for inspection
# "cc3ccddeaa0718afe52e67b9011b49dfe29ae01571495a75e17eea1f59f6e7b6"
```

A webhook-verification shape with the hex spelling, for the schemes that
compare hex signatures (the `str` key and payload spell exactly how
they arrive off the wire; `hmac.compare_digest` stays the right compare):

```python
import hmac as hmac_module
import tors

secret = "whsec_3f9d2a8c"
payload = '{"event":"invoice.paid","id":"evt_88213","amount":4200}'

expected = tors.hmac_sha256_hex(secret, payload)
# "43ec3b86ee42fdcf9640ded30e94104b4a11b9fd43f1624b30471f7b13e76a12"

hmac_module.compare_digest(expected, tors.hmac_sha256_hex(secret, payload))
# True
```

An S3/HTTP ETag check (the md5 checksum use; the value is the normalized
body's digest, matching what the store computed):

```python
import tors

body = tors.normalize("line one  \n\n\n\nline two\r\n")
# "line one\n\nline two"

tors.md5_hex(body)
# "487f5cc2c45cc57e638d9fce8c33d95c"

tors.md5_hex(body) == "487f5cc2c45cc57e638d9fce8c33d95c"  # the declared ETag
# True
```

`==` is the correct compare here: an ETag is a non-secret checksum, so
a timing side channel has nothing to leak. Secret comparisons (HMAC
signatures, tokens) must use `hmac.compare_digest` as in the webhook
cells above — never `==`.

### The `_digest` twins: the bytes-side pins

The five raw-digest names return a fresh, immutable `bytes` object of
exactly one length each: `md5_digest` 16 bytes, `sha1_digest` 20,
`sha256_digest` 32, `sha512_digest` 64, `hmac_sha256_digest` 32. The
object is built per call (`PyBytes::new`), never cached or interned, so
handing the digest to a second consumer layer cannot alias tors's
internals. Three parity identities hold for every input and are pinned
differentially in `tests/test_hash.py` (`TestDifferentialParity`,
hypothesis corpora plus RFC 1321 / FIPS 180-4 / RFC 4231 known-answer
vectors through both spellings):

- `tors.md5_digest(x) == hashlib.md5(x).digest()` and likewise for
  sha1/sha256/sha512 (cross-implementation agreement: RustCrypto vs
  OpenSSL);
- `tors.hmac_sha256_digest(k, x) == hmac.new(k, x,
  hashlib.sha256).digest()`, any key length, empty included (an empty
  key IS the zero-padded 64-byte key, RFC 2104's padding rule);
- `tors.<alg>_hex(x) == tors.<alg>_digest(x).hex()`: one digest
  computation per call, the hex path consumes the digest path.

The argument contract is the `_hex` twins' byte for byte, and the error
messages name the argument that failed:

```python
import hashlib
import tors

digest = tors.sha512_digest("payload")            # str in: its UTF-8 bytes
len(digest)
# 64
digest == hashlib.sha512(b"payload").digest()     # cross-implementation parity
# True
tors.sha512_hex("payload") == digest.hex()        # one computation, two spellings
# True
```

```python
import tors

tors.sha256_digest(bytearray(b"payload"))
# TypeError: data must be str or bytes, not <class 'bytearray'>
```

A `bytes` SUBCLASS is accepted (pyo3's `PyBytes` borrow covers
subclasses); `bytearray`, `memoryview`, and everything else that is not
exactly `str` or `bytes` raise `TypeError` with that message shape,
because the GIL-released digest reads an immutable buffer. On the HMAC
spellings the key is borrowed and validated before the data, so when
both arguments are bad the KEY's error is the one that fires:

```python
import hashlib
import hmac as hmac_module
import tors

tors.hmac_sha256_digest(None, bytearray(b"data"))
# TypeError: key must be str or bytes, not <class 'NoneType'>

tors.hmac_sha256_digest(b"", b"payload") == hmac_module.new(b"", b"payload", hashlib.sha256).digest()
# True
tors.hmac_sha256_digest(b"", b"payload") == tors.hmac_sha256_digest(b"\x00" * 64, b"payload")
# True
```

The empty input is a pinned known answer in every algorithm, the digest
of the empty string (FIPS 180-4 / RFC 1321's vectors themselves):

```python
import tors

tors.sha256_digest(b"").hex()
# 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
tors.md5_digest(b"").hex()
# 'd41d8cd98f00b204e9800998ecf8427e'
```

## `tors.uuid7_timestamp_ms` / `tors.uuid_version` / `tors.uuid_parse`

```python
def uuid7_timestamp_ms(value: bytes | str) -> int: ...
def uuid_version(value: bytes | str) -> int: ...
def uuid_parse(value: str) -> bytes: ...
```

The UUIDv7 field operations: the hex-grammar work (the structural parse
and the canonical encode) delegated to the Rust `uuid` crate — the uuid-rs
org's, Apache-2.0 OR MIT, no default features, zero transitive
dependencies — with tors's own thin strictness layer on top (generating
IDs is not this surface's job — every producer from `uuid.uuid7()` to
`uuid_utils` already does that — reading the standard time-ordered ID's
fields back out is). A store keyed by UUIDv7 IDs ends up reimplementing
these three operations at every site that paginates by recency or buckets
by time: the 48-bit unix-millisecond timestamp (keyset cursors and
time-bucketed queries against an ID column), the version nibble that says
whether that timestamp means anything, and a strict text-to-bytes parse at
the ID-validation boundary. 16 bytes in, integer out — trivial, which is
exactly why it keeps getting reimplemented slightly wrong.

`uuid7_timestamp_ms` returns the leading six bytes as a big-endian
unix-millisecond timestamp (RFC 9562 section 5.7's `unix_ts_ms` field):
`datetime.datetime.fromtimestamp(ms / 1000, UTC)` is the ID's creation
instant. It raises `ValueError` naming the version actually found when the
version nibble is not 7 — the field is only defined for v7, and the nil
UUID's all-zero field must not silently answer `0`.

`uuid_version` returns the version nibble (byte 6's high half), `0`-`15`, for
any UUID of any variant: the field itself, not an RFC-4122-ness check. The
variant is a different field (byte 8's top two bits) and out of scope; the
stdlib `uuid.UUID.version` property refuses to answer off the RFC 4122
variant, where this answers the nibble question unconditionally.

`uuid_parse` is canonical text to the 16 raw bytes, strict, the
validation-primitive direction. **The stdlib `uuid.UUID` accepts strictly
more than this, deliberately not matched here**: it parses braced text
(`{...}`), the URN prefix (`urn:uuid:...`), hyphen-less hex, and uppercase,
while `uuid_parse` accepts exactly one grammar — 36 ASCII characters
(36 bytes), hyphens at positions 8/13/18/23 (the 8-4-4-4-12 groups),
lowercase hexadecimal elsewhere — raising `ValueError` naming the problem,
the position
(0-based), and the accepted form otherwise. A caller using this as a gate
wants one grammar, the canonical one every producer emits, not the
stdlib's permissive union; that closed-set strictness is the same contract
`b64_decode`'s `validate=True` default and the `errors=`/`boundary=`
parameters already establish. The divergences are pinned, not accidental:
`tests/test_uuid.py` proves the stdlib accepts each loose form in the same
test that pins tors rejecting it. The parse mechanics behind the contract:
`Uuid::parse_str` (the crate's) owns structure and the text-to-bytes
transcode, and tors's strictness layer is one comparison — accepted text
must be byte-equal to its parsed value's re-encoded canonical form, which
is what rejects the crate's (and the stdlib's) loose spellings at exactly
the canonical grammar. The strict contract is not the crate's default,
which is precisely why the layer is tors's own.

The int-out pair takes exactly `bytes` (16 bytes, `ValueError` naming the
count otherwise; `bytearray`/`memoryview` are `TypeError`, the bytes-in
surface's borrows-the-argument-copies-the-16-bytes contract: the bytes
spelling borrows the argument, copies the 16 bytes out) or canonical `str`
(same strict grammar, same errors); `uuid_parse` takes exactly `str`. A
`str` holding lone surrogates fails the borrow itself
(`UnicodeEncodeError`) before any grammar check runs.

```python
import datetime
import uuid

# any v7 works; this one is fixed so the outputs below are literals
u = uuid.UUID("01977420-dc00-7abc-9def-98765432100f")
tors.uuid_version(u.bytes)  # 7
tors.uuid7_timestamp_ms(u.bytes)  # 1750000000000
tors.uuid7_timestamp_ms(str(u))  # 1750000000000: canonical text accepted too
datetime.datetime.fromtimestamp(1750000000000 / 1000, datetime.timezone.utc)
# datetime.datetime(2025, 6, 15, 15, 6, 40, tzinfo=datetime.timezone.utc)
tors.uuid_parse(str(u)) == u.bytes  # True
tors.uuid_parse(str(u).upper())
# ValueError: UUID text must be lowercase hex: found uppercase 'D' at
# position 9 (the stdlib uuid module accepts uppercase; tors's canonical
# form deliberately does not)
```

GIL model: the bytes spelling borrows the argument, copies the 16 bytes,
and the bit extraction (field read) runs detached under `py.detach`; the
str spelling validates and
transcodes under the GIL (the whole input is 36 bytes, smaller than the
call's own marshalling residue — a detached parse would be overhead for
its own sake) with the extraction detached after it, keeping the crate's
GIL-free-core contract uniform across the trio. `uuid_parse` is that
contract's honest exception: its whole work *is* the 36-byte parse (there
is no int-out tail to detach) and it runs GIL-held by design, ~70ns a call
(re-measured after the `uuid`-crate adoption; the crate's const-fn parser
is faster than the hand-rolled scan it replaced).
Every per-call GIL-held residue on this surface is sub-microsecond; the
heartbeat cell in `tests/test_gil_release.py` pins the batch-loop band.

## `tors.simhash64`

```python
def simhash64(text: str) -> int: ...
```

A 64-bit SimHash fingerprint of `text`, one GIL-released native pass: the
fuzzy near-duplicate gate that sits alongside `tors.finalize`'s exact
SHA-256 gate. Charikar's weighted-bit-voting construction (the near-web-scale
near-duplicate-detection shape Manku, Jain, and Das Sarma built at Google,
WWW 2007): `text` is tokenized into words via the same UAX #29 word
segmentation `tors.word_bounds` drives (`split_word_bounds`, its sibling
spelling over the same tables), skipping any segment that is entirely
whitespace; each token's UTF-8 bytes are hashed with a deterministic
FNV-1a-64; then, for each of the 64 bit positions, every token votes +1 if
its hash has that bit set and −1 if it does not, and the output bit is 1
wherever the vote sums positive (ties, including the zero-token case,
resolve to 0).

**Why FNV-1a and not `std`'s `DefaultHasher`.** A dedupe fingerprint must be
stable across processes and machines: `DefaultHasher` is seeded per process
(`RandomState`), so a fingerprint it produced would silently change between
runs, breaking any cross-run/cross-machine dedupe built on it. FNV-1a is deterministic forever and adequate for a
voting hash: it only needs to
spread tokens reasonably uniformly across the 64 bit positions, not resist
adversarial collisions; a collision between two distinct tokens merely
blurs one vote among 64 counters.

**What this answers that `finalize` cannot.** `finalize`'s SHA-256 tail and
`merkle_root` answer "is this text byte-identical": a single changed comma
already fails that gate. `simhash64` answers "is this text nearly the
same": Hamming distance `(a ^ b).bit_count()` (a one-liner at the call
site, which is why this returns the raw `int` rather than shipping a
redundant distance function) grows slowly with edit distance, so
near-duplicates cluster within a handful of differing bits while unrelated
texts sit far apart. The realistic pipeline runs both gates off one store:
exact dupes at Hamming distance 0 via `finalize`'s hash, near-dupes at
small Hamming distance via `simhash64`, everything else far apart.

**Bag of words: order does not matter.** The vote is over the multiset of
tokens, not their sequence: `tors.simhash64("the quick brown fox")` and
`tors.simhash64("fox brown quick the")` fingerprint identically. A repeated
token votes once per occurrence, so frequency is still part of the bag:
appending one more `"the"` to a sentence that already has several is a
different multiset and (usually) a different fingerprint.

**Tokenization is UAX #29, not a whitespace split**: the same segmentation
`word_bounds` uses, not an ad-hoc `str.split()`. This matters for
scriptio-continua text (CJK, Thai, and similar scripts with no spaces
between words): the segmenter still finds word boundaries inside a
space-free run rather than treating it as one giant token. A whitespace-only
`text` has no word tokens (the WSegSpace rule joins a whitespace run into
one segment, which the tokenizer then skips as not-a-word) and fingerprints
to `0`, same as empty text.

**Limitations: read before deploying a threshold.** SimHash is
**not cryptographic and not collision-resistant**: FNV-1a is a fast,
uniformly-spreading voting hash, not a security primitive, and two
unrelated documents can coincidentally land close together, especially on
short text. There is **no universal near-duplicate cutoff**: the distance
a "same document, small edit" pair sits at scales with document length
(short texts have thin per-bit vote margins, on the order of the square
root of the token count, so the same edit flips more bits), and the
unrelated floor depends on vocabulary overlap. The measured anchors
(pinned in `src/simhash_impl.rs`'s test suite and mirrored in
`tests/test_simhash.py`): over a 95-word document, every single-word
swap/drop/insert moves the fingerprint at most 4 bits; over 8-12-word
sentences, the identical class of edit moves up to 14 bits; unrelated
sentence pairs measured as close as 23 bits apart in the same battery.
Calibrate any "probable near-duplicate" threshold per deployment against
known near-dup and known-far pairs: do not import a textbook rule of
thumb unchanged.

Deterministic across processes, machines, and platforms within one tors
build (FNV-1a has no per-process seed); the tokenizer reads the crate's UAX #29
segmentation tables plus `std`'s `White_Space` table, whose Unicode version
is the `rustc`'s, so re-baseline a persisted fingerprint on every tors
upgrade or rebuild. `O(n)` in the length of `text` with `O(1)` extra memory
beyond the 64 vote counters: no intermediate token list is materialized.

```python
tors.simhash64("the quick brown fox jumps over the lazy dog")
# 14607312263354641902
tors.simhash64("the quick brown fox jumps over the lazy dog!")  # one edit
# 14601682762745638348: Hamming distance 6, not ~32 (unrelated-text scale)
tors.simhash64("")
# 0
```

## `tors.simhash128`

```python
def simhash128(text: str) -> int: ...
```

The 128-bit spelling of `tors.simhash64`: identical tokenization, identical
vote (each token's FNV-1a hash votes ±1 per bit, positive sum sets the bit),
run at 128 bits instead of 64: twice the bit positions, not a
64-bit fingerprint zero-extended into a wider int (the FNV-1a offset basis
and prime are the real 128-bit constants, and every one of the 128 bits gets
its own independent vote). Use it for corpora where a 64-bit fingerprint's
near-duplicate band and unrelated floor sit too close together to separate
reliably.

Measured by the same battery as `simhash64` and pinned in
`src/simhash_impl.rs`'s test suite: the unrelated floor widens from 23 bits
at 64 bits to 40 at 128, while the near-duplicate bands grow only
sublinearly (95-word document scale: 3 bits worst case versus the 64-bit
4; 8-12-word sentence scale: 20 versus 14). The wider width buys more
separation between the near-duplicate band and the unrelated floor, which is
what a corpus whose 64-bit bands overlap needs. The same calibration caveat
applies: there is no universal cutoff, and thresholds must be measured
against known near-dup and known-far pairs for the corpus at hand.

Same contract otherwise: deterministic across processes, machines, and
platforms within one tors build (FNV-1a has no per-process seed; the same
segmentation/`White_Space` table boundary and re-baseline rule as
`simhash64`), order-independent (a bag-of-words vote), empty or
whitespace-only text fingerprints to `0`, and `(a ^ b).bit_count()` at the
call site gives the Hamming distance.

```python
tors.simhash128("the quick brown fox jumps over the lazy dog")
# 317101931942163558849153286541522090150
tors.simhash128("")
# 0
```

## `tors.minhash_signature`

```python
def minhash_signature(
    text: str,
    *,
    num_perm: int = 128,
    shingle_size: int = 3,
    seed: int = 0,
    method: str = "xxh",
    bits: int | None = None,
) -> list[int]: ...
```

The MinHash signature of `text`, one GIL-released native pass: the
recall-side near-duplicate complement to the SimHash family. `simhash64`/
`simhash128` are the precision side — one compact fingerprint, cheap to
store and compare, but a weak recall instrument at corpus scale (two
paraphrased documents sit far apart in Hamming space however related
their vocabulary). MinHash is the recall side: `num_perm` min-hashes per
document, and the fraction of positions on which two signatures agree
estimates the Jaccard similarity of the two documents' shingle sets — the
quantity a corpus-scale ingestion pipeline (100k+ documents) bands into an
LSH table and recalls candidate pairs on (Broder's MinHash, the primitive
behind near-duplicate detection at web scale).

**The estimator contract.** For shingle sets `A` and `B`, each position
`i` of the two signatures agrees exactly when the shingle achieving the
minimum of `h_i` over `A ∪ B` lies in `A ∩ B`, which happens with
probability `J(A, B) = |A ∩ B| / |A ∪ B|`. So
`E[agreement] = J` and the standard error over `k = num_perm` positions is
`sqrt(J(1 - J) / k)` — `O(1/sqrt(k))`, about 0.044 at the default
`num_perm = 128` at the worst case `J = 0.5`, halving with every 4x in
`num_perm`. The comparison is one expression at the call site:

```python
sum(x == y for x, y in zip(sig_a, sig_b)) / len(sig_a)
```

or, byte-identically, `tors.minhash_jaccard(sig_a, sig_b)` (below), which
also carries the b-bit correction when the signatures were compressed with
`bits=`.

**The two engines (`method=`).** The `method` parameter picks the sweep
that produces the rows, both riding the same shingle set, the same
determinism contract, and the same empty-set sentinel:

- `"xxh"` (the default): the classic k-independent-permutations min-sweep
  described in this section, byte-identical to every signature produced
  before the parameter existed.
- `"superminhash"`: Ertl's SuperMinHash (arXiv 1706.05698), the in-place
  incremental sampling scheme: each element's XXH64 seeds its own
  SplitMix64 stream, and the algorithm maintains one in-place permutation
  with a histogram early exit, drawing amortized O(1) instead of k random
  values per element. The estimator stays the agreement fraction, still
  unbiased, with the paper's strictly smaller variance for small sets: the
  alpha(m, u) factor is about 1/2 while the union cardinality u is under
  the signature size m, so at u = 100 the SuperMinHash RMSE measures
  ~0.7x the classic engine's at the same k, converging to parity as
  u >> m (measured over the pinned RMSE grid in `tests/test_minhash.py`).

The two engines' signatures are NOT cross-compatible: the agreement
fraction of a mixed pair estimates nothing, and the SuperMinHash
permutation structure depends on m (no prefix property: k=8 is not
k=128's first 8 rows). Rows are opaque ints, so no cheap runtime check
can catch a mix; mixing signatures across methods, `num_perm` values, or
seeds is a caller error, and the banding consumer inherits the same rule
(an LSH table must hold signatures from ONE engine at ONE parameter set).
`method="superminhash"` combined with `bits=` raises `ValueError`: the
b-bit estimator's math needs uniform integer rows, and the SuperMinHash
rows are f64 bit patterns of real values in [0, m), not uniform
integers.

**b-bit compression (`bits=`).** An int in [1, 63] keeps the LOWEST
`bits` bits of every row (Li and König, "b-Bit Minwise Hashing", WWW
2010): `num_perm` full rows compress to a `b·num_perm`-bit fingerprint.
The default `None` is the full u64 rows, byte-identical to the unmasked
output. The masked rows' agreement probability is
`J + (1 - J)·2^-b` (distinct min-hashes collide on their low b bits with
probability 2^-b), so the unbiased estimate is the corrected fraction
`(p_hat - 2^-b) / (1 - 2^-b)`, which `minhash_jaccard(..., bits=b)`
computes. The accuracy contract: the variance is at most ~3x the full rows' once
`b >= log2(1/J)` (below that, the chance term dominates the information
the rows carry; measured: at J = 0.5 the RMSE ladder sits at 0.070 for
b=1, 0.048 for b=4, 0.041 for b=8, against 0.043 for full rows at k=128).
For banding, the per-band collision probability changes accordingly:
`(J + (1-J)·2^-b)^r` per band of r rows instead of `J^r` -- the
`lsh_probability` S-curve applies with the effective per-row agreement
`J + (1-J)·2^-b` substituted for s, and the false-positive floor lifts to
`(2^-b)^r` per band, negligible at b=8 and above.

**Tokenization and shingling.** Tokens are the same tokenizer
`tf_idf`/`bm25_rank` ride: UAX #29 word segments (`word_bounds`' own
segmentation), segments made entirely of whitespace skipped, each
lowercased with Unicode-correct case folding — so `"Hello, WORLD!"` and
`"hello, world!"` signature identically, and whitespace shape (tabs,
newlines, runs) is invisible. A shingle is `shingle_size` consecutive
tokens hashed under an injective length-prefixed framing: the window's
token count as one little-endian u64, then per token its UTF-8 byte
length as one little-endian u64 followed by the bytes themselves, the
whole frame fed to XXH64 (seed 0). Length-prefix codes are uniquely
decodable, so the framing is injective by construction — deliberately,
because "no UAX #29 token can contain U+001F" is false: U+001F is not
whitespace, so the segmenter keeps it (`tors.word_bounds("a\x1fb")` is
the three tokens `["a", "\x1f", "b"]`), and UAX #29 WB4 (ignore
Extend/Format/ZWJ) then glues a following combining mark, ZWJ, or SOFT
HYPHEN onto it (`tors.word_bounds("\x1f\u0301")` is the single token
`["\x1f\u0301"]`). A `token + U+001F + token` join would rest on the
narrower (and segmentation-table-sensitive) claim that U+001F never
mixes into a longer segment; the framing rests on nothing the segmenter
can take away. Both directions are pinned in `tests/test_minhash.py`:
the `\x1f`-adjacent mark corpus (every combining mark in U+0300–U+036F,
plus ZWJ and SOFT HYPHEN, attaches) and the framing's injectivity over a
separator-bearing window domain. Word shingles,
not character shingles: natural-text near-duplicates preserve word
sequence far more often than exact character spans — a reflowed paragraph
or a swapped word shifts character k-grams wholesale while word k-grams
survive, which is what recall at corpus scale needs.

**The pinned arithmetic (the determinism contract).** Every element is
fixed, documented arithmetic, platform-independent, so the same text at
the same parameters produces the identical signature across processes,
machines, and platforms within one tors build — the same stability
requirement the simhash family states for its FNV-1a. What the arithmetic
is per engine: `"xxh"` runs integer ops only, with no floats and no
per-process state; `"superminhash"` runs exact basic IEEE-754 `f64`
operations — the uniform draw `uniform_open_from_draw` with its single
tie snap, `+`, `<`, `floor`, and `f64::to_bits`, with no per-process
state and no platform C math library `ln`/`exp` calls (the caveat that
applies to `tors.weighted_minhash_signature`, not here). The
boundary that claim stops at: the signature is a function of three sets of
Unicode tables as well as of the frozen arithmetic, each read through the
tokenizer — the crate's UAX #29 segmentation tables
(`unicode-segmentation`, pinned in `Cargo.lock`), the Rust toolchain
`std`'s `White_Space` table (the whitespace-only segments the tokenizer
drops, `char::is_whitespace`), and `std`'s case-folding tables. The two
`std` sets carry the Unicode version of the `rustc` that built the
release, which advances on its own schedule and is independent of the
crate pins, so bumping `unicode-segmentation` and upgrading the toolchain
are independent ways to move the boundary: either can assign, reclassify,
or drop a codepoint from a table the previous version had, and every
affected document re-fingerprints. This surface's advertised use is
persisted signatures and LSH tables at corpus scale, where re-fingerprinting
invalidates the table, so re-baseline persisted signatures and LSH tables
on every tors upgrade or rebuild — the `rustc` UCD inside a wheel is not
inspectable from the outside, so a rebuild alone can move the tables
(within one build nothing varies — the arithmetic and XXH64 are frozen):

For `"xxh"` (the default):

- each shingle is hashed with XXH64, seed 0: the frozen-spec algorithm
  (final since xxHash 0.7.0 — the digest for a given seed and byte stream
  is part of the spec, not an implementation detail), via `twox-hash`;
- `signature[i] = min` over shingles of `(a_i * x + b_i) mod p`, with
  `p = 2^61 - 1` (the Mersenne prime, the standard MinHash field) and the
  `(a_i, b_i)` pairs derived from `seed` by a SplitMix64 stream — `a_i`
  in `[1, p-1]` (a zero multiplier would collapse the permutation to a
  constant), `b_i` in `[0, p-1)`, two draws per permutation in
  permutation order (so a smaller `num_perm` yields a prefix of a larger
  signature at the same seed — an `"xxh"`-only property; the
  `"superminhash"` rows described under **The two engines (`method=`).**
  above have no prefix property). `rand` is deliberately not involved: it is
  not in tors's dependency tree and its stream internals are not a
  semver-stable contract, while the ~8-line SplitMix64 derivation is
  golden-pinned on both the Rust and Python sides
  (`tests/test_minhash.py`).

This is fixture-grade determinism, not cryptography: nothing here resists
an adversary crafting collisions, and nothing needs to.

**The empty-shingle-set convention.** Empty text, whitespace-only text,
or fewer tokens than `shingle_size` yields `num_perm` copies of the u64
MAX sentinel (`2**64 - 1`): deterministic, seed-invariant, and unable to
collide with any real minimum. Why per engine: `"xxh"`'s affine outputs
live in `[0, 2**61 - 1)`, a disjoint range; `"superminhash"`'s filled
rows are f64 bit patterns of real values in `[0, m)`, and no finite f64
has the all-ones bit pattern, so a filled row never equals the sentinel
either (a document with no shingles fills no rows and is the sentinel by
the convention itself). Two empty documents agree at every
position, an empty-vs-nonempty pair at none, and an all-sentinel
signature is a stable digest an LSH table can bucket empty documents
under.

**The LSH table is caller state.** tors stays stateless
([design.md](design.md)): this function computes one document's signature
and keeps nothing; the persistent banding table, the candidate store, and
the threshold calibration are the caller's. The one-shot pass over
signatures already in hand is `lsh_candidates` below: cut every signature
into `r`-row bands, hash each band to a bucket key, and recall every
bucket-sharing pair in one call — no table to insert into or query
against.

**Bounds.** `num_perm` must be in `[1, 1024]` and `shingle_size` at least
1; an in-range value outside those bounds raises `ValueError` naming the
bounds before any work runs, while an int outside the i64 range the
binding extracts (`num_perm=10**30`) raises pyo3's own `OverflowError`
at extraction instead — the `truncate_to_bounds`-identical pattern for
every i64-typed size argument. `method` must be `"xxh"` or
`"superminhash"` (`ValueError` naming the choices; a non-str is a
`TypeError`), `bits` an int in `[1, 63]` or `None` (`ValueError` naming
the range; `bool` and every other non-int a `TypeError`, an out-of-i64
int an `OverflowError`).
`seed` is any int, reduced mod `2**64` with two's-complement semantics
for negatives (`seed=-1` is `seed=2**64 - 1`). All three int parameters
are accepted through the `__index__` protocol (numpy integers and other
int-likes work; the slot is dispatched, never the instance's own
`__and__`, so masking cannot alter the value) — and `__index__` itself
is caller code: it runs exactly once, with its own side effects, and
its own failure propagates unchanged rather than masking as a parameter
error. `bool` is rejected explicitly in every position (`num_perm=True`
is a `TypeError`, not 1), including as an `__index__` result; anything
without `__index__` (str, float, None, bytes) and an `__index__`
returning a non-int are `TypeError`. A non-str
`text` raises `TypeError`; text bearing lone surrogates raises
`UnicodeEncodeError` (the crate-wide str-borrow contract). Cost is
`O(tokens × shingle_size)` hashing (every step re-hashes the whole live
window under the length-prefixed framing — widths 64/256 on 100 KiB cost
~9/~32 ms against ~2 ms at the default width on the dev box,
macOS/arm64, release) plus `O(distinct × num_perm)` in the min-sweep, the
dedup-first shape: each distinct shingle hash updates the minima once,
so a repeated-token document rides its handful of distinct shingles
rather than its thousands of occurrences. Resident memory is the live
`shingle_size`-deep token window — `O(min(tokens, shingle_size))` —
plus the distinct-hash set plus the `num_perm` coefficients: the token
list is streamed, never retained (~56 MB peak at 12 MB of prose). Past 1024 tokens of width the
short stream never materializes at all: a retention-free token count
decides "fewer tokens than the width" first, so a huge `shingle_size`
over a large text answers the sentinel at the tokenizer transient
(~13.5 MB at width 10⁹ peaks ~30 MB). There is no
`deadline_ms` on this call (unlike `diff_opcodes`): the sweep has no
superlinear shape, only the linear ones above, so the lever is the
caller's own input size — bound it before calling (truncate, chunk, or
`max_bytes`-gate the read) rather than after. One guard does exist: a
wide fillable shingle window (`shingle_size > 1024` with at least
`shingle_size` tokens) costs `(tokens − shingle_size + 1) × shingle_size`
token-hashes — work peaking near `shingle_size ≈ tokens/2`, not at the
huge widths the sentinel short-circuit already absorbs — and past the
sweep budget of 2^26 token-hashes (~0.4 s) the call raises `ValueError`
naming the bound, the same two-sided pattern as `num_perm`'s cap
(pinned in `tests/test_minhash.py`). The gate's own token count is
capped at `⌊budget/shingle_size⌋ + shingle_size` tokens (≤ ~66.5k for
every admissible width), so a huge stream is rejected in constant time
without a GIL-held walk of the whole input, and the error reports the
*minimum* provable spend past the cap ("at least N token-hashes"). Measured (dev box,
macOS/arm64, release): ~13.5 MB of repetitive prose at the default 128
permutations completes in ~0.25 s, while 1 MiB of distinct-rich text
(every token unique, the `minhash_signature_distinct` bench row and the
Python worst-case cell) costs ~104 ms at k=128 and ~226 ms at k=1024
(criterion medians, 10 samples) — the ~100M-affine-op worst case the
caller bound is calibrated on; the suite's 2.5 s regression ceiling is
~10x the repetitive nominal
(see `tests/test_minhash.py`), a tripwire, not a target. `await
tors.aio.minhash_signature(...)` runs the call under `asyncio.to_thread`
(see [Async use](async.md)).

```python
original = (
    "The quarterly oil sample interval for field outages was adjusted after the bushing "
    "torque specifications changed. Maintenance windows now close within fourteen days. "
)
edited = (
    "The monthly oil sample interval for field outages was adjusted after the insulator "
    "torque specifications changed. Maintenance windows now close within fourteen days. "
)
unrelated = "Pack my box with five dozen liquor jugs."

a = tors.minhash_signature(original)
b = tors.minhash_signature(edited)
u = tors.minhash_signature(unrelated)
a[:3]
# [151086443443351341, 59387643775660493, 132191052063639682]
sum(x == y for x, y in zip(a, b)) / len(a)
# 0.6015625: near-duplicates — the two-word swap leaves most 3-word
# shingles intact, so the estimated shingle-set Jaccard stays high
# (exact J here: 0.6429)
sum(x == y for x, y in zip(a, u)) / len(a)
# 0.0: an unrelated text agrees on no positions
tors.minhash_signature("")[:3]
# [18446744073709551615, 18446744073709551615, 18446744073709551615]:
# the empty-shingle-set sentinel
```

## `tors.minhash_jaccard`

```python
def minhash_jaccard(
    sig_a: Sequence[int], sig_b: Sequence[int], *, bits: int | None = None
) -> float: ...
```

The paired-row Jaccard estimator over two `minhash_signature`
signatures: `bits=None` counts rows equal at full width and returns the
agreement fraction (the one-expression estimator above, as a call);
`bits=b` is the b-bit estimator over b-bit-compressed rows (Li and
König, WWW 2010): masked rows agree with probability
`J + (1 - J)·2^-b`, so the returned estimate applies the chance
correction `(p_hat - 2^-b) / (1 - 2^-b)`, restoring unbiasedness. The
corrected estimate can land slightly NEGATIVE at true similarity zero (a
finite sample's chance term can exceed the observed agreement) -- that
is the unbiased estimator's honest shape, not a bug; threshold callers
should compare raw agreement fractions instead. The variance is at most ~3x the full rows' once `b >= log2(1/J)`.

Both signatures must be equal-length and non-empty, else `ValueError`
naming the lengths; row elements ride the strict int convention
`lsh_candidates` spells (negative: `ValueError`, past `2**64 - 1`:
`OverflowError`, non-int including `bool`: `TypeError`). The estimator
reads the rows it is given: signatures from different engines,
parameters, or seeds mixed in a call are a caller error nothing can
detect (the rows are opaque), so the engine-compatibility contract in
`minhash_signature`'s section is the guard.

```python
full_a = tors.minhash_signature(original)
full_b = tors.minhash_signature(edited)
full_u = tors.minhash_signature(unrelated)
tors.minhash_jaccard(full_a, full_b)
# 0.6015625: the agreement fraction, unbiased (true J 0.6429)
masked_a = tors.minhash_signature(original, bits=8)
masked_b = tors.minhash_signature(edited, bits=8)
len(masked_a)
# 128: still num_perm rows, each now one byte of payload
tors.minhash_jaccard(masked_a, masked_b, bits=8)
# 0.6: the corrected b-bit estimate (chance term removed; true J 0.6429)
tors.minhash_jaccard(full_a, full_u)
# 0.0
```

O(len(sig_a)) integer comparisons: no detach, no `aio` twin (the
`lsh_probability` stay-sync class -- the thread hop costs more than the
call).

## `tors.lsh_candidates`

```python
def lsh_candidates(
    signatures: list[list[int]], *, bands: int, rows: int
) -> CandidatePairs: ...
```

The MinHash LSH banding pass: the near-duplicate candidate generator that
turns a corpus of `minhash_signature` signatures into candidate pairs in
one stateless call. Broder, Glassman, Manasse, and Zweig, "Syntactic
Clustering of the Web" (WWW 1997) supply the shingling + resemblance
frame `minhash_signature` estimates; Leskovec, Rajaraman, and Ullman,
"Mining of Massive Datasets", ch. 3 the banding probability model.
Every signature is cut into `bands` bands of `rows` rows — every
signature's length MUST equal `bands * rows`, exactly what
`minhash_signature` returns at `num_perm=bands*rows` — each band's rows
hash to one 64-bit bucket key (XXH64, seed 0, over the length-prefixed
little-endian row frame, the crate's one hashing contract, a FIXED seed:
no rng handle, the same signatures band to the same buckets every call,
every process), and every pair of signatures sharing at least one bucket
comes back as a candidate:

```python
sigs = [tors.minhash_signature(t) for t in (original, edited, unrelated)]
tors.lsh_candidates(sigs, bands=32, rows=4)
# {'pairs': [(0, 1)]}: the near-duplicate pair is recalled, the
# unrelated pair sits below the false-positive floor
tors.lsh_candidates([], bands=32, rows=4)
# {'pairs': []}
```

Returns `{"pairs": [(i, j), ...]}` with `i < j`, deduplicated across
bands (a pair sharing several band buckets appears once) and in ascending
`(i, j)` order. The candidate relation is a function of the signatures'
CONTENT, not their positions: permuting the input permutes the same
relation, pinned in `tests/test_lsh.py`.

**The false-positive contract, stated plainly.** Dissimilar signatures
CAN become candidates, in exactly two ways, and both are by design:

- `rows` rows agreeing by chance is the S-curve itself —
  `lsh_probability` gives a pair its candidate probability at any
  similarity, so low-similarity pairs leak through wherever the curve is
  not flat at zero.
- Two DIFFERENT row frames colliding in the 64-bit band key is possible
  at ~k²/2^65 over k distinct keys — negligible, but nonzero, and
  deliberately NOT engineered away (a second hash pass or a 128-bit key
  buys nothing against a false-positive budget the chance-agreement
  channel already dominates).

LSH banding trades precision for recall everywhere it is used; the pair
list is a recall-biased filter to SCORE downstream (`shingle_jaccard`,
`dedup_near_dup`), never a verdict. Identical signatures are ALWAYS
candidates (every band collides deterministically) — the curve's
`s = 1` end, pinned exactly.

**Choosing `bands` and `rows`.** The shape sets the recall/precision
step: `lsh_probability` evaluates the S-curve for a candidate shape,
`lsh_threshold` gives its approximate step location. At
`bands=32, rows=4` (the example above) a pair at similarity 0.6 is
recalled with probability ~0.988 while 0.1 sits at ~0.003.

**Cost and memory (output-sensitive by construction).** One pass:
`O(n · num_perm)` band hashing (each band's key `O(rows)`, so linear in
the signature data itself) plus pair emission ONLY inside shared
buckets, which is `O(output)` by definition — nothing compares
signatures that share no bucket, so there is no `n²` anywhere except
through the output. Resident memory is one band's bucket table (freed
per band) plus the sorted pair accumulator's merge scratch, `O(n + pairs)`. The linear class is pinned
by growth-ratio cells in `tests/test_scaling_pins.py`, the memory class
by a VmHWM guard in `tests/test_lsh.py`, and the pass is benchmarked in
`benches/lsh.rs`.

**Bounds.** `bands` and `rows` must each be at least 1 and every
signature's length exactly `bands * rows`, each a `ValueError` naming
the contract before any work runs; the two shape parameters ride the
`__index__` protocol (int-likes work, `bool` rejected). Signature
elements are STRICT, the bytes-element surfaces' convention: exact
non-negative ints within `2**64 - 1` (a negative: `ValueError`, past the
range: `OverflowError`, a non-int including `bool`: `TypeError`; no
per-element `__index__` dispatch, so numpy int-likes convert first).

GIL: the `signatures` walk (one int extraction per element, the standard
`O(n · num_perm)` arg-walk class) and the bounds validation under the
GIL, then the whole banding pass under one `py.detach`, then the
`O(pairs)` tuple-list marshalling.

**Async**: `await tors.aio.lsh_candidates(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). Honest caveat, measured: the O(n · num_perm) signature walk is interpreter-side int extraction and stays GIL-held inside the worker thread (ratios 0.47-0.61 at 4k x 128 signatures), so the hop buys the detached banding pass and the caller's concurrency shape, not a fully detached call.

## `tors.lsh_probability`

```python
def lsh_probability(s: float, *, bands: int, rows: int) -> float: ...
```

The banding S-curve as a pure formula: the probability that two
signatures with Jaccard similarity `s` share at least one of `bands`
band buckets of `rows` rows, `1 - (1 - s**rows)**bands` (Mining of
Massive Datasets, ch. 3; datasketch's parameter-tuning docs spell the
same curve). Flat near 0, a steep step around the approximate threshold
`(1/bands)**(1/rows)` (`lsh_threshold`), flat near 1 — the curve to
CONSULT when picking a shape for a target similarity:

```python
tors.lsh_probability(0.0, bands=32, rows=4)
# 0.0: the exact zero end — disjoint signatures are candidates only
# through lsh_candidates' false-positive channels
tors.lsh_probability(1.0, bands=32, rows=4)
# 1.0: the exact one end — identical signatures are always candidates
tors.lsh_probability(0.6, bands=32, rows=4)
# 0.9882238254216146
tors.lsh_probability(0.1, bands=32, rows=4)
# 0.003195044956405657
```

`s` must be in `[0.0, 1.0]` (NaN refused), else `ValueError`; `bands`
and `rows` at least 1, else `ValueError`. The ends are exact and the
curve is monotone in `s` — both pinned against exact
`fractions.Fraction` arithmetic and over a grid of sample points in
`tests/test_lsh.py`. Pure float arithmetic over two integers: no GIL
release (the `simhash_distance` zero-detach class) and no `aio` twin —
the thread hop would cost more than the call.

## `tors.lsh_threshold`

```python
def lsh_threshold(*, bands: int, rows: int) -> float: ...
```

The approximate similarity threshold where the S-curve takes its step,
`(1/bands)**(1/rows)` — the same formulation Mining of Massive Datasets
ch. 3 and datasketch's docs carry. An APPROXIMATION, not an inversion of
`lsh_probability`: a pair at this similarity is a candidate with
probability NEAR the curve's midpoint, not exactly 0.5. Pick a shape
here, then verify the actual curve with `lsh_probability`:

```python
tors.lsh_threshold(bands=16, rows=8)
# 0.7071067811865476
tors.lsh_probability(tors.lsh_threshold(bands=16, rows=8), bands=16, rows=8)
# 0.6439258695482072: near the midpoint, not exactly 0.5
```

More bands lower the threshold (recall up), more rows raise it, and the
one-band edge sits at `(1/1)**(1/r) = 1`. Pure float arithmetic over two
integers: no GIL release, no `aio` twin.

## `tors.weighted_minhash_signature`

```python
def weighted_minhash_signature(
    text_or_tokens: str | Sequence[str] | Mapping[str, float],
    *,
    num_perm: int,
    seed: int | None = None,
) -> list[int]: ...
```

The Consistent Weighted Sampling signature of a token MULTISET (Ioffe,
"Improved Consistent Sampling, Weighted Minhash and L1 Sketching", ICDM
2010; the active-index scheme Shrivastava's NeurIPS 2016 paper restates
as its Algorithm 1; the survey is Wu et al., arXiv 1811.04633): the
frequency-aware complement to `minhash_signature`. WHAT it adds: the
binary MinHash reads a document as its token SET -- a token repeated
thrice is one element, indistinguishable from a single occurrence --
while the weighted engine reads the COUNTS, and the fraction of
permutations whose `(token_hash, active-index)` pairs agree estimates
the GENERALIZED (weighted) Jaccard similarity
`sum_k min(w_a, w_b) / sum_k max(w_a, w_b)`. WHY the binary engine
cannot see frequency: its estimator's unbiasedness rests on each
shingle's min-hash being drawn from the SET, so 'aaa' contributes one
element no matter how many times it occurs -- frequency information is
destroyed at the shingle-set step, before any permutation runs.

```python
c = tors.weighted_minhash_signature("waste oil sample", num_perm=128)
d = tors.weighted_minhash_signature("waste waste waste oil oil sample", num_perm=128)
# The binary engine sees the same token set and estimates J = 1.0:
sum(x == y for x, y in zip(
    tors.minhash_signature("waste oil sample", shingle_size=1),
    tors.minhash_signature("waste waste waste oil oil sample", shingle_size=1),
)) / 128
# 1.0: frequency is invisible to it
tors.minhash_weighted_jaccard(c, d)
# 0.515625: the weighted engine reads the counts (1,1,1) vs (3,2,1),
# whose generalized Jaccard is exactly 0.5
e = tors.weighted_minhash_signature("waste oil sample sludge", num_perm=128)
tors.minhash_weighted_jaccard(c, e)
# 0.765625: true J 0.75 -- closer, as the counts say
```

The input spellings, all one multiset: a `str` (tokenized by the crate's
one UAX #29 word stream, the `tf_idf`/`bm25_rank` tokenizer, lowercased;
each occurrence a count); a sequence of `str` (each element ONE
occurrence, no re-tokenization -- a caller's domain-specific segmenter
weighs exactly as given); a mapping of `str` to a non-negative finite
number (explicit weights, fractional allowed; zero excludes the token;
NaN, infinity, and negatives raise `ValueError`; `bool` values raise
`TypeError`). Returns `2 * num_perm` rows, the winner pair
`(token_hash, t)` per permutation: the token's identity is the crate's
one XXH64 contract over the single-token frame (the shingle_size-1
shingle hash), and `t` is the integer active index emitted as its f64
bit pattern -- an injective encoding, so fractional-weight signatures
compare exactly too.

**The engine and the estimator contract.** Per permutation `j` and token
hash `h` with weight `w`: five SplitMix64 draws from the XXH64 frame
`[seed, j, h]` give `r, c ~ Gamma(2, 1)` (two open-interval exponentials
each, the paper's distribution) and `beta ~ U(0, 1)`; then
`t = floor(ln(w)/r + beta)` (the consistency-bearing integer active
index: the weight-independent grid the pair rides, so two documents
naming the same token at different weights still agree exactly when the
token wins both processes), `y = exp(r*(t - beta))`, `z = y*exp(r)`,
`a = c/z`; the permutation's sample is the token minimizing `a`, ties
(measure-zero) breaking to the lowest token hash -- tokens sweep in
ascending-(hash, weight) order, the pinned deterministic order. The
estimator's consistency -- the agreement fraction estimates the
generalized Jaccard -- is Ioffe's theorem, made empirical by the RMSE
cell in `tests/test_weighted_minhash.py` (measured bias +0.005, RMSE
0.037 at k=128, on the binomial band). There is no prefix property and
no cross-compatibility with the binary engines' signatures: the
generalized Jaccard is a different quantity than the Jaccard, and
`minhash_weighted_jaccard` is the only estimator that reads these rows.

**The determinism contract** carries over where it can: no random
entropy anywhere (the draws are hash-derived, the seed the only input),
and, for a `str` input, the same tokenization and case-folding table
boundary as `minhash_signature` above (with its re-baseline rule) — so the
same multiset at the same parameters is the same signature across
processes on one build and platform. What it does NOT claim is bit
identity across platforms or math-library versions:
`weighted_signature_from_weights` evaluates `ln` and `exp` through the
platform C math library, which is not required to be correctly rounded to
0.5 ULP, and a 1-ULP difference can cross the `.floor()` of the active
index `t` or flip the argmin's near-tie — a different row. A sequence or
mapping of tokens is weighed exactly as given. `seed=None` (the default)
IS `seed=0` -- the fixed default seed, not a random draw.

Empty text, an empty list, an empty mapping, or all-zero weights is the
empty-multiset convention: every row the u64 MAX sentinel
(`2**64 - 1`), seed-invariant, the same stable digest the binary
engine's empty documents bucket under.

**Bounds and cost.** `num_perm` must be in `[1, 1024]` (`ValueError`
naming the bounds; `__index__` accepted, `bool` rejected; required, no
default -- the weighted signature's row count is `2 * num_perm` and the
caller picks it explicitly). `seed` is any int or `None` (the
mod-2^64 reduction the binary engine spells). Mapping keys must be
`str` and sequence elements `str` (`TypeError` otherwise; a generator is
not a sequence). Non-exact sequence walks and non-dict mapping walks are
bounded and never sized from a reported `__len__` (exact lists, tuples,
and dicts use their concrete storage): those custom walks raise a
catchable `ValueError` once iteration runs past the batch bound, and a
lying length cannot abort the call. A `str` input bearing lone
surrogates raises `UnicodeEncodeError` (the crate-wide str-borrow
contract), as do surrogate token-list elements and
mapping keys. Cost is O(tokens) hashing to count the multiset
plus O(num_perm * distinct_tokens) in the ICWS sweep -- linear in
tokens times num_perm (pinned in `tests/test_scaling_pins.py`). GIL
model: the input walk and validation under the GIL, the count + sweep
pass under one `py.detach`, then the `2 * num_perm`-element int-list
marshalling. `await tors.aio.weighted_minhash_signature(...)` runs the
call under `asyncio.to_thread` (see [Async use](async.md)).

## `tors.minhash_weighted_jaccard`

```python
def minhash_weighted_jaccard(
    sig_a: Sequence[int], sig_b: Sequence[int]
) -> float: ...
```

The generalized-Jaccard estimator over two
`weighted_minhash_signature` signatures: the fraction of permutations
whose `(token_hash, active-index)` pairs agree (Ioffe's consistency
property). Both signatures must be equal-length, even-length, and
non-empty, else `ValueError` naming the shape (an odd row count is not
an ICWS signature; the rows are opaque, so signatures mixed across
engines at coincident lengths are the documented undetectable caller
error). The result is in [0.0, 1.0] and estimates
`sum_k min(w_a, w_b) / sum_k max(w_a, w_b)` over the two token
multisets. O(len(sig_a) / 2) integer comparisons: no detach, no `aio`
twin (the `lsh_probability` stay-sync class).

```python
tors.minhash_weighted_jaccard(c, d)
# 0.515625
tors.minhash_weighted_jaccard(c, c)
# 1.0
tors.weighted_minhash_signature("", num_perm=2)
# [18446744073709551615, 18446744073709551615, 18446744073709551615,
#  18446744073709551615]: the empty-multiset sentinel, two rows per
# permutation
```

## `tors.simhash_distance`

```python
def simhash_distance(a: int, b: int) -> int: ...
```

The Hamming distance between two simhash fingerprints — the values
`tors.simhash64`/`tors.simhash128` return: the count of bit positions at
which they differ. Zero means an identical fingerprint (the near-dup
gate's "same token multiset" equality: same words, any order, any
whitespace); small distances are the near-duplicate band whose
calibration is corpus-dependent (`simhash64`'s measured anchors and their
caveats apply unchanged — calibrate per deployment).

```python
a = tors.simhash64("the quick brown fox jumps over the lazy dog")
b = tors.simhash64("the quick brown fox jumps over the lazy cat")
tors.simhash_distance(a, b)
# 9: one word changed, the fingerprint moved a few bits, not half the
# width (unrelated-text pairs sit far wider apart)
tors.simhash_distance(a, a)
# 0
```

Both spellings are supported, but a pair must come from ONE of them:
mixing a 64-bit with a 128-bit fingerprint raises `ValueError`. The
honest mechanics, since a Python int carries no width metadata: each
argument is classified by magnitude (only a 128-bit fingerprint can be
`>= 2**64`) and a pair split across that line is refused — which catches
the real caller bug (one `simhash64` value against one `simhash128`
value); a pair that both fit in 64 bits compares correctly either way,
because the arithmetic itself is width-blind `(a ^ b).bit_count()`.

A non-int argument (including `bool`) raises `TypeError`; a negative int
raises `ValueError` (fingerprints are unsigned); an int past `2**128`
raises `OverflowError`. Both arguments ride the `__index__` protocol, so
int-likes (numpy integers) work.

GIL: the crate's zero-detach extreme point (the `uuid_parse` class) — the
whole work is one xor-and-popcount over two borrowed ints, strictly less
than the argument extraction that precedes it. No `aio` twin.

## `tors.shingle_jaccard` / `tors.shingle_dice`

```python
def shingle_jaccard(a: str, b: str, *, width: int = 3) -> float: ...
def shingle_dice(a: str, b: str, *, width: int = 3) -> float: ...
```

The two set-similarity readings of Broder 1997's shingling + resemblance
(the definition near-duplicate detection is about, and the exact quantity
`tors.minhash_signature` estimates): each text is reduced to its set of
`width`-token WORD shingles, and the pair is scored as either the Jaccard
index `|A ∩ B| / |A ∪ B|` or the Dice coefficient
`2|A ∩ B| / (|A| + |B|)`. Dice weights agreement toward the small-set
side (a shared sliver of a huge set moves Dice more than Jaccard), so
`dice >= jaccard` for every pair.

**Word shingles, not character shingles** (the same rationale
`minhash_signature` documents): near-duplicates preserve word sequence —
a paragraph reflowed or a word swapped keeps most of its word k-grams,
where character k-grams shift wholesale. Tokens are the crate's one
real-word tokenizer: UAX #29 word segments (`word_bounds`' segmentation),
whitespace-only segments skipped — so CJK text (no spaces) still yields
per-ideograph tokens, and emoji/punctuation segments are tokens.

**Normalization is the grounding layer's matching form**: each token is
lowercased and canonicalized to NFC before hashing, so case and
whitespace shape are invisible (`"Hello World"` and `"hello world"` score
1.0), and NFC-equivalent inputs behave identically (NFD "café" and NFC
"café" are the same tokens). Punctuation is NOT invisible: the tokenizer
keeps punctuation-only segments as tokens (simhash's and minhash's own
rule), so a comma lands in the shingle stream — inserting punctuation is
an edit, not a reflow.

The empty-set convention: text with no word tokens (empty,
whitespace-only, or fewer tokens than `width`) has an EMPTY shingle set;
two empty sets score 1.0 (∅ ⊆ ∅ — two token-free texts are duplicates of
each other, which is what `dedup_near_dup(method="shingle")` must
conclude too), exactly one empty side scores 0.0.

```python
tors.shingle_jaccard(
    "The quarterly oil sample interval for field outages was adjusted",
    "the QUARTERLY oil sample interval for field outages was adjusted",
)
# 1.0: case and whitespace shape are invisible
tors.shingle_jaccard("alpha beta gamma delta epsilon zeta",
                     "alpha beta gamma eta theta iota")
# 0.14285714285714285: the shared head is 1 of 7+ shingles
tors.shingle_dice("alpha beta gamma delta epsilon zeta",
                  "alpha beta gamma eta theta iota")
# 0.25: the same agreement, small-set-weighted
tors.shingle_jaccard("", "alpha beta gamma")
# 0.0; tors.shingle_jaccard("", "") -> 1.0 (the empty-set convention)
```

Bounds: `width` must be >= 1 (`ValueError`), rides the `__index__`
protocol (`bool` rejected), and a `width` past 1024 over a stream that
fills the window raises the same sweep-budget `ValueError`
`minhash_signature` raises (the cost shape is identical: each step
re-hashes the live window). A non-str argument raises `TypeError`; a
lone surrogate raises `UnicodeEncodeError` (the crate-wide str-borrow
contract).

GIL: two str borrows and the `width` validation under the GIL, the whole
tokenize + shingle + set pass under one `py.detach`, a single float out.

Against the naive pure-Python spelling of the same job (the same UAX #29
tokens, fold, and width-3 shingle tuples, sets and arithmetic in
Python): ~9 ms vs ~15 ms on 100 KiB pairs, the same value out
(~1.7x; Python's stdlib has no word segmenter, so the baseline borrows
only `word_bounds`, `tools/bench_sota.py`, bands in
[Performance](performance.md)).

**Async**: `await tors.aio.shingle_jaccard(...)` and `await tors.aio.shingle_dice(...)` run under `asyncio.to_thread` (see [Async use](async.md)). The whole tokenize + shingle + set pass is one detached native pass measuring ~9 ms on 100 KiB pairs, so the hop is noise there and up; a short-string pair is a microsecond call, prefer the sync spelling there.

## `tors.dedup_near_dup`

```python
def dedup_near_dup(
    texts: Sequence[str],
    *,
    threshold: float = 0.9,
    method: Literal["simhash", "shingle", "minhash"] = "simhash",
) -> DedupResult: ...
```

Greedy keep-first near-duplicate dedup over a sequence of strings — the
corpus-preparation step Lee et al. 2021 showed pays off at LLM
pretraining scale (<https://arxiv.org/abs/2107.06499>), and the BigCode /
starcode pipelines run as an exact-hash pass followed by near-dup passes
with a calibrated threshold. Returns a dict with three keys, all present
every time, all indices into the INPUT order:

- `kept`: the representatives, ascending — text `i` is kept iff no
  EARLIER kept text is within `threshold` of it. Input order is the
  tie-break by construction, so the result is deterministic and order-
  preserving: the first of a duplicate family survives.
- `dropped`: the absorbed texts, ascending.
- `groups`: a full partition of `range(len(texts))`, in representative
  order — each group is one kept representative followed by the texts it
  absorbed (singleton groups are kept texts with no duplicates).
  `kept == [g[0] for g in groups]` and
  `sorted(kept + dropped) == list(range(len(texts)))` always hold.

```python
corpus = [
    "The quarterly oil sample interval was adjusted after the audit.",
    "the quarterly oil sample interval was adjusted after the audit",
    "The quarterly oil sample interval was extended after the audit.",
    "A completely different memo about the parking garage resurfacing.",
]
tors.dedup_near_dup(corpus, threshold=0.8, method="simhash")
# {'kept': [0, 3], 'dropped': [1, 2], 'groups': [[0, 1, 2], [3]]}
tors.dedup_near_dup(corpus, threshold=0.8, method="shingle")
# {'kept': [0, 2, 3], 'dropped': [1], 'groups': [[0, 1], [2], [3]]}
# (the shingle method's exact trigram Jaccard keeps the one-word-edit
# row; the simhash vote still sees the shared bag of words)
tors.dedup_near_dup([])
# {'kept': [], 'dropped': [], 'groups': []}
```

The three methods (an unknown name raises `ValueError` naming every
choice) share one normalization policy — the grounding layer's lowercase
+ NFC fold — so switching methods cannot silently change what "same
text" means:

- `"simhash"` (default): a pair is duplicates when the Hamming distance
  between the 64-bit fingerprints of the folded texts is at most
  `floor((1 - threshold) * 64)` (threshold 0.9 -> 6 bits). Fastest; the
  bag-of-words vote makes it blind to word ORDER (a permutation
  fingerprints identically) and its band is corpus-dependent — the
  `simhash64` calibration caveat applies to the threshold.
- `"shingle"`: duplicates when the EXACT Jaccard index of the
  3-token word-shingle sets is at least `threshold` (the
  `shingle_jaccard` semantics, fixed width 3). The precise, slower
  reading; order-sensitive where simhash is not. The threshold
  comparison is float: a pair whose exact Jaccard rounds up to exactly
  the threshold merges (its exact value sits a hair below the
  threshold's rational value); the error is at most one ulp in the
  merge direction, never the data-loss direction.
- `"minhash"`: duplicates when the agreement fraction of the two
  128-permutation `minhash_signature` signatures (its defaults:
  shingle_size 3, seed 0) is at least `threshold` — the estimated
  Jaccard (standard error `sqrt(J(1-J)/128)` ~ 0.044) for texts too
  wide to intersect exactly.

**Scope — small candidate sets, honestly**: the simhash and minhash
methods score every pair (the popcount is O(1); the MinHash count aborts
the moment agreement is unreachable), while the shingle method runs an
EXACT in-call prefix filter (Bayardo, Ma & Srikant, WWW 2007) over the
sorted shingle vectors: it indexes only the prefix each kept document's
threshold provably requires, so after per-document sorting a disjoint
corpus's candidate sweep is linear in the total shingle count, and a
corpus whose pairs share prefix shingles degrades to the O(n²) wall the
pins hold. It builds and drops that posting map inside the call — no
persistent index, and never an approximate LSH band. All three hold
O(total input) of per-text state; the LSH banding table a corpus-scale
pipeline builds on these signatures is caller state — docs/design.md's
scope cut, the same boundary `bm25_rank` sits on. The worst-case wall is
pinned with an explicit budget in `tests/test_scaling_pins.py` and
benchmarked at n = 100/1k/10k in `benches/near_dup.rs`; beyond tens of
thousands of candidates, generate candidates from `minhash_signature`
output with `lsh_candidates` and score them here.

`threshold` must be in [0.0, 1.0] (NaN refused), else `ValueError`; a
non-str element raises `TypeError`. Any `Sequence` of `str` is accepted
(list, tuple, or a `collections.abc.Sequence` subclass; a bare `str` or
generator is a `TypeError`): the batch is walked under the GIL without
trusting a reported `__len__`, so a subclass that lies about its size cannot
abort the call, and a subclass walk past the batch bound raises a catchable
`ValueError`. The empty list gives the empty
result; all-identical input keeps exactly the first text; two token-free
texts (empty, whitespace-only) are duplicates of each other (the empty-
set convention above). The convention's 0.0 side (exactly one token-free
text) is a shingle/minhash special case: under the simhash method
token-free text fingerprints to 0, and at a low enough threshold it can
merge with a real text.

GIL: the sequence walk (each item's handle pinned and its UTF-8 borrowed
— no corpus copy) and the threshold/method validation under the GIL,
then the per-text preparation (fingerprints for simhash/minhash, sorted
shingle vectors for shingle) and the sweep (all pairs for
simhash/minhash, the exact in-call prefix-filtered candidate scan for
shingle) under one `py.detach`, then the O(n + groups) index-list
marshalling.

**Async**: `await tors.aio.dedup_near_dup(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). The per-text fingerprint pass and the sweep (all pairs for simhash/minhash, the in-call prefix-filtered candidate scan for shingle) run detached as one pass (12k documents measure ~0.2-0.4 s walls), so the hop is noise on any corpus-shaped list; a handful of short strings is microsecond-scale, prefer the sync spelling there.

## `tors.CompiledLemmaDict`

```python
class CompiledLemmaDict:
    def __init__(self, mapping: dict[str, str]) -> None: ...
    def __len__(self) -> int: ...
```

A pre-built `lemma_dict` mapping: the `re.compile()` answer to `tf_idf`/
`bm25_rank`/`apply_pipeline`'s per-call dict-materialization cost (the
measured cost and the loading recipes are in `tors.tf_idf`'s docs below).
`CompiledLemmaDict(mapping)` extracts the mapping into a Rust `HashMap`
once, under the GIL (the same linear-in-size walk `tf_idf`/`bm25_rank`/
`apply_pipeline` pay per call for a raw `dict`: the whole point is paying
it here, a single time, instead); every later call is an `Arc::clone`. The
argument must be exactly a `dict[str, str]` (a non-`dict` argument, or one
with a non-`str` key or value, raises `TypeError`); `len(cl)` is the
number of entries. Immutable once built, and not a caching mechanism:
nothing inside tors remembers a raw `dict` between calls, so a caller who
mutates their `dict` and re-passes it is always honored: the handle is
the caller's explicit opt-in to fixness, the same narrow shape
`re.compile()` has in the stdlib.

## `tors.tf_idf`

```python
def tf_idf(
    corpus: list[str],
    *,
    strip_accents: bool = False,
    stemmer: str | None = None,
    lemma_dict: dict[str, str] | CompiledLemmaDict | None = None,
) -> list[list[tuple[str, float]]]: ...
```

**Async**: `await tors.aio.tf_idf(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

Stateless TF-IDF over `corpus`, one GIL-released native pass: no
vocabulary/vectorizer object persists between calls; every call scores
fresh over exactly the documents given. Fills a real gap: Python's stdlib
has no TF-IDF at all, and `scikit-learn`'s `TfidfVectorizer` pulls in
numpy/scipy for a lightweight pipeline that just wants keyword weighting or
document similarity. Every TF-IDF crate on crates.io is stale or effectively
abandoned, and the math is a few dozen lines with no ML machinery: hand-rolled
directly, the same surgical tradition as `html_unescape`/`extract_code_blocks`,
not a dependency pull.

**Tokenization**: UAX #29 word segments (`tors.word_bounds`'s own tables),
restricted to segments carrying at least one non-whitespace codepoint: a
"term" is a real token, not a raw `word_bounds` segment (which gives
inter-word whitespace its own segment). Terms are lowercased with Rust's
Unicode-correct `str::to_lowercase` (not an ASCII-only fold) before
counting: `"Cat"` and `"cat"` are the same term.

**TF** (per document `d`, term `t`): the raw count of `t` in `d`, not
length-normalized. A caller wanting `tf / len(d)` divides the returned raw
count themselves; the raw count is the more broadly reusable number (a
length-normalized score would silently discard the total-count information
some callers want directly).

**IDF** (term `t`, corpus size `N`, document frequency `df(t)` = number of
documents containing `t` at least once): the smoothed formula
`ln((1 + N) / (1 + df(t))) + 1`: scikit-learn's own `smooth_idf=True`
default (as if one extra document existed containing every term exactly
once), not the textbook `ln(N / df(t))`. The textbook formula
gives a term appearing in every document an IDF of exactly `ln(1) = 0`, so
its score is `0` regardless of how often it occurs: an unhelpfully sharp
cliff for exactly the "practically universal term" case a caller most wants
a small-but-nonzero weight for. The smoothed form stays strictly positive
there (`ln((1+N)/(1+N)) + 1 = 1` exactly, for the universal-term case
`df(t) = N`) while still monotonically favoring rarer terms.

**score**(t, d) = `tf(t, d) * idf(t)`.

**Output is sparse**: one `(term, score)` list per input document,
alphabetically sorted, holding only that document's own terms, never a
vocabulary-size-by-corpus-size dense structure (wasteful for anything but a
tiny shared vocabulary). An empty corpus returns `[]`. An empty-string
document returns `[]` at its position: the output always has exactly
`len(corpus)` entries, position-matched to the input. A non-`list` argument
or a non-`str` entry raises `TypeError`; a lone surrogate raises
`UnicodeEncodeError` at the argument boundary, the same str-in convention
every other function here documents.

**`strip_accents=True`** folds each token with `tors.strip_accents`' own core
(canonical decomposition, every combining mark dropped, recomposed), so
`"café"` and `"cafe"` become the same term. This is unconditional: it does
NOT replicate a real bug in scikit-learn's own `strip_accents_unicode`
(gh-15087), which short-circuits and silently skips stripping when a token
arrives already NFD-decomposed (e.g. `"e"` + a combining accent rather than
precomposed `"é"`); tors always strips regardless of whether decomposition
itself was a no-op. The decomposition is canonical only, so NFKD's extra
compatibility mappings (ligatures, width variants) never fire, and the
recomposition keeps Hangul syllables as syllables rather than leaving them
decomposed to jamo. Default `False`: accents are preserved unless asked to
fold them.

A token that folds down to nothing or whitespace only (for example a bare
combining mark with no base letter, a space followed by a combining mark such
as `" \u0301"` that UAX #29 groups into one segment and `strip_accents=True`
reduces to `" "`, or a `lemma_dict` entry mapping a token to `""` or
whitespace) is dropped rather than emitted as a blank term. This is the same
structural exclusion `scikit-learn`'s default `token_pattern`
(`r"(?u)\b\w\w+\b"`, which can never match zero characters or whitespace)
achieves for `TfidfVectorizer`, applied here after folding rather than via a
regex over the raw text.

**`stemmer`** names a Snowball algorithm (`"english"`, `"french"`,
`"german"`, ... 18 languages via the `rust-stemmers` crate: an
unrecognized name raises `ValueError` naming every valid choice), applied
after lowercasing/accent-folding: `"running"`/`"runs"`/`"runner"` all stem
toward `"run"`. Default `None`: no stemming. Full lemmatization is
explicitly out of scope: it needs a per-language dictionary or a
POS-tagging model, not an algorithm, which breaks tors's no-external-model
posture (the same boundary that kept schema-aware JSON/YAML coercion out of
this crate). Stemming is cruder: it can't distinguish "better" the
comparative from "better" the verb, but it's correct, deterministic, and
dependency-light.

**`lemma_dict`** is a caller-supplied `word -> lemma` map, applied last
(after any stemming): the fully-folded token is looked up, and its mapped
value replaces it if present, else the folded token is kept as-is. tors
does not bundle a lemma dictionary: full lemmatization needs a
per-language dataset or a POS model, the same "no external model"
boundary that kept stemming's own decision above. `lemma_dict` is the
mechanism, not the data: the same shape `replace_many` already takes a
caller-supplied replacement map instead of a bundled one. Combining
`stemmer` and `lemma_dict` together is unusual but well-defined, not an
error: the dict is consulted on the already-stemmed form. A non-`dict`
argument, or one with a non-`str` key/value, raises `TypeError`. Default
`None`: no substitution.

**Loading a lemma dictionary.** `lemma_dict` takes a plain `dict[str, str]`,
so any source you can turn into one works. Three common ones:

- **spaCy's lemma lookup tables** ship as JSON, already `word -> lemma`:
  `lemma_dict = json.load(open("spacy-lookups-data/spacy_lookups_data/data/en_lemma_lookup.json"))`.
- **The Lemmatization Lists project** (`michmech/lemmatization-lists`) ships
  TSV in the opposite direction, `lemma<TAB>word`: invert each row:
  `lemma_dict = {word: lemma for lemma, word in (line.split("\t") for line in open("lemmatization-en.txt"))}`.
- **NLTK's WordNet exception lists** (`nltk_data/corpora/wordnet/*.exc`, one
  file per part of speech: `adj.exc`, `adv.exc`, `noun.exc`, `verb.exc`)
  are already `word lemma` pairs, one per line, space-separated:
  `lemma_dict = {k: v for path in exc_paths for line in open(path) for k, v in [line.split()[:2]]}`.
  Each `.exc` file carries no part-of-speech tag of its own, so merging all
  four into one `lemma_dict` means a word ambiguous across parts of speech
  (a verb and a noun spelled the same, lemmatized differently by each)
  collapses to whichever file's entry was merged in last; if that matters
  for your corpus, keep one `lemma_dict` per part of speech instead and pass
  each into its own `tf_idf`/`bm25_rank`/`apply_pipeline` call.

**`lemma_dict`'s real cost, measured, and its fix.** A raw
`dict[str, str]` marshals the whole Python `dict` into a Rust
`HashMap<String, String>` fresh on every call. For a small map (a handful
of entries) that cost is negligible. For a realistically-sized lemma table
(spaCy's own English lookup data is tens of thousands of entries), it is
not. A 20,000-entry `lemma_dict` costs
roughly 1.4ms of marshalling per call, independent of how much text that
call processes. Called once over a large batch, that cost amortizes away.
Called repeatedly (once per short text, the shape a naive loop reaches
for), that fixed cost dominates and can make `apply_pipeline`/
`tf_idf`/`bm25_rank` measurably slower than an equivalent idiomatic Python
loop (`tools/bench_lemma_dict.py` measured roughly 10-460x slower at small
per-call batch sizes with a 20,000-entry map).

`tors.CompiledLemmaDict` is the fix: build the `HashMap` once, reuse it
across every call. `lemma_dict` accepts either a raw `dict[str, str]` (the
per-call cost above) or a `CompiledLemmaDict` (an `Arc::clone` per call
after the one-time build: measured at roughly 600x faster than the raw-
`dict` path for a 20,000-entry map called repeatedly). Building a
`CompiledLemmaDict` still costs the same materialization time; it pays
that cost once instead of on every call:

```python
compiled = tors.CompiledLemmaDict(lemma_dict)  # pay the cost once
for batch in many_batches:
    tors.apply_pipeline(batch, lowercase=True, lemma_dict=compiled)  # O(1) per call after
```

`CompiledLemmaDict` is immutable once built and not a general
caching mechanism (no identity-keyed cache lives inside tors, silently
reusing a stale mapping if a caller mutated their `dict` between calls:
that footgun is exactly what an explicit, caller-controlled handle avoids).
It does not reopen the case for a stateful pipeline object: it is scoped
to this one parameter, on this one measured cost, the same narrow shape
`re.compile()` has in the stdlib.

**What this is for, and what it is not.** A lightweight keyword-weighting
and document-similarity primitive for pipelines that don't want an ML
dependency: surfacing a document's most distinctive terms, or comparing
documents by their score vectors. It is not a full NLP pipeline stage: no
lemmatization, no stop-word removal, no n-grams; stemming and accent-folding
are opt-in, everything else stays case-folding only. And, matching this
crate's posture: this is a correctness/capability
primitive, not a retrieval- or model-quality promise; whether TF-IDF
weighting helps a particular downstream task is the caller's question to
answer.

```python
tors.tf_idf(["the cat sat on the mat", "the dog sat on the log", "birds fly in the sky"])
# [[('cat', 1.6931471805599454), ('mat', 1.6931471805599454), ('on', 1.2876820724517808),
#   ('sat', 1.2876820724517808), ('the', 2.0)],
#  [('dog', 1.6931471805599454), ('log', 1.6931471805599454), ('on', 1.2876820724517808),
#   ('sat', 1.2876820724517808), ('the', 2.0)],
#  [('birds', 1.6931471805599454), ('fly', 1.6931471805599454),
#   ('in', 1.6931471805599454), ('sky', 1.6931471805599454),
#   ('the', 1.0)]]
```

## `tors.bm25_rank`

```python
def bm25_rank(
    query: str,
    corpus: list[str],
    *,
    k1: float = 1.5,
    b: float = 0.75,
    strip_accents: bool = False,
    stemmer: str | None = None,
    lemma_dict: dict[str, str] | CompiledLemmaDict | None = None,
) -> list[tuple[int, float]]: ...
```

**Async**: `await tors.aio.bm25_rank(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

Okapi BM25 score for every document in `corpus` against `query`, one
GIL-released native pass: `(index, score)` pairs for every document: no
top-k cutoff baked in, slice/sort the result yourself; sorted by score
descending, ties broken by ascending original index.

**A reranking primitive, not a search index.** `bm25_rank` recomputes
corpus statistics from scratch on every call. That is the right shape for
the common RAG pattern of reranking a small, already-retrieved candidate
set (tens to a few hundred documents: a vector-search step's top-k, say)
against one query: no state to manage, composes with the rest of tors's
flat, stateless primitives, cheap enough at that scale to recompute per
call. It is NOT a search engine: a corpus with thousands of
documents queried repeatedly wants a real inverted index built once and
queried many times: recomputing corpus statistics from scratch on every
single query wastes that work every time. For that, reach for a real
search engine (`tantivy` is the mature, dominant choice in Rust); tors
does not build persistent index objects, the same scope line that kept a
Merkle inclusion-proof API out of this crate.

**The formula**: for query `Q` (tokenized to a set of DISTINCT terms: a
repeated query word contributes its IDF once, the standard Robertson/
Spärck-Jones convention) and document `D`:

```text
score(D, Q) = sum over t in Q of IDF(t) * f(t,D) * (k1 + 1)
                                  -----------------------------------
                                  f(t,D) + k1 * (1 - b + b * |D| / avgdl)

IDF(t) = ln( (N - n(t) + 0.5) / (n(t) + 0.5) + 1 )
```

`N` = corpus size, `n(t)` = number of documents containing `t`, `f(t,D)` =
`t`'s occurrence count in `D`, `|D|` = `D`'s token count, `avgdl` = the
corpus's mean document length. `IDF` is the always-non-negative "+1"
(Lucene-since-2011) variant, not the classic
`ln((N-n(t)+0.5)/(n(t)+0.5))` form, which goes negative for a term
appearing in more than half the corpus: a surprising, unwanted answer for
a reranking primitive with no stopword list to filter such terms out
first.

`k1` (>= 0, default 1.5) tunes term-frequency saturation: how much repeat
occurrences of a term keep adding to the score; `b` (in `[0, 1]`, default
0.75) tunes length normalization: how much a longer-than-average document
is penalized. Both are Lucene/Elasticsearch's own defaults. Out-of-range
values raise `ValueError`.

**Tokenization**: the same "real word token, lowercased" convention
`tf_idf` uses (UAX #29 word segments, non-whitespace only). `strip_accents`/
`stemmer`/`lemma_dict` are `tf_idf`'s exact same opt-in knobs (see its docs
for the accent-folding/stemming/lemma-substitution details), applied
identically to `query` and every `corpus` document, since scoring a query
normalized differently from its corpus produces meaningless scores, not
just imprecise ones. All default off, reproducing the original
lowercase-only tokenization exactly.

An empty `corpus` returns `[]`. An empty (or all-whitespace, or
no-real-tokens) `query` scores every document `0.0`: there are no query
terms to accumulate a score over, the correct, unsurprising answer, not an
error. A non-`list` `corpus` or a non-`str` entry raises `TypeError`; a
lone surrogate raises `UnicodeEncodeError` at the argument boundary. A
non-`dict` `lemma_dict`, or one with a non-`str` key/value, raises
`TypeError`.

**No `deadline_ms`**: every deadline-bearing primitive in this crate
protects against adversarial-input superlinear blowup (`levenshtein`/
`jaro`'s O(n·m) DP tables, `similarity_ratio`'s windowed Myers scans).
`bm25_rank` has no such shape: cost is linear in total corpus token count
plus `corpus_size * distinct_query_terms`, both driven directly and
proportionally by the sizes of the caller's own arguments, not by
adversarial structure within them. A caller already controls the one lever
that bounds the cost (how large a `corpus` they pass).

`tors` makes no claim about retrieval or relevance quality for any
particular corpus or query: BM25 is a well-specified ranking formula,
correctly implemented here, not a model-quality promise.

```python
tors.bm25_rank(
    "quick fox",
    [
        "the quick brown fox jumps over the lazy dog",
        "a lazy cat sleeps all day",
        "the fox and the dog are friends",
    ],
)
# [(0, 1.3162195220480066), (2, 0.4798180901812613), (1, 0.0)]

tors.bm25_rank("cafe", ["café société", "totally unrelated text"], strip_accents=True)
# [(0, 0.7617001984175222), (1, 0.0)]
```

## `tors.rank_fuse` / `tors.ndcg_at_k` / `tors.mrr` / `tors.recall_at_k` / `tors.precision_at_k`

```python
def rank_fuse[T: Hashable](ranked_lists: list[list[T]], *, k: int = 60, weights: Sequence[float] | None = None) -> list[tuple[T, float]]: ...
def ndcg_at_k[T: Hashable](
    ranked: list[T],
    relevant: set[T] | frozenset[T],
    *,
    k: int | None = None,
    gains: dict[T, float] | dict[T, int] | None = None,
    duplicates: DuplicatePolicy = "deduplicate",
) -> float: ...
def mrr[T: Hashable](ranked: list[T], relevant: set[T] | frozenset[T], *, duplicates: DuplicatePolicy = "deduplicate") -> float: ...
def recall_at_k[T: Hashable](ranked: list[T], relevant: set[T] | frozenset[T], k: int, *, duplicates: DuplicatePolicy = "deduplicate") -> float: ...
def precision_at_k[T: Hashable](ranked: list[T], relevant: set[T] | frozenset[T], k: int, *, duplicates: DuplicatePolicy = "deduplicate") -> float: ...
```

**Async**: each of the five has an awaitable twin under `asyncio.to_thread` (see [Async use](async.md)): `await tors.aio.rank_fuse(...)`, `await tors.aio.ndcg_at_k(...)`, `await tors.aio.mrr(...)`, `await tors.aio.recall_at_k(...)`, and `await tors.aio.precision_at_k(...)`. Honest caveat, measured: the fusion dedup walk and the metrics' membership walks are interpreter-side hashing and stay GIL-held inside the worker thread (ratios 0.56-0.62 at 200k entries against the bespoke 0.80 budget for `rank_fuse`, ceiling-only 0.85-0.91 at 100k ids for `ndcg_at_k`), so the hop buys the detached arithmetic and the caller's concurrency shape; past ~10^6 total entries the walk alone holds the GIL for 100ms+ and no placement buys it back.

---

The retrieval-family companions to `bm25_rank`: rank-space arithmetic over
doc ids. No scores, no tokenization, no index, nothing stateful.

**`rank_fuse` is Reciprocal Rank Fusion** (Cormack, Clarke & Büttcher,
"Reciprocal Rank Fusion outperforms Condorcet and individual Rank Learning
Methods", SIGIR 2009, <https://cormack.uwaterloo.ca/cormacksigir09-rrf.pdf>):
given multiple ranked lists of hashable doc ids,

```text
score(d) = sum over lists of 1 / (k + rank(d))     -- ranks 1-based
```

it consumes RANKS ONLY, never raw scores; the paper's whole point is that
raw scores from different retrieval systems (a BM25 score, a cosine
similarity, a click count) are not comparable while ranks are. With one
shared constant `k` (default 60, the paper's own, unchanged across its
experiments) damping the top ranks, no single list's #1 swamps the
others' votes. A document absent from a list contributes no vote from it;
a document ranked twice in ONE list votes once, at its first occurrence
(the later entries advance one rank). Returns `(id, score)` for every
distinct id across all lists, sorted by fused score descending, ties
broken by earliest first appearance across the lists in caller order
(a point the paper leaves open, pinned here as contract). Returned ids are
the original objects; dedup and equality follow Python's own dict/set
semantics (`1`, `True`, and `1.0` are the same id).

**`weights=` is weighted RRF** (the extension the hybrid-retrieval
engines ship): one optional positive finite float per list, each list's
vote becoming `w_i / (k + rank(d))` instead of `1 / (k + rank(d))` —
exactly Elasticsearch's RRF retriever per-child `weight` ("the weight
that each score of this retriever's top docs will be multiplied in the
RRF formula", `rrf_score = w_1 × rrf_score_1 + ...`, GA 9.2) and the
same per-source weighting Redis's hybrid ranking applies when it
combines a keyword and a vector leg. Weights live in score space, never
rank space: a weight re-scales one list's votes and touches no rank.
`weights=None` (the default) is the paper's original fusion EXACTLY:
every weight 1.0 and the outputs are byte-identical to the unweighted
spelling (pinned in `tests/test_rank_fusion.py`). A duplicate id votes
once per LIST, weighted by THAT list's weight (the dedup-first contract,
extended). A zero, negative, NaN, or infinite weight raises `ValueError`
(strictly positive finite: Elasticsearch admits zero, tors does not —
a zero-weight list is almost certainly a miscounted retriever list, the
`k < 1` class); a length mismatch with `ranked_lists` raises
`ValueError` naming both sides; a non-sequence `weights` (a bare `str`
included) or a non-numeric entry raises `TypeError`. Two honesty notes
on that domain: a legal denormal weight can underflow a document's
every vote to exactly `0.0` (`5e-324/61` rounds away at any rank) —
the id still appears, as a `0.0`-score pair ordered last (score
descending, ties among the `0.0` scores by first appearance), because
emission follows vote existence, not score positivity. And the
sequence protocol is the plain one: `bytes` are a sequence of ints and
launder to their code points (the int-extraction convention:
`weights=b"12"` is `weights=[49.0, 50.0]`); a bare `str` is refused.

`k` must be >= 1 (`ValueError`); `ranked_lists` must be a non-empty list
of lists (`TypeError` otherwise; fusing zero lists is a `ValueError`, the
`merkle_root` "root of no chunks" precedent: the formula is defined over
one-or-more lists and a zero-list call is almost certainly an upstream
bug) while an individual empty list is legal and contributes no votes,
the "this retriever returned nothing" shape. An unhashable id raises
`TypeError` (Python's own hash error: a dict cannot key it, the same
wrong-type-entry contract `bm25_rank`'s corpus walk keeps).

**The metrics** are the standard IR definitions over one ranking:

- `ndcg_at_k`: normalized discounted cumulative gain (Järvelin &
  Kekäläinen, "Cumulated gain-based evaluation of IR techniques", ACM
  TOIS 20(4), 2002), in `[0.0, 1.0]`. `relevant` is a set of relevant ids
  (binary relevance 1.0); `gains` is an optional graded override; the
  gain of id `d` is `gains[d]` when the dict contains it, else `1.0` when
  `d` is in `relevant`, else `0.0`. The DCG uses the paper's log2
  discount, rank 1 undiscounted: `DCG@k = Σ_{i=1..k} gain_i / log2(i + 1)`
  over the linear gain function (for binary relevance the paper's
  exponential `2^rel − 1` variant is identical). The ideal DCG sorts the
  complete judged pool, every id in `relevant` (at its gain) plus every
  `gains` key, descending and discounts the same way.
- `mrr`: the reciprocal rank of the first relevant result (`1/rank`,
  ranks 1-based; `0.0` when no ranked result is relevant).
- `recall_at_k`: `|relevant ∩ ranked[:k]| / |relevant|`.
- `precision_at_k`: `|relevant ∩ ranked[:k]| / min(k, len(ranked))`,
  trec_eval's own convention for a run shorter than `k` (a system that
  returned fewer results is not punished for positions it never filled).

**Duplicate handling (`duplicates=`)**: all four metrics accept keyword-only
`duplicates: DuplicatePolicy = "deduplicate"` (`"deduplicate"` or
`"preserve_positions"`; the alias is defined in `python/tors/_types.py`
and re-exported as `tors.DuplicatePolicy`):

- `"deduplicate"` (default): folds repeated ids inside `ranked` to their
  first occurrence, advancing later ids upward (the same dedup-first
  contract `rank_fuse` keeps; e.g. `recall_at_k(["a", "a", "b"], {"a", "b"}, 2)`
  is `1.0` and `mrr(["x", "x", "a"], {"a"})` is `0.5`). Effective length is
  the deduplicated length: short-run `precision_at_k` divides by
  `min(k, len(deduped))` and `ndcg_at_k` clamps `k` to `len(deduped)`.
- `"preserve_positions"`: preserves every ranked slot at its original
  position and scores any repeat occurrence of an already-seen id as a
  non-relevant miss (gain `0.0`), so duplicates can never earn double
  credit while still occupying their rank slots (e.g.
  `mrr(["x", "x", "a"], {"a"}, duplicates="preserve_positions")` is `1/3`,
  `recall_at_k(["x", "x", "a"], {"a"}, 2, duplicates="preserve_positions")` is
  `0.0`, and `precision_at_k(["a", "a", "b"], {"a", "b"}, 2, duplicates="preserve_positions")`
  is `0.5`). Effective length is the original `len(ranked)`: short-run
  `precision_at_k` divides by `min(k, len(ranked))` (so
  `precision_at_k(["a", "a"], {"a"}, 10, duplicates="preserve_positions")` is
  `0.5`, not `1.0`) and `ndcg_at_k` clamps `k` to `min(k, len(ranked))`
  (with `k=None` equal to `k=len(ranked)` on non-empty rankings) while
  normalizing against the unique judged ideal pool.

`duplicates` is validated before walking `ranked` or `gains`: an
unrecognized string raises `ValueError` listing the allowed values, and a
non-`str` raises `TypeError`. `k` past the effective ranking length simply
uses every available position (nDCG clamps `k` the same way).

**Edge-input policy** (the family's one contract): empty DATA answers a
well-defined `0.0`: an empty `ranked`, an empty `relevant` set (no
relevant document exists, so no hit is possible), and the
zero-ideal-DCG case (nothing judged relevant) included. Out-of-range
NUMERICS or unrecognized policy names raise `ValueError` (`k < 1` everywhere
`k` appears; an unrecognized `duplicates` value; a negative or non-finite
`gains` value; a zero, negative, or non-finite `weights` value). Wrong TYPES
raise `TypeError` (a non-list `ranked`/`ranked_lists`, a non-set `relevant`
(exactly `set` or `frozenset`), a non-dict `gains`, a non-numeric `gains`
value (the extraction failure), a non-`str` `duplicates`, a non-sequence
`weights` (a bare `str` included), a non-numeric `weights` entry, an
unhashable id, whose error is Python's own; a `bool` where an int belongs
(`k=True`) extracts as its `0`/`1` value, the int-extraction convention,
while a `bool` in `gains` or `weights` is a `TypeError` (a non-numeric value
including `bool` is refused: `True`/`False` are not gains or weights)). For
nDCG, legal finite gains can be so large the DCG and
IDCG sums overflow to `+inf`; the score then saturates instead of
dividing `inf/inf` (NaN): `1.0` when `DCG >= IDCG`, `0.0` when a finite
DCG faces an infinite ideal, and a finite ratio clamps to
`[0.0, 1.0]` (the monotone-total policy, since the ideal pool contains
every ranked gain under the same discount schedule, so an overflowed DCG
can at most match the overflowed ideal). The saturation's error is
two-sided and unbounded within that branch: the `1.0` side can
over-report an imperfect ranking, the `0.0` side can under-report a
near-perfect one all the way to `0.0`; both directions apply only when
the gains sit within ~16 orders of magnitude of f64's ceiling.

**GIL model**: the fusion/dedup walk and the metrics' membership walks
are interpreter-side hashing (Python-object hashing cannot leave the
GIL), and the O(distinct-ids) tuple marshalling rides with them; the
score sweep, sort, and metric arithmetic run under one `py.detach`. The
GIL-held share is structurally the majority of a fusion call at large
sizes (the content_hash arg-walk class), so inputs past ~10^6 total
entries hold the GIL for 100ms+ in the walk alone: this family is a
reranking-scale primitive (hundreds to thousands of entries per list),
not a whole-corpus one. Measured bands: `tests/test_gil_release.py`.
Id-shape caveat, honestly stated: those bands were measured on
cheap-to-hash ids (short `str` ids); hash-expensive ids (10-int tuples
are the measured pathological shape) make each dedup/membership dict
operation slower until the walk is effectively interpreter-bound: the
GIL-held share approaches the call's full wall (measured ratios
0.98-1.00 there) and no thread placement buys it back, the same
id-shape caveat `docs/async.md` carries for the `aio` spelling.

Against the installed alternatives (`tools/bench_sota.py`, same inputs,
agreement checked both directions; bands in
[Performance](performance.md)): `rank_fuse` answers the same RRF
`ranx.fusion.rrf` computes (top-50 ordering overlap 100%, plain-Python
score recompute to a 3.5e-18 delta) at ~15-20x its wall, and
`ndcg_at_k` reads the same value `sklearn.metrics.ndcg_score` and
`ranx.evaluate` do at ~2x and ~5x theirs.

```python
tors.rank_fuse([
    ["cat-a", "dog-b", "bird-c"],   # a BM25 reranker's top 3
    ["dog-b", "cat-a"],             # a vector search's top 2
    ["bird-c"],                     # a keyword filter's hit
])
# [('cat-a', 0.03252247488101534), ('dog-b', 0.03252247488101534),
#  ('bird-c', 0.032266458495966696)]
# cat-a and dog-b tie (two votes each); cat-a appeared first and wins
# the tie: earliest first appearance across the lists.

tors.rank_fuse(
    [
        ["cat-a", "dog-b", "bird-c"],
        ["dog-b", "cat-a"],
        ["bird-c"],
    ],
    weights=[2.0, 1.0, 1.0],        # weighted RRF: the BM25 leg counts double
)
# [('cat-a', 0.04891591750396616), ('dog-b', 0.048651507139079855),
#  ('bird-c', 0.04813947436898257)]
# cat-a's weighted votes (2/61 + 1/62) break the tie; bird-c's first-list
# vote carries the 2.0 weight too (2/63 + 1/61).

ranked = ["cat-a", "dog-b", "bird-c", "fish-d"]
relevant = {"cat-a", "bird-c", "whale-e"}
tors.ndcg_at_k(ranked, relevant)          # 0.7039180890341347
tors.mrr(ranked, relevant)                # 1.0
tors.recall_at_k(ranked, relevant, 2)     # 0.3333333333333333
tors.recall_at_k(ranked, relevant, 4)     # 0.6666666666666666
tors.precision_at_k(ranked, relevant, 2)  # 0.5
tors.ndcg_at_k(ranked, relevant, k=2)     # 0.6131471927654584
# (k=2's ideal packs two of the three relevant ids at ranks 1-2; one hit
# at rank 1 scores 1/1.6309...)
tors.ndcg_at_k(ranked, relevant, gains={"cat-a": 3.0, "bird-c": 1.0})

# Preserve original slot positions when evaluating runs that may emit duplicates:
tors.mrr(["x", "x", "a"], {"a"}, duplicates="preserve_positions")                # 0.3333333333333333
tors.precision_at_k(["a", "a", "b"], {"a", "b"}, 2, duplicates="preserve_positions")  # 0.5
```

## `tors.score_fuse`

```python
def score_fuse[T: Hashable](
    scored_lists: list[list[tuple[T, float]]],
    *,
    method: Literal["combmnz", "borda", "linear"] = "combmnz",
    weights: Sequence[float] | None = None,
    k: int | None = None,
) -> list[tuple[T, float]]: ...
```

**Async**: `await tors.aio.score_fuse(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)). Honest caveat, measured, the same one `rank_fuse`'s line carries: the pair walk (one dict op plus one score extraction per entry, interpreter hashing) and the O(distinct-ids) tuple marshalling are GIL-held inside the worker thread (ratios 0.52-0.74 at 100k entries across the three methods), so the hop buys the detached arithmetic and the caller's concurrency shape; past ~10^6 total entries the walk alone holds the GIL for 100ms+ and no placement buys it back. Evidence: `src/py/score_fusion.rs` holds the walk under the GIL and detaches the normalization/accumulation/sort; `tests/test_gil_release.py::test_score_fuse_in_a_thread_...` carries the band.

`score_fuse` is the **score-based sibling of `rank_fuse`**: the same id
table, the same first-appearance tie-break, the same one-pair-per-id
emission, but the input consumes raw similarity scores instead of ranks
-- `(id, score)` pairs (a BM25 output, a cosine similarity, a click
count), the other half of the fusion problem. Three methods: CombMNZ and the linear pattern are the two score-based
baselines of Cormack, Clarke & Büttcher's SIGIR 2009 comparison (the
RRF paper's own baseline set,
<https://cormack.uwaterloo.ca/cormacksigir09-rrf.pdf>, where CombMNZ is
the strongest score-based baseline they report); linear is
Elasticsearch's linear-retriever pattern:
<https://www.elastic.co/docs/reference/elasticsearch/rest-apis/retrievers/linear-retriever>.

- **`method="combmnz"`** (the default), Fox & Shaw, "Combination of
  Multiple Searches", TREC-2 1994: with `norm_i` the min-max
  normalized scores of list `i`,

  ```text
  score(d) = lists(d) x sum over lists of w_i x norm_i(d)
  ```

  CombSUM times the number of lists containing `d` (the MNZ
  multiplier: each additional list's hit is a vote of confidence in
  the score itself). The strongest score-based
  baseline in the Cormack 2009 comparison (their own wording: RRF beats
  it in all but one of their topics), hence the default.
- **`method="borda"`**: the rank-based count,
  `score(d) = sum over lists of w_i x (n_i - rank_i(d)) / n_i`, ranks
  1-based over the DEDUPLICATED list (a duplicate folds to its first
  occurrence and later ids advance one position, `rank_fuse`'s
  contract). The votes are RANK-based deliberately: Borda counts are
  defined over positions (each list elects its top document with
  `n-1` points and its last with 0), and the `(n - rank)/n` spelling
  only rescales that count to `[0, 1)` so a weight means the same
  thing over a 3-document list and a 300-document one. Normalizing
  the scores here (min-max, the CombMNZ spelling) would not be Borda:
  it would smuggle score magnitudes back into the one method whose
  entire point is that only the ordering votes.
- **`method="linear"`**: the Elasticsearch linear-retriever pattern
  (<https://www.elastic.co/docs/reference/elasticsearch/rest-apis/retrievers/linear-retriever>):
  `score(d) = sum over lists of w_i x norm_i(d)` -- no MNZ
  multiplier, min-max normalized, the same per-retriever `weight`
  shape weighted RRF carries.

**The normalization conventions** (pinned in `tests/test_score_fusion.py`):
`norm_i` is min-max per list over that list's OWN scores, and the
edges are pinned:

- **A zero-range list** -- every score equal, a single-entry list
  included -- normalizes every entry to the neutral midpoint `0.5`.
  The list carries order information only ("all these docs tie"); the
  midpoint invents neither a winner (`1.0`) nor a loser (`0.0`), and a
  linear sum carries it without distortion.
- **Negative scores are legal.** Min-max maps ANY finite range onto
  `[0, 1]` (`(s - min)/(max - min)` shifts and rescales; the signs of
  the raw scores wash out), so a cosine-similarity list (`-1..1`) and
  a BM25 list (`0..40`) normalize to the same interval. The rejected
  domain is only non-finite scores: a NaN poisons every comparison it
  touches and an infinite min or max makes `max - min` ill-defined --
  NaN and both infinites raise `ValueError`, the `gains`
  finite-domain discipline.
- **A range that itself overflows** (`-1.7e308` to `+1.7e308`: legal
  finite scores whose `max - min` is `+inf`) saturates instead of
  dividing `inf/inf` (NaN): a numerator that overflowed against the
  infinite range answers exactly `1.0` (`max` itself is the first such
  numerator; the top of the scale), while finite numerators divide to
  exactly `0.0` -- not merely small values: a finite number divided by
  `+inf` is `0.0` in float arithmetic, so the overflowed list's
  internal order collapses to two buckets (`1.0` for the overflowed
  maxima, `0.0` for everything else). The policy is monotone and
  NaN-free, the same
  documented approximation `ndcg_at_k`'s saturating ratio carries,
  with the same one-sided cost: near-top scores can over-report as
  exactly `1.0` when both score extremes sit within ~16 orders of
  magnitude of f64's ceiling.

The rest is `rank_fuse`'s discipline carried over unchanged (one
spelling note: `k` here is an OUTPUT CUTOFF -- the top-k pairs returned;
`rank_fuse`'s `k` is the RRF rank constant inside the scoring formula.
Same name, different job, each documented on its own call).
`scored_lists` is a non-empty list of lists of `(id, score)` pairs
(fusing zero lists raises `ValueError`, the `merkle_root` "root of no
chunks" precedent; an individual empty list is legal and contributes
no votes, the "this retriever returned nothing" shape). A duplicate id
folds to its FIRST occurrence per list -- the first score stands, and
a folded-away score does not shape that list's min-max range -- while
the same id in a DIFFERENT list votes again with its own score (the
whole point of fusion). Dedup and equality follow Python's own
dict/set semantics (`1`, `True`, and `1.0` are the same id, the first
spelling returned); an unhashable id raises `TypeError` (Python's own
hash error); a malformed pair (not a 2-element sequence) or a
non-numeric score raises `TypeError`.

`weights=` optionally carries one positive finite float per list (the
weighted-RRF philosophy extended to score space: a weight re-scales
one list's contribution, never the vote's shape). `weights=None` (the
default) is the all-1.0 unweighted fusion EXACTLY, outputs
byte-identical to the unweighted spelling (pinned). A zero, negative,
NaN, or infinite weight raises `ValueError` (strictly positive
finite, `rank_fuse`'s own domain: a zero-weight list is almost
certainly a miscounted retriever list); a length mismatch with
`scored_lists` raises `ValueError` naming both sides; a non-sequence
`weights` (a bare `str` included) or a non-numeric entry raises
`TypeError`. `method` must be exactly one of `"combmnz"`, `"borda"`,
`"linear"` (case-sensitive; `ValueError` naming the accepted set
otherwise). `k=None` (the default) returns every distinct id; `k=N`
the top N (`k < 1` raises `ValueError`, truncation clamps to the
distinct-id count).

Returns `(id, score)` pairs for every distinct id across all lists,
sorted by fused score descending, ties broken by earliest first
appearance across the lists in caller order (`rank_fuse`'s contract,
extended to score space). Emission is vote-existence, not score
positivity: a fused `0.0` (Borda's last place, a list's minimum, an
underflowed denormal weight) still appears, ordered last. Scores are
finite-or-`+inf`, never NaN (all-nonneg accumulations; the saturating
norm above).

**GIL model**: one GIL-held walk of every pair (the id table is a
dict, Python-object hashing IS interpreter work, plus one score
extraction per entry -- `rank_fuse`'s arg-walk class, one conversion
heavier), the `weights` walk and validation when supplied, then the
per-list min-max, normalization, weighted accumulation, MNZ counts,
and sort (plain arithmetic over dedup indices) under one `py.detach`,
then the O(distinct-ids) `(id, score)` tuple marshalling. The same
reranking-scale guidance as `rank_fuse`: hundreds to thousands of
entries per list, not whole-corpus; the id-shape caveat
(hash-expensive ids push the GIL-held share toward 1.0) carries over
verbatim. Measured bands: `tests/test_gil_release.py`, scaling pins
in `tests/test_scaling_pins.py`.

```python
tors.score_fuse([
    [("cat-a", 1.0), ("dog-b", 0.5)],   # a BM25 reranker's (id, score) top 2
    [("dog-b", 0.8), ("cat-a", 0.2)],   # a vector search's top 2
    [("bird-c", 3.0)],                  # a keyword filter's single hit
])
# [('cat-a', 2.0), ('dog-b', 2.0), ('bird-c', 0.5)]
# cat-a and dog-b tie (norm 1.0 from each of two lists, x2 lists =
# 2.0 each); cat-a appeared first and wins the tie. bird-c rides a
# single-entry (zero-range) list at the neutral 0.5.

tors.score_fuse(
    [
        [("cat-a", 1.0), ("dog-b", 0.5)],
        [("dog-b", 0.8), ("cat-a", 0.2)],
        [("bird-c", 3.0)],
    ],
    method="linear",                    # Elastic's linear retriever: no MNZ boost
)
# [('cat-a', 1.0), ('dog-b', 1.0), ('bird-c', 0.5)]

tors.score_fuse(
    [
        [("cat-a", 1.0), ("dog-b", 0.5)],
        [("dog-b", 0.8), ("cat-a", 0.2)],
        [("bird-c", 3.0)],
    ],
    method="borda",                     # positions vote, magnitudes never
)
# [('cat-a', 0.5), ('dog-b', 0.5), ('bird-c', 0.0)]
# cat-a: (2-1)/2 from list 0 + 0 from list 1; bird-c: (1-1)/1 = 0,
# still emitted (vote existence, ordered last).

tors.score_fuse(
    [
        [("cat-a", 1.0), ("dog-b", 0.5)],
        [("dog-b", 0.8), ("cat-a", 0.2)],
        [("bird-c", 3.0)],
    ],
    weights=[2.0, 1.0, 1.0],            # weighted CombMNZ: the BM25 leg counts double
)
# [('cat-a', 4.0), ('dog-b', 2.0), ('bird-c', 0.5)]
# cat-a's weighted vote (2.0 x 1.0 from list 0) breaks the 2.0/2.0
# tie; bird-c's single-list 0.5 carries its own list's weight (1.0).
```

## `tors.apply_pipeline`

```python
def apply_pipeline(
    texts: list[str],
    *,
    nfd: bool = False,
    lowercase: bool = False,
    strip_accents: bool = False,
    stemmer: str | None = None,
    lemma_dict: dict[str, str] | CompiledLemmaDict | None = None,
    collapse_whitespace: bool = False,
) -> list[str]: ...
```

**Async**: `await tors.aio.apply_pipeline(...)` runs this under `asyncio.to_thread` (see [Async use](async.md)).

A stateless, general-purpose batch text preprocessor: every requested step
fused into one GIL-released native pass over the whole `texts` list.

**No pipeline object for the pipeline itself: pure function composition.**
A `re.compile()`-style compiled-pipeline handle for the whole pipeline
(build once, `.apply()` many times) was considered and ruled out: tors
does not build persistent Rust-side state, the same scope line that kept
a Merkle inclusion-proof API and a real search index out of this crate.
Every call re-describes and re-applies its steps fresh. `lemma_dict` is
the one narrow, measured exception: materializing a large caller-supplied
dict into a Rust `HashMap` is linear and, for a realistic multi-thousand-
entry lemma table, costs enough per call to matter at small batch sizes
(see `tors.CompiledLemmaDict` above): that one measured cost is why
`lemma_dict` alone accepts a pre-built handle. It does not reopen the case
for a general pipeline object: nothing else in `apply_pipeline` gets one.

**Order of operations**: `nfd` → `lowercase` → `strip_accents` →
(`stemmer` / `lemma_dict`) → `collapse_whitespace`, each step skipped
entirely when its flag is off/`None`. `nfd`/`lowercase`/`strip_accents`
are codepoint-level transforms: they don't care about word boundaries,
so they run over the whole text directly (reusing `tors.nfd`'s and
`tors.strip_accents`' own implementations verbatim). With both `nfd=True`
and `strip_accents=True` the fold keeps the decomposition `nfd` asked for,
so an explicit `nfd=True` is never silently recomposed. `stemmer`/`lemma_dict`
are word-level: the already-transformed text is walked segment-by-segment
(the same UAX #29 `split_word_bounds` walk `tf_idf`/`bm25_rank` tokenize
with), transforming only real-word segments and preserving every other
segment (punctuation, whitespace) verbatim, so the output stays
readable prose, not a token list. `collapse_whitespace` runs last,
reducing every run of Python-whitespace-equivalent codepoints to exactly
one ASCII space, not `tors.normalize`'s full pipeline (no
CRLF folding, no blank-line-run collapsing, no leading/trailing strip),
just whitespace-run collapsing.

**Identity contract**: all six steps default off, and
`apply_pipeline(texts)` with nothing else is a true identity: the
original `texts` list object comes back unchanged, not just
content-equal output, matching the zero-allocation contract
`normalize`/`quote`/`replace_many` already give for their own no-op case.
Argument validation (every element a `str`) still runs even on
this fast path: a non-`str` element always raises `TypeError`, never
silently passes through untouched. Empty `texts` → `[]`.

**`stemmer`/`lemma_dict`** are `tf_idf`'s exact same opt-in knobs (see its
docs for the accent-folding/stemming/lemma-substitution details, the
Snowball language list, and why lemmatization stays out of scope as a
bundled dataset). One note specific to this function: `rust-stemmers`'
`Stemmer::stem` expects already-lowercased input; passing `stemmer`
without `lowercase=True` is not an error, but the stem quality degrades:
this is not silently corrected, matching tors's "the caller composes"
posture throughout.

**Relationship to `tf_idf`/`bm25_rank`**: those two already fuse the same
`strip_accents`/`stemmer`/`lemma_dict` knobs directly into their own
tokenization. Calling `apply_pipeline` first and then `tf_idf`/`bm25_rank`
on the result tokenizes twice for no benefit: reach for their own knobs
when they're the only consumer; reach for `apply_pipeline` to preprocess
text feeding anything else (`chunk_text`, `find_patterns`, your own
logic).

A non-`list` argument or non-`str` element raises `TypeError`; an
unrecognized `stemmer` name raises `ValueError` naming every valid
choice; a non-`dict` `lemma_dict`, or one with a non-`str` key/value,
raises `TypeError`.

```python
tors.apply_pipeline(
    ["  Café  RUNNERS   are   RUNNING!  "],
    nfd=True,
    lowercase=True,
    strip_accents=True,
    stemmer="english",
    collapse_whitespace=True,
)
# [' cafe runner are run! ']

tors.apply_pipeline(["This is better, right?"], lowercase=True, lemma_dict={"better": "good"})
# ['this is good, right?']
```

## `tors.soundex` / `tors.metaphone`

```python
def soundex(text: str) -> str: ...
def metaphone(text: str) -> str: ...
```

Two classic phonetic-code algorithms, via `rphonetic` (an Apache Commons
Codec port): `soundex` (a 1918-patent-era letter-plus-three-digits code,
e.g. `"Robert"`/`"Rupert"` both encode to `"R163"`) and `metaphone` (the
Double Metaphone primary code, Lawrence Philips' 2000 successor to
classic Metaphone, e.g. `"jumped"` → `"JMPT"`). Both are
English/Latin-script-oriented heuristics, not general Unicode phonetics:
they group words that sound alike, typically alongside
`levenshtein`/`jaro_winkler` distance scoring rather than instead of it,
for name-matching and dedup pipelines.

**Input is pre-filtered to ASCII letters before encoding.** `rphonetic` 4.0.0's
`Soundex::encode` and `DoubleMetaphone::encode` both panic on ordinary
accented input, confirmed directly against the raw crate: `Soundex`'s own
"clean" step filters by the full-Unicode `char::is_alphabetic` (too
broad: Cyrillic, CJK, Greek, and accented Latin like `'é'` all pass it),
then unconditionally indexes a 26-element ASCII mapping table with
`ch as usize - 65`, out of bounds for anything outside plain `A`-`Z`;
`DoubleMetaphone` separately panics on multi-byte characters via a
byte-index slice that assumes one byte per character. Both crash on
exactly the realistic input a name-matching consumer would pass:
`Soundex::default().encode("José")` and
`DoubleMetaphone::default().encode("Björk")` both panic on the raw crate.
tors never lets a Rust panic reach Python, so `text` is filtered to ASCII
letters (`char::is_ascii_alphabetic`) before either algorithm sees it:
accents and non-Latin characters are dropped, not encoded, a documented
degradation consistent with these algorithms' documented English-only
scope even where the upstream crate doesn't crash. Empty input, or input
with no ASCII letters at all, → `""`.

`py.detach` around each call; a single `str` return (no marshalling
class).

```python
tors.soundex("Robert"), tors.soundex("Rupert")
# ('R163', 'R163')
tors.metaphone("jumped")
# 'JMPT'
tors.soundex("José"), tors.metaphone("café")
# ('J200', 'KF'): accents dropped, not crashed on
```

## `tors.double_metaphone`

```python
def double_metaphone(text: str) -> tuple[str, str]: ...
```

The full dual-key form of `tors.metaphone`: `(primary, alternate)`. The
alternate code is the algorithm's whole point: for names readable two
ways (Germanic/Slavic vs. Anglicized) it carries the second
pronunciation, so a name-matching pipeline scores a match when either
key of two names agrees; for words with one plausible pronunciation the
two elements are equal. Same English/Latin-script scope, ASCII-letters
pre-filter, and upstream-panic-avoidance note as `soundex`/`metaphone`
above. Empty input (or input with no ASCII letters) → `("", "")`.

```python
tors.double_metaphone("jumped")
# ('JMPT', 'AMPT')
```

## `tors.nysiis`

```python
def nysiis(text: str) -> str: ...
```

The NYSIIS code (New York State Identification and Intelligence System,
1970), via `rphonetic`'s strict commons-codec variant (codes capped at 6
characters). A Soundex successor with better first-letter and vowel
handling. Same scope/pre-filter/panic-avoidance note as `soundex`; the
filter additionally keeps NYSIIS keys pure ASCII, since the crate's own
clean step would otherwise let accented letters through into the code
itself. Empty input (or input with no ASCII letters) → `""`.

```python
tors.nysiis("Washington")
# 'WASANG'
```

## `tors.daitch_mokotoff`

```python
def daitch_mokotoff(text: str) -> list[str]: ...
```

The Daitch-Mokotoff Soundex codes (1985), via `rphonetic`'s port of
Apache Commons Codec with branching enabled: 6-digit codes designed for
Central/Eastern European surnames, the standard of Jewish-genealogy
surname matching, distinguishing sounds (guttural vs. sibilant) classic
Soundex conflates. Returns a list, not a single string: the rule table
branches on ambiguous transliterations, so one name can legitimately
encode to several codes; two names match if any of their code lists
intersect. Each code is padded to 6 digits, so input with no encodable
letters yields `["000000"]`, not `""`. Same
scope/pre-filter/upstream-panic-avoidance note as `soundex`.

```python
tors.daitch_mokotoff("Peters")
# ['734000', '739400']
```

## `tors.refined_soundex`

```python
def refined_soundex(text: str) -> str: ...
```

A Soundex variant with a finer-grained letter-to-digit mapping table
than classic Soundex (more consonant classes distinguished, at the
cost of a longer, uncapped code rather than Soundex's fixed
letter-plus-three-digit shape). A distinct mapping, not a
formatting variant of `tors.soundex` (confirmed: `"Robert"` encodes
differently under each). Shares Soundex's exact upstream panic bug
(confirmed directly against the raw crate: `RefinedSoundex::default()
.encode("José")` panics with an out-of-bounds table index), so it
carries the same ASCII-letters pre-filter. Empty input (or input with
no ASCII letters) → `""`.

```python
tors.refined_soundex("Robert"), tors.refined_soundex("Rupert")
# ('R901096', 'R901096')
```

## Random generation (`random_string` / `random_hex` / `random_b62` / `random_b64url` / `uuid4` / `uuid7`)

The universally hand-rolled helpers — token hex, urlsafe tokens, base62 ids,
UUIDv4/v7 — as fast GIL-free tors primitives. The Python incumbents (`secrets`,
`uuid`, `uuid_utils`) hold the GIL through their formatting passes; tors runs
the whole draw-plus-sample/format pass under one `py.detach`.

**Length-first, uniformly.** Every token spelling takes the output length
directly — "I want a base62 id X characters long" is the whole call, which is
how backend callers actually think about ids, keys, and tokens (the
maintainer's framing, and the reason `random_hex` and `random_b64url` were
moved off their byte-count spellings). `random_hex(32)` is a 32-character hex
key; `random_b62(22)` is a 22-character id; `random_b64url(43)` is a
43-character urlsafe token; `random_string(n, alphabet)` is n characters of
whatever alphabet you carry. All four are ONE char-sampling engine:
`random_hex`/`random_b62`/`random_b64url` are exactly `random_string` over
their fixed alphabets (pinned as literal equality in `tests/test_random.py`).
The uuids are the family's other engine — bit-structured byte fills handed to
the uuid crate's builders — because a UUID is a field layout, not a string
length.

**The security contract, stated first because it is the one way to misuse this
family.** Two spellings, never interchangeable:

- **Unseeded (the default)**: fresh bytes from the operating system's CSPRNG
  on every call — `getrandom`/`getentropy` through `rand`'s `SysRng`, drawn
  per call. There is no process or thread RNG state anywhere in tors, so a
  `fork()` child cannot inherit and replay a parent's stream — fork-safe,
  matching stdlib `secrets`' own per-call semantics exactly. This is the
  spelling safe for keys, tokens, and secrets.
- **Seeded (`seed=`)**: a deterministic ChaCha20 stream keyed by the seed.
  The output is a pure function of (seed, arguments), **fully predictable
  from the seed** — a reproducible-test/fixture tool, **NEVER safe for
  secrets, keys, or tokens**: any adversary who learns the seed can
  reproduce the stream (and 64-bit seeds are brute-forceable). A seeded
  stream replays exactly across processes, threads, and forks by design —
  same seed, same output — which is why it is never safe for secrets.
  rand_core's
  own docs say the same about the derivation ("not suitable for
  cryptography ... the input size is only 64 bits"). Use the unseeded
  spelling for anything an adversary must not guess.

The seeded mode is deterministic cross-platform (ChaCha20 plus Lemire
sampling plus the crate formatters are platform-independent arithmetic), so
seeded outputs are safe to pin as test fixtures; `tests/test_random.py`
pins them two ways — against committed literals, and against an
independent Python re-implementation of the documented construction
(rand_core's PCG32 seed derivation, the RFC 8439 ChaCha block, Lemire's
nearly-divisionless draw).

Sampling has **no modulo bias**: all four token spellings (the
`random_string` engine and its hex/b62/b64url delegations) draw alphabet
indices with Lemire's nearly-divisionless method (reject exactly the draws
whose product low-half falls below `2^64 mod n`, leaving every output the
same number of preimages — uniform by construction; a plain `x % n` does not
have this property). The uuids sample raw bytes, uniform by construction.
The committed goldens pin determinism (same seed, same output), never
unbiasedness on their own — a modulo transcription reproduces short
goldens without ever hitting its < 2^-58-per-draw rejection region; the
unbiasedness claim is owned by the 300k-draw chi-square/exact-count pins
in `tests/test_random.py` (whose digests a `%` transcription fails in
full) and the crate-side reject-path unit.

Errors follow the repo taxonomy, uniformly across the four token spellings:
a negative `length` raises `ValueError` naming the parameter and the accepted
form; an empty alphabet raises `ValueError`; non-`str` alphabet and non-`int`
length raise `TypeError`, as does a `seed` that is neither `None` nor int-like
(an `int` instance — bools and `IntEnum`s ride along — or any `__index__`
object: the same int-like convention `length` and every size param in the
crate accept; an `__index__` that itself raises surfaces its own error); an
alphabet holding
lone surrogates raises `UnicodeEncodeError` (the repo-wide str contract).
`0` is legal everywhere and returns `""` (`secrets.token_hex(0)`'s own
shape). There is no size cap inside the argument: `length` is `Py_ssize_t`
(2^63 - 1 on 64-bit — anything wider raises `OverflowError` at extraction),
and memory is the only bound inside that — a catchable `MemoryError`: an
impossible length is refused before any allocation is attempted
(`try_reserve`), the exact shape `'x' * n` and `secrets.token_hex(n)` give
for the same request — never a process abort.

No `tors.aio` twins: these are fast CPU/syscall calls, not the
detached-transform input class the async surface exists for
([Async use](async.md)).

```python
len(tors.random_hex(32))          # the unseeded spelling: fresh OS draw
# 32                                # every call — never a pinned literal

tors.random_hex(32, seed=42)      # the deterministic spelling: pin it in tests
# '861225d7151bf9b14a3617ab9b534d19'
```

### `tors.random_string`

```python
def random_string(length: int, alphabet: str, *, seed: int | SupportsIndex | None = None) -> str: ...
```

`length` characters sampled uniformly (Lemire, no modulo bias at any
alphabet size) from any non-empty `alphabet` str, in one GIL-released pass.
Multibyte characters are sampled as characters: the output is always exactly
`length` characters over the alphabet's own characters.
Duplicate characters are weighted, not deduplicated — each position is an
independent draw over the alphabet's character positions, so `"aaab"`
yields `a` with probability 3/4: dedupe the alphabet first for
uniform-over-distinct-characters. Sampling is over Unicode scalar values,
not grapheme clusters: a combining mark in the alphabet samples
independently of its base character. The alphabet is materialized fresh on
every call (no cross-call cache, by the fork-safe no-state discipline);
cost is O(alphabet) to materialize plus O(length) draws. Bulk callers
reusing one huge alphabet across many calls should prefer the
stdlib. The only size ceiling is the argument itself (`Py_ssize_t`) and
memory beyond it (`u64`-based sampling handles any alphabet a `str` can
hold).

```python
tors.random_string(12, "abcdef", seed=42)
# 'dcabacecacae'
```

### `tors.random_hex`

```python
def random_hex(length: int, *, seed: int | SupportsIndex | None = None) -> str: ...
```

`length` lowercase hex characters — exactly
`random_string(length, "0123456789abcdef")`, one engine — the hex-key
spelling, by output length: a 32-char key is `random_hex(32)`.

Odd lengths are legal and first-class: a 31-char hex id is a real shape, and
`random_hex` produces it directly (the old byte-count spelling could not ask
for it at all). Even lengths are what digest-shaped keys want — every 2
characters are exactly one byte, so `random_hex(2 * n)` is byte-exact
material. `secrets.token_hex(n)` and `random_hex(2 * n)` are the same uniform
distribution over 2n-char hex strings — different draws, never different
contracts; the `2 *` is the whole mapping (the stdlib thinks in bytes, this
spelling in characters).

```python
tors.random_hex(32, seed=42)
# '861225d7151bf9b14a3617ab9b534d19'
```

### `tors.random_b62`

```python
def random_b62(length: int, *, seed: int | SupportsIndex | None = None) -> str: ...
```

Exactly `random_string(length, BASE62_CHARS)` — one engine, delegated — over
`[0-9A-Za-z]`: the URL-safe, case-sensitive, human-transcribable id
spelling.

```python
tors.random_b62(22, seed=0)
# '1yrBtE6FUlG59Zjj3K2vVn'
```

### `tors.random_b64url`

```python
def random_b64url(length: int, *, seed: int | SupportsIndex | None = None) -> str: ...
```

`length` characters uniform over the 64-character RFC 4648 §5 urlsafe
alphabet (`A-Za-z0-9-_`; `+` and `/` never), every position unconstrained —
exactly `random_string(length, B64URL_CHARS)`, one engine. The
opaque-token spelling: a 43-char urlsafe token (the JWT-signature shape) is
`random_b64url(43)`, and `secrets.token_urlsafe(32)` formats into the same
43-character length class.

**The boundary, stated honestly: this is the token contract, NOT "a valid
base64 encoding of N random bytes."** An encoding's final character is
constrained (an encoding of 32 bytes can only ever show 16 distinct final
characters at length 43 — the final char carries the final byte's low 4
bits, shifted into place; the 31-byte encoding is the 4-distinct case, its
final char carrying just the low 2 bits; this spelling shows all 64), and
lengths that are not valid base64 output lengths (41, 45, ...) are legal
here — a uniform token has no alignment constraint. There is no `padded=`
parameter: padding is an encoding concept, not a token concept, and `=`
never appears. Callers who want encodable random material should take
`random_hex` of even length — byte-exact via hex.

```python
tors.random_b64url(43, seed=7)
# 'Bi8SLaf0s_a4pi-vqthbTaOstZjDweDcEC5hW7S_CNp'
```

### `tors.uuid4`

```python
def uuid4(*, seed: int | SupportsIndex | None = None) -> str: ...
```

An RFC 4122 version-4 UUID string (36 chars, lowercase, hyphens at
8/13/18/23) from one 16-byte entropy fill — the stdlib `uuid.uuid4()`
spelling, GIL-released, with the family's optional deterministic mode.
Uniqueness is probabilistic (122 random bits), the same guarantee
`uuid.uuid4()` carries.

```python
tors.uuid4(seed=42)
# '7848b5d7-11bc-4883-9963-17a3f9c90269'
```

### `tors.uuid7`

```python
def uuid7() -> str: ...
```

An RFC 9562 version-7 UUID string: 48-bit Unix-epoch milliseconds + version
7 + variant + 74 random bits (12-bit `rand_a` + 62-bit `rand_b`) from one
OS draw — the sortable-id spelling. **No `seed=` parameter, by design**: the
timestamp is external state, so a seeded uuid7 would still vary with the
clock — the deterministic tool is `uuid4(seed=...)`.

**The uniqueness boundary, stated honestly**: probabilistically unique
(birthday bound over 74 random bits within a millisecond, distinct
timestamps across milliseconds), **NOT counter-monotonic**. Two calls within
one millisecond are ordered by their random bits, not by call order; a
backwards clock step flows straight into the timestamp. `uuid_utils`'
strict-monotonic counter is a different product promise — its engine keeps
process-local counter state (and pays no syscall per call, which is why it
benchmarks faster; see [Performance](performance.md)), where tors draws
fresh OS entropy per call for the same fork-safety the rest of this family
carries. The caller-visible contract is the timestamp itself:

```python
u = tors.uuid7()
u
# '01a09927-e261-7153-8d74-283f6d488162'
int(u[:8] + u[9:13], 16)  # the call's Unix epoch milliseconds
# 1789275923041
```

### `tors.uuid4_bytes` / `tors.uuid7_bytes`

```python
def uuid4_bytes(*, seed: int | SupportsIndex | None = None) -> bytes: ...
def uuid7_bytes() -> bytes: ...
```

The uuids' 16 raw bytes — the same buffers `uuid4`/`uuid7` format, version
and variant fields set, **no canonical formatting** — because the surveyed
consumers re-wrap the canonical str back into bytes anyway: id-assignment
call sites construct `UUID(bytes=...)` from the str's decoded bytes, and
timestamp slicing takes `.hex()[:12]`. The str spellings force those sites
into a format-then-reparse roundtrip (36-char format, hyphen strip, hex
re-decode); the bytes spellings are one native draw and the field layout,
no roundtrip:

```python
u = uuid.UUID(bytes=tors.uuid7_bytes())  # the re-wrap shape, native
u.version, u.variant
# (7, RFC_4122)

tors.uuid7_bytes().hex()[:12]  # the timestamp-slice shape
# '01a09927e261'               # the call's Unix epoch milliseconds, hex
```

Contracts: `uuid4_bytes(seed=s)` yields exactly the 16 bytes whose
canonical hyphenated form is `uuid4(seed=s)` — one construction, two return
spellings, pinned as literal equality in `tests/test_random.py` (the seeded
bytes are pure functions of the seed, pinned against the same independent
oracle). `uuid7_bytes()[:6]` big-endian is the call's Unix-epoch
milliseconds (`int.from_bytes(b[:6], "big")` — the `u[:8] + u[9:13]`
field's own bytes), the same 5-second clock tolerance `uuid7`'s timestamp
contract carries. The seed contract and security warning are `uuid4`'s own
(any int-like, reduced mod 2^64; a seeded stream is fully predictable —
never for secrets), and `uuid7_bytes` takes no `seed=` for `uuid7`'s own
reason. Fixed 16 bytes always: there is no length argument, so the token
spellings' memory bound does not exist here. No `tors.aio` twins (the
family's own rule: fast CPU/syscall calls).

## `tors.first_invalid_charset`

```python
def first_invalid_charset(
    items: Sequence[str], *, first: str | None = None, rest: str
) -> int: ...
```

Batch codepoint-set validation for identifier-style rules, one GIL-released
pass per batch: the index into `items` of the first item not built entirely
from the caller's two sets — `first` the set of codepoints allowed at
position 0, `rest` the set allowed at every position after it (and at
position 0 too when `first` is `None`, the uniform spelling: one set
everywhere) — or `-1` when every item passes. An empty batch answers `-1`
even under spellings where every item would offend (`first=""`,
`rest=""`): vacuously valid, no items to offend. An empty item is an offender,
wherever it sits. `first=""` allows nothing at position 0 (every item
offends); `rest=""` allows nothing after position 0 (under the uniform
spelling every item offends; with a non-empty `first`, only single-codepoint
items drawn from `first` can pass). The scan short-circuits at the first
offender — no promise about work done past it, though the argument walk does
validate the whole sequence up front (a bad entry anywhere raises at the
boundary, past a first offender or not). The answer is always an item index,
never a position within an item. The argument walk is bounded, the same DoS
backstop `content_hash`'s protocol walk carries: a sequence that yields past
the walk's ceiling (1M items; legitimate batches sit orders of magnitude
below it) aborts with a `ValueError` naming nothing, instead of holding the
GIL while an unbounded `__iter__` (never trusted: the walk iterates, it does
not consult `len`) grows the batch until the process dies.

The sets are **data, not patterns**: plain strings of permitted codepoints,
membership per codepoint (never per byte; duplicate codepoints in a spelling
are harmless and their order is irrelevant). No ranges, no escapes, no
classes — an `^[a-z_][a-z0-9_]*$`-style rule is spelled by listing the
codepoints — and no Unicode-category classes (`\w`), which would need
property tables: the charter boundary already drawn for lexical data
([design and scope](design.md)). A rule that needs `\w` is not expressible;
a rule that needs specific codepoints is, whatever their script.

Membership is per scalar value, with no normalization: precomposed `é`
(U+00E9, one codepoint) and decomposed `e` + U+0301 (two codepoints) are
different inputs and get different verdicts — `first_invalid_charset(["é"],
rest="é")` is `-1` while `first_invalid_charset(["é"], rest="é")`
is `0`, correctly per the per-codepoint engine. When NFC and NFD forms
must agree, normalize (`tors.normalize` / `tors.nfc`) before validating.
Normalization does not fold confusables (visually similar but distinct
codepoints, e.g. Latin A vs Cyrillic А, stay distinct under NFC); allow-list
exactly the codepoints you mean.

Membership is per codepoint, not per grapheme cluster: a ZWJ family emoji
(5 codepoints), a flag pair (2 regional indicators), or a base letter plus
a combining mark (2 codepoints) each pass only when every constituent
codepoint is in the set — one grapheme can still offend.

**Batch-only by design, and honestly so.** The motivating consumer (an
enqueue path) validates identifier-shaped strings with anchored regexes at
84–950 ns per call, each under a single `py.detach` round trip — so a
per-item tors call (~0.25 µs measured, against ~0.08 µs for one compiled
regex match) is *slower* than the regex it would replace. The win exists
only when one call covers the batch: one detach, one pass over all items.
Measured on the dev box (min-of-7): the crossover is at single-digit item
counts (~2x at a 10-item batch), ~5x at 100 items (2.0 µs vs the per-item
regex loop's 9.7 µs), ~7x at 1000 (14.0 µs vs 96.7 µs). The Rust core alone
measures ~64 ns fixed (the two set builds) plus ~5.4 ns per item
(post-`#[inline]` band, `first_invalid_charset` group, `benches/search.rs`).
Do not call this once
per string; call it on the batch.

```python
import string

ident_first = string.ascii_letters + "_"
ident_rest = ident_first + string.digits
tors.first_invalid_charset(["job_42", "queue_eu", "9bad"], first=ident_first, rest=ident_rest)
# 2   ("9bad": a digit is not allowed at position 0)
tors.first_invalid_charset(["job_42", "queue_eu"], first=ident_first, rest=ident_rest)
# -1  (every item passes)
tors.first_invalid_charset(["worker:01", "tag name"], rest=ident_rest + "-:.")
# 1   (first=None: one set everywhere; "tag name" carries a space)
```

Argument contract: `items` is a sequence of `str` — a `list`, a `tuple`, or
any `Sequence` (a bare `str` raises `TypeError`, as do non-sequences: dict,
set, generators, scalars; a non-`str` entry raises `TypeError`); `first` and
`rest` must be exactly `str`, both keyword-only, `rest` required, `first`
defaulting to `None`; lone surrogates raise `UnicodeEncodeError` at the
argument boundary (the standard str-in boundary, paid by every item and both
set arguments). Error precedence on both-bad calls is pyo3 left-to-right
extraction order: `first` beats `rest`, and set-argument conversion errors
beat the items-walk entry errors. The contract is proven against a pure-Python membership-loop
oracle plus the equivalent anchored regexes rebuilt from the same set halves
over hypothesis-generated inputs (tests/test_first_invalid_charset.py).

GIL model: one GIL-held walk of the items sequence (the standard str-in
borrow class, O(items) handles; the one-time O(input) UTF-8 materialization
applies per non-ASCII item object on first extraction, so a batch of
never-before-touched non-ASCII items holds the GIL for that
materialization — unmeasured for this function: no dedicated non-ASCII cell,
same str-in materialization class as every other function), then the set builds and
the whole batch scan under one `py.detach`, then a single int return — no
marshalling class at all. The set builds are O(set) over the ASCII spelling
plus O(set log set) over the non-ASCII tail (sort + dedup, inside the
detach): negligible for the few-dozen-codepoint ASCII rules this validator
exists for (the ~64 ns fixed band above, which includes both per-call set
builds — hoist huge set spellings to module constants: define once, reuse
the same string), a real sort for a 10k-codepoint
non-ASCII spelling whose sort cost is deferred (correctness pinned,
unmeasured beyond the ASCII band). At realistic batch sizes the whole call sits far under
the 10 ms ping floor, so the GIL cell is ceiling-only (the `utf8_is_valid`
class), pinned in tests/test_gil_release.py. The core is a trivial one-pass
membership walk (one-bit-per-codepoint ASCII mask plus a sorted non-ASCII
tail; no index arithmetic, no `unsafe`), which is why it ships no
cargo-fuzz target: the hypothesis differentials over arbitrary Unicode
cover its input space. The Rust core band is the one above — ~64 ns fixed
(the two set builds) plus ~5.4 ns per item, post-`#[inline]`
(`first_invalid_charset` group, `benches/search.rs`).

### Building rejection messages: `tors.first_invalid_offender`

```python
def first_invalid_offender(
    items: Sequence[str], *, first: str | None = None, rest: str
) -> tuple[int, int, str] | None: ...
```

The integration survey's finding made the detail a function: the
consumer's rejection UX names the losing CHARACTER and POSITION (its
per-character messages), and an item index alone cannot. The offender
spelling is the same scan answering that question: it returns
`(item_index, char_position, offending_char)` for the first offending
item's FIRST offending position, `None` when every item passes.

- `char_position` is a **codepoint index** within the item — the family's
  data model is codepoints (membership is per codepoint), so positions
  count codepoints, never UTF-8 byte offsets: in `"🦀x"` the `x` sits at
  position 1 (its byte offset would be 4). `offending_char` is that
  codepoint as a 1-char `str`, a 4-byte astral codepoint included.
  `char_position` may land inside a grapheme cluster — the flag-partial
  `(0, 1, "🇷")` under `rest="🇫"` is one grapheme but offends at codepoint
  1 — so do not slice the item at that position for display (it would split
  the grapheme); build messages from `(item, char)`, which the tuple already
  carries.
- **The empty item reports `(i, 0, "")`**: an empty item is an offender
  with no codepoint at position 0 to name, so the char field is empty
  exactly when the item is — a message builder branches on it.
- The consistency invariant with the int spelling is structural — the
  Rust core's ONE scan returns the stop detail and each spelling projects
  it — so `first_invalid_offender(...)` is `None` exactly when
  `first_invalid_charset(...)` answers `-1`, and when not `None` the
  tuple's first field IS the int spelling's answer. The differential
  battery pins it against the reference oracle extended to return the
  detail (tests/test_first_invalid_charset.py).
- A `== -1` / `!= -1` test ported from the int spelling does not
  transfer: a tuple never equals `-1`, so an `!= -1` invalidity guard
  fires on every batch and an `== -1` validity guard never does, both
  silently. The clean spelling is `is None` / `is not None`, pinned on
  both branches (clean AND offending) in tests/test_first_invalid_charset.py.

```python
import string

queue_first = string.ascii_letters + string.digits + "_"
queue_rest = queue_first + ".-"
names = ["jobs_eu", "foo:eu", "queue_us"]

offender = tors.first_invalid_offender(names, first=queue_first, rest=queue_rest)
# (1, 3, ":")   ("foo:eu": ":" is not allowed at position 3)

def rejection(names, offender):
    if offender is None:
        return None
    item, position, char = offender
    if not char:  # the empty item: no offending character to name
        return f"queue name {names[item]!r} is invalid: it is empty"
    return f"queue name {names[item]!r} is invalid: {char!r} at position {position} is not allowed"

rejection(names, offender)
# "queue name 'foo:eu' is invalid: ':' at position 3 is not allowed"
```

The argument contract is the int spelling's exactly — the same shared
walk, so every boundary refusal (a bare `str`, non-sequences, non-`str`
entries, non-`str` `first`/`rest`, lone surrogates; the
walk-validates-the-whole-list-first precedence) raises the same exception
with the byte-identical message, pinned by raising both spellings on the
same bad input and comparing them. Error precedence on both-bad calls is
pyo3 left-to-right extraction order: `first` beats `rest`, and set-argument
conversion errors beat the items-walk entry errors. No new error classes.

One engine, one scan, and the int path pays nothing for the detail: the
walk stops at the first offending codepoint, and at that stop point it
already holds the position and the codepoint — the detail is free by
construction, the only addition to the shared walk being the position
counter (one integer add per codepoint, a dead field in the int
projection). The scan is `#[inline]`, so each projection compiles away
the fields it drops: without the inline the multi-word stop state
crosses a call boundary and the int spelling paid ~10% on the criterion
group's small cells for detail it discarded (measured); with it the band
is back — the cells above are the post-extension numbers. The int
spelling's performance cells (the wall race, the criterion group, the
GIL ceiling cell) carry the family's contract unchanged, and this
spelling adds no cells of its own: same engine, same walk, same
one-detach batch pass, the only delta being the return — one small
tuple, built only when an offender is found.

### Common alphabets

The scope question, answered up front: *is it worthwhile adding any other
charset validators — b62, b64, hex, UUID?* No new validators. Named wrapper
functions (`is_valid_b62`, `is_valid_b64url`, ...) would each delegate to
the same core — N wrappers of zero performance gain, pure API surface and
maintenance cost — so the generic `first_invalid_charset` stays the single
engine. What *is* worth shipping is the data: the alphabets long enough
that re-spelling them at every call site invites silent transcription
errors (a wrong 62-character set still validates *something*). Those ship
as pinned module constants — data, not code:

| constant | alphabet | length | for |
|---|---|---|---|
| `tors.CHARSET_B62` | `0-9 A-Z a-z` | 62 | base62 ids |
| `tors.CHARSET_B64URL` | `A-Z a-z 0-9 - _` — RFC 4648 §5, **unpadded** | 64 | JWT segments, url-safe tokens |
| `tors.CHARSET_HEX_LOWER` | `0-9 a-f` | 16 | lowercase hex digests |
| `tors.CHARSET_HEX_UPPER` | `0-9 A-F` | 16 | uppercase hex digests |
| `tors.CHARSET_HEX_MIXED` | the 22-codepoint union of the two hex alphabets | 22 | case-insensitive hex digests |

The `first=None` uniform spelling (one set at every position) makes each
constant a single argument:

```python
ids = ["7xK9mQ2pZv", "0Zz8", "bad!"]
tors.first_invalid_charset(ids, rest=tors.CHARSET_B62)
# 2   ("bad!": "!" is outside the base62 alphabet)
segments = ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0="]
tors.first_invalid_charset(segments, rest=tors.CHARSET_B64URL)
# 1   (the second segment is padded — the OUT case below)
```

Three shapes are deliberately OUT, each for a structural reason:

- **Standard/padded base64.** The `=` padding is positionally structured —
  terminal only. A flat charset cannot express "positions `0..len-2` from
  the alphabet, position `len-1` optionally `=`", and a charset that
  admitted `=` would wrongly accept mid-string padding. `tors.b64_decode`
  IS the strict base64 validator — decode-as-validation, which raises on
  misplaced padding, wrong lengths, and non-alphabet codepoints alike, is
  the right tool. That is why `CHARSET_B64URL` is the unpadded alphabet
  and the padded segment above is an offender, not a pass.
- **UUID.** The hyphens at fixed positions 8/13/18/23 are structure, not
  charset; `first_invalid_charset` cannot express them. There is no
  strict UUID validator in this release — hyphens are structure,
  tracked on the uuid7-helpers branch — not a flat alphabet.
- **Digits.** `"0123456789"` is trivially spelled with zero typo risk; not
  worth a name.

The constants' contents are contract, pinned byte-exact with the
length/uniqueness/subset algebra that makes the family coherent
(tests/test_first_invalid_charset.py); the stub carries their type (`str`)
and is held to `tors.__all__` by the same drift guard as every function
(tests/test_pyi_drift.py).

## Module data: `tors.CHARSET_B62` / `tors.CHARSET_B64URL` / `tors.CHARSET_HEX_LOWER` / `tors.CHARSET_HEX_MIXED` / `tors.CHARSET_HEX_UPPER` / `tors.KEY_FAMILIES` / `tors.AUTH_HEADER_SCHEMES` / `tors.PII_RULES_*` / `tors.SECRET_RULES_*` / `tors.LOG_RULES_*`

```python
tors.CHARSET_B62: str
tors.CHARSET_B64URL: str
tors.CHARSET_HEX_LOWER: str
tors.CHARSET_HEX_MIXED: str
tors.CHARSET_HEX_UPPER: str
tors.KEY_FAMILIES: tuple[str, ...]
tors.AUTH_HEADER_SCHEMES: tuple[str, ...]
tors.PII_RULES_DEFAULT: tuple[PiiRuleName, ...]
tors.PII_RULES_STRUCTURED: tuple[PiiRuleName, ...]
tors.PII_RULES_ALL: tuple[PiiRuleName, ...]
tors.SECRET_RULES_DEFAULT: tuple[SecretRuleName, ...]
tors.SECRET_RULES_ALL: tuple[SecretRuleName, ...]
tors.LOG_RULES_DEFAULT: tuple[LogRuleName, ...]
tors.LOG_RULES_ALL: tuple[LogRuleName, ...]
```

Fourteen published module data constants: the five pinned alphabets the
batch validators consume, the canonical key-family tuple the credential
scrubber consumes, the known HTTP authentication scheme table
(`AUTH_HEADER_SCHEMES`) documented under `scrub_log_text`, and the seven
rule presets documented under
`scrub_pii` (`PII_RULES_DEFAULT`, `PII_RULES_STRUCTURED`,
`PII_RULES_ALL`), `scrub_secrets` (`SECRET_RULES_DEFAULT`,
`SECRET_RULES_ALL`), and `scrub_log_text` (`LOG_RULES_DEFAULT`,
`LOG_RULES_ALL`). They are data, not functions, on purpose
(the [Common alphabets](#common-alphabets) subsection under
`first_invalid_charset` records the scope decision): named per-alphabet
validator wrappers would each delegate to the same core for zero
performance gain, so the constants kill the only real friction, the
transcription risk of re-spelling a 62-character alphabet (a wrong
62-character set still validates *something*) or re-enumerating a
closed family set by hand, at every call site. Being data, they carry
no argument contract, no GIL story (nothing runs), and no `tors.aio`
twin (`aio` wraps functions; a constant read is not a call to hide).
All fourteen sit in `tors.__all__`, and the stub is held to it by the same
drift guard as every function (`tests/test_pyi_drift.py`).

The five alphabets are plain `str` literals defined in the package's
`__init__.py`, and their CONTENT is contract, pinned byte-exact in
`tests/test_first_invalid_charset.py`; the stub carries the type only,
so the live module stays the single spelling of each alphabet:

```python
import tors

tors.CHARSET_B62
# '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
tors.CHARSET_B64URL
# 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
tors.CHARSET_HEX_LOWER
# '0123456789abcdef'
tors.CHARSET_HEX_UPPER
# '0123456789ABCDEF'
tors.CHARSET_HEX_MIXED
# '0123456789abcdefABCDEF'

(len(tors.CHARSET_B62), len(tors.CHARSET_B64URL),
 len(tors.CHARSET_HEX_LOWER), len(tors.CHARSET_HEX_MIXED), len(tors.CHARSET_HEX_UPPER))
# (62, 64, 16, 22, 16)
```

`CHARSET_B64URL` is RFC 4648 §5's url-safe alphabet, UNPADDED: `=` is
positionally structured, not a codepoint a flat charset can admit
(b64_decode is the strict base64 validator; the Common alphabets
subsection has the full reasoning). `CHARSET_HEX_MIXED` is the
22-codepoint union of the two hex spellings, for validators that must
accept either case. Membership is per scalar codepoint with no
normalization, order and duplicates in a spelling irrelevant. Each
constant feeds `first_invalid_charset`/`first_invalid_offender` as the
`rest=` set (or `first=` for position 0); the uniform `first=None`
spelling makes it a single argument:

```python
import tors

digests = ["487f5cc2c45cc57e638d9fce8c33d95c", "487F5CC2C45CC57E638D9FCE8C33D95C"]
tors.first_invalid_charset(digests, rest=tors.CHARSET_HEX_LOWER)
# 1    (the uppercase digest offends the lowercase alphabet)
tors.first_invalid_charset(digests, rest=tors.CHARSET_HEX_MIXED)
# -1   (both pass the case-insensitive union)
```

`KEY_FAMILIES` is different in one respect: it is exported from the
Rust core, built from the same single source (`pii_impl`'s
`KEY_FAMILY_NAMES`) the `api_keys` scanner's grammar table and the
`families=` unknown-name error are spelled from, so the tuple, the
accepted names, and the error message cannot drift apart. It is the
key-family names in the `KeyFamily` discriminant order:

```python
import tors

tors.KEY_FAMILIES
# ('openai', 'anthropic', 'google', 'fireworks', 'modal', 'github',
#  'minted', 'jwt', 'aws', 'xai', 'gcp_oauth', 'pem', 'azure', 'gitlab',
#  'airtable', 'sendgrid', 'webhook_secret', 'huggingface', 'groq',
#  'npm', 'pypi', 'slack', 'stripe')
tuple(f for f in tors.KEY_FAMILIES if f != "jwt")[:3]
# ('openai', 'anthropic', 'google')
```

Its consumer is `scrub_pii`/`scrub_pii_report`'s `families=` parameter
(see that section's Key-family selection): `families=None` is every
family this version knows, the set grows when new families land
(semver-visible, so stability-seeking callers list names explicitly),
and an unknown name is refused with an error that names the accepted
set, which is the tuple itself:

```python
import tors

tors.scrub_pii("ssn 123-45-6789", families=["ssn"])
# ValueError: families must be one of ('openai', 'anthropic', 'google', 'fireworks', 'modal', 'github', 'minted', 'jwt', 'aws', 'xai', 'gcp_oauth', 'pem', 'azure', 'gitlab', 'airtable', 'sendgrid', 'webhook_secret', 'huggingface', 'groq', 'npm', 'pypi', 'slack', 'stripe'), not "ssn"
```

## `tors.__version__`

The installed distribution's version, read once at import from its
metadata (`importlib.metadata.version("tors")`, the same source
`pip`/`uv` report, so they cannot disagree; pinned by
`tests/test_package_version.py`). It is never a second literal in the
source that release tooling cannot bump. Where the distribution
metadata is absent (a source tree imported off-path) it answers
`"unknown"` rather than lying. Declared on the typed surface as plain
`str` (the value is import-computed, not a constant the stub could
lie about).

```python
import tors

tors.__version__
# '0.15.1'
```

## `tors.documents`

Document-format extraction: PDF, the office and text formats (doc/docx, xls/xlsx,
ppt/pptx, rtf, odt/ods/odp, epub, csv/tsv), Outlook `.msg` messages, WebVTT and SRT
transcripts, and HTML, converted
to GitHub-Flavored Markdown or plain text, with native work GIL-released on every call,
the same discipline as every function above. Beyond conversion, the [`document_structure`](#torsdocumentsdocument_structure)
probe serves the office/ODF/html/msg/transcript families' parse trees: the structure surface for
docx/xlsx/pptx/odt/ods/odp/html/msg/vtt/srt; [`document_images`](#torsdocumentsdocument_images)
extracts bounded per-placement embedded images from XML OOXML packages and
inline HTML `data:image/*` elements (PDF image handles and bytes are
[`page_images`](#torsdocumentspage_images)); PDF's structure answer is `page_geometry`/`page_layout`/`page_tables`,
its per-page content surfaces are
[`pdf_page_markdown`](#torsdocumentspdf_page_markdown),
[`pdf_page_text`](#torsdocumentspdf_page_text),
[`page_images`](#torsdocumentspage_images), and
[`page_text_chars`](#torsdocumentspage_text_chars), and its navigation and
form surfaces are [`pdf_outlines`](#torsdocumentspdf_outlines) (bookmarks)
and [`pdf_form_fields`](#torsdocumentspdf_form_fields) (AcroForm terminal
fields and widgets), while
[`PdfDocument`](#torsdocumentspdfdocument) opens one PDF once for repeated reads across those
surfaces. For web pages, the
[`html_title`](#torsdocumentshtml_title) / [`html_extract`](#torsdocumentshtml_extract)
pair answers the title plus the boilerplate-stripped markdown (`exclude_tags=`,
[`HTML_BOILERPLATE_TAGS`](#torsdocumentshtml_boilerplate_tags)) from one read,
`html_extract(..., main_content=True)` selects the primary article body, and
[`html_links`](#torsdocumentshtml_links) extracts clickable links with
optional base URL resolution. Over page text
you already hold, [`detect_page_furniture`](#torsdocumentsdetect_page_furniture) finds the
running headers and footers repeated across pages and strips them exactly.

This surface ships in a second wheel: `pip install tors[documents]`. The base `tors`
wheel re-exports it as `tors.documents` (an `ImportError` with the install hint fires
when the payload is absent), and the payload (`tors-documents`) is version-locked to
`tors`: same number, released together. The split is weight discipline: the engines
live in `tors-core` behind the cargo feature `documents`, default OFF, so the base
build compiles none of them; only the payload wheel does.

The split is also the lazy-import design, and the laziness is measured (fresh
processes, `/proc/self/status` `VmHWM`): a bare `python` peaks at
11.9 MB; `import tors` at 14.7 MB, with `tors.documents` absent from `sys.modules`
(the base wheel carries no engine code at all, so the import has nothing to touch;
a subprocess gate in the suite pins the absence); `import tors.documents` at
18.7 MB despite every engine being compiled into the one payload `.so`, by
demand paging: the engine code pages only materialize as conversions first run. You
pay nothing for documents unless you install and import them.

The engines are chosen per format family by head-to-head measurement (the
`.msg` row is the crate's own reader, since no third-party engine in the tree
reads MS-OXMSG). The comparison and its fixtures are documented in the
`documents_impl` crate docs, and the suite that pins them is
`tests/test_documents_engines.py`:

| format family | engine | why (measured) |
|---|---|---|
| PDF | pdf_oxide 0.3.78 | two-column layouts come back as separate reading-order blocks (not interleaved), `/Link` annotations render as `[text](uri)`, heading detection on |
| HTML | html-to-markdown-rs 3.19.1 | drops `<script>`/`<style>` by construction (the disqualifying failure of the alternatives, which leak CSS/JS text into the body); padded GFM tables, indented nested lists, clean code fences |
| office + text (doc/docx, xls/xlsx, ppt/pptx, rtf, odt/ods/odp, epub, csv/tsv) | anydoc 0.2.5 | renders style-based docx headings and list markers that office_oxide drops entirely; covers rtf/odt/epub/csv, which office_oxide cannot read at all |
| Outlook `.msg` | the crate's own MS-OXMSG reader | no engine in the tree reads MS-OXMSG, and the format shares the OLE magic with the legacy office containers: the bounded CFB/MAPI reader (codepage/UTF-16LE decoding, bounded LZFu/MELA decompression) is the lane `auto` routes, and the forced third-party backends are capability refusals |
| WebVTT / SRT (`.vtt`/`.srt`) | the crate's native transcript parser (`src/documents_impl/vtt.rs`) | pure safe Rust, zero DOM, zero regexes, no recursion, one O(N) pass; both wire formats share `VttStructure`, and forced third-party backends are capability refusals |
| `backend="oxide"` (caller-selectable) | office_oxide 0.1.17 | the alternative reader for the OOXML + legacy office formats: exact entity text (no `&`-escaping), against the heading/list losses above; a documented lane for diffing the two engines on your own corpus, never the default (decompression posture: the seam's container audit, shared with the anydoc lane, refusing more than 100,000 entries, any part past 128 MiB, parts summing past 512 MiB, and a part inflating past 1,000x its consumed compressed bytes above a 16 MiB floor, with declared sizes checked first and then the parts re-inflated under a hard remaining-budget bound; independent request-local directory-walk bounds cap the directory-state memo at 4,096 distinct states and the signature-index tables at 262,144 central-directory offsets and 65,536 ZIP64 matches, failing closed with `ValueError` on typed surfaces and `None` from `sniff` on both input lanes; details in the `max_bytes=` paragraph below) |

**The input is `path` OR `data`**: every path-taking function also accepts the
document as `data=` bytes, the in-memory caller's entry, so an upload already held
as bytes converts with no temp-file roundtrip. Exactly one of the two (both →
`ValueError`, neither → `TypeError`, a non-bytes `data=` → `TypeError`, all raised
under the GIL before any work runs). A `data=` call has no file name, so format
resolution rests on `format=` and the content markers alone.

**GIL model, every function in this section**: argument marshalling
(validation) happens under the GIL; a `data=` call's bytes are borrowed from
the caller's immutable `bytes` object, so the ordinary anydoc, HTML, and
`.msg` lanes, the no-geometry rows, and every pre-engine refusal read that
memory in place. The pdf_oxide and office_oxide lanes, plus anydoc's guarded
zero-slide PPTX fallback, copy it — inside the authoritative read's detach,
where the rest of the pass runs (a 400 MB `data=` copy there leaves a 1 ms
monitor thread at heartbeat granularity, max gap ~1.1 ms, where a GIL-side
copy starved the same ping for ~78 ms); the whole native pass (file read when
`path=`, format sniff, engine conversion, and for `to_text` the markdown
strip) runs inside `py.detach` — the capability-probing surfaces
(`page_geometry`, `page_layout`, `page_tables`, `page_images`,
`page_text_chars`, `document_structure`) split it into two, the pre-read
probe and the authoritative read, never holding the GIL for either;
`document_images` keeps its probe and authoritative read in one detached
pass, and exceptions are constructed after
the GIL is reacquired; nothing raises from inside the detached region. The
hazard this removes is concrete: the official pdf_oxide pyo3 wheel
measures as GIL-held per call (worst heartbeat gap 23.6ms on a 9-page
document under a 10ms ping, growing with document size); this
payload calls the crate's Rust API directly under `py.detach` instead. The
band is pinned by the suite (`tests/test_documents_engines.py`,
`tests/test_documents_html_main_content.py`, `tests/test_documents_page_layout.py`,
`tests/test_documents_page_extract.py`, `tests/test_documents_structure.py`,
and `tests/test_pdf.py` hold the heartbeat-granularity gates;
`tests/test_documents_engines.py`, `tests/test_documents_html.py`,
`tests/test_documents_page_layout.py`, `tests/test_documents_page_extract.py`,
and `tests/test_pdf.py` also hold the 8-thread byte-identical concurrency
gates).

**Error taxonomy** (shared by every path-taking function here):

| exception | raised when |
|---|---|
| `OSError` | the file is missing or unreadable (IO): a missing path is `FileNotFoundError`, a directory `IsADirectoryError` on Linux (the matched subclass, errno text in the message) |
| `TypeError` | neither `path` nor `data=` was passed; a non-str `path=` (`to_markdown(123)` names `path`, never os.fspath's bare error); a bare `bytes`/`bytearray`/`memoryview` passed in `path=` (`path must be a str or os.PathLike, not <type> (pass data=... for raw bytes)` across every path-taking function, while an `os.PathLike` whose `__fspath__` returns `bytes` keeps working); a non-bytes `data=` (the refusal names the type only, never the value's content or a heap address, the `password=` doctrine); a wrong-typed `pages=` entry (a bool, float, or str where a 0-based int belongs); a non-str `backend=` (a bool, int, float, or bytes: `b"anydoc"` is a str-shaped value of the wrong type, not a lane name); a non-int `max_bytes=` (a bool, str, or float; a bool would launder through an int extraction as 1, so the type is refused first); a non-int `max_pages=` (same rule); a non-str `password=`; argument-contract failures are raised under the GIL, with option errors on capability-probing surfaces following the bounded detached probe |
| `ValueError` | an unknown `format=` name; content and extension both fail to name a format; a `backend=`+format pair the forced engine cannot read; on the PDF-only family, and on `page_geometry`/`page_layout`/`page_tables`/`page_images`/`page_text_chars` for pdf and the office families, `backend="anydoc"`: a capability refusal (not a format one: PDF+anydoc converts) naming the per-page surface the call needs and the `to_markdown`/`to_text` pair that is anydoc's whole PDF surface, raised ahead of option parsing and the authoritative read when the format probe resolves the row; an unresolved late ZIP defers that capability decision to the full read; on `page_layout`/`page_tables`/`page_images`/`page_text_chars`, a `pages=` selection on a non-PDF (PDF-only: a page index cannot name a section); on `page_layout`/`page_geometry`, a `max_pages=` ceiling on a non-PDF (the same grounds, and refused on every non-PDF row before its engine runs); a PDF over the caller's `max_pages=` ceiling, carrying `.kind == "page_limit_exceeded"` (the classification note under this table); an invalid `pages=` selection; a malformed document; an encrypted PDF without its `password=` (every entry fails closed: the door check raises at open, and on the direct PDF lane that refusal carries `.kind == "encrypted"` per the `password=` paragraph below; the one documented carve-out is `pdf_security`, which REPORTS the locked state instead of raising, per its own section below); an input over `max_bytes=` (an explicit budget binds every lane, the PDF-only family included, checked before the authoritative read or copy (after the bounded probe on capability-probing surfaces); under the default the metered anydoc, office_oxide, HTML, msg, odf, and native WebVTT/SRT transcript lanes refuse during the read at the 32 MiB ceiling, and the pdf lane reads under the 512 MiB backstop); a non-regular `path=`: a FIFO, device, or socket is a typed refusal naming `path` and the kind, before open(2) can block (directories keep their `OSError` above); a NUL byte inside `path=` (CPython's own `open("a\0b")` convention, naming `path`) |
| `NeedsOcrError` (a `ValueError` subclass) | the anydoc backend hit a PDF with scanned/image-only pages: route the document to an OCR stage |

**Format resolution order**: a mislabeled or extensionless file (a temp-file download,
say) still converts, because content, not the name, picks the extractor:

1. an explicit `format=` (extension spelling, no dot, case-insensitive);
2. the content markers: the binary signatures first (PDF header, RTF open group, OLE
   stream names, ZIP package mimetype), then the exact W3C WebVTT signature, then the
   anchored SRT cue witness (before the CSV heuristic, because SRT timing lines carry
   commas; UTF-8/16/32 BOMs are recognized with four-byte BOMs before two-byte ones,
   and the 1-cue SRT plus Block-2 guard applies; see
   [WebVTT and SRT transcripts](documents.md#webvtt-and-srt-transcripts)), then the HTML document marker (after a UTF-8,
   UTF-16LE, or UTF-16BE BOM, whitespace, and an optional `<?xml …?>` declaration, the
   first markup is `<!DOCTYPE html` or `<html`, case-insensitive), then
   the CSV heuristic, the last resort of content resolution: text, not markup, within
   the first 64 KiB UTF-8 prefix where the first up-to-64 non-empty lines each carry
   the same count (≥1) of one delimiter candidate (`,` / `;` / TAB, tried in that
   order), two lines minimum (when the 64 KiB cut splits a trailing row and at least
   two complete non-empty lines precede it, those complete lines decide alone);
3. the input name's extension, the `path=` when there was one (`data=` has no
   name; a one-line `.tsv` or an `.xhtml` fragment resolve here, through the same
   name vocabulary `format=` uses);
4. else `ValueError`: nothing names a format.

**The typed surface**: `Backend`/`Format`/`PageKind` are `StrEnum` subclasses: each member is
its accepted string (`str(Format.DOCX) == "docx"`, `f"{Format.DOCX}" == "docx"`), so
`format="docx"` and `format=Format.DOCX` are the same call, and
plain strings the Rust validator accepts (container variants like `"docm"`/`"xlsm"`)
keep working without enum churn. `to_markdown`/`to_text` return the resolved format as
a `Format` member; `sniff` returns `Format | None`. The rules live native; the typed
view adds typing only, never a second copy of a rule.

**One page convention, everywhere**: every page number this surface names is a 0-based
index: `pages=`, `PdfClassification.pages_needing_ocr`,
`PageClassification.page_index`, `pdf_extract`'s list positions,
and `NeedsOcrError.pages`. anydoc internally reports 1-based page numbers; the core
re-bases its list once, at the seam where the engine's answer crosses into this API, so
a caller routing pages to OCR never has to remember which list carries which convention
(a mixed-convention API is a silent off-by-one aimed at exactly that caller).

## `tors.documents.to_markdown` / `tors.documents.to_text`

```python
def to_markdown(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    password: str | None = None,
    max_bytes: int | None = None,
    exclude_tags: Sequence[str] | None = None,
) -> tuple[Format, str]: ...


def to_text(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    password: str | None = None,
    max_bytes: int | None = None,
    exclude_tags: Sequence[str] | None = None,
) -> tuple[Format, str]: ...
```

Convert any working-format document to GitHub-Flavored Markdown (`to_markdown`) or
plain text (`to_text`), returning `(format, output)` where `format` is the format the
conversion actually used (a `Format` member). The document is `path` (a file, the
only positional, a regular file: FIFOs/devices/sockets are refused before the read)
or `data=` (its bytes: the same conversion, byte-identical output;
no name to consult, so resolution rests on `format=` and the content markers).
`format=` names the format explicitly (`"pdf"`, `"html"`/`"htm"`/`"xhtml"`,
`"docx"`, `"xlsx"`, `"pptx"`, `"doc"`, `"xls"`, `"ppt"`, `"rtf"`, `"odt"`, `"ods"`,
`"odp"`, `"epub"`, `"csv"`, `"tsv"`, `"msg"`, `"vtt"` (alias `"webvtt"`), `"srt"`,
plus the container variants
`"docm"`/`"xlsm"`/`"ppsx"` mapping onto these: the same OOXML packages with the
content-type override naming the macro/show variant, resolved and sniffed as their
base kinds; `"xlsb"` routes the Excel kind as vocabulary sugar, but genuine xlsb
content is BIFF12 `.bin` sheets, not worksheet XML, and is refused: the engines do
not read it); `None` (the default) resolves
it by the order above, content markers first, the input name's extension last.

`backend=` picks the engine where they overlap: `"auto"` (the default) routes by the
measured table; `"oxide"` forces pdf_oxide for PDF and office_oxide for the
OOXML/legacy office formats; `"anydoc"` forces anydoc. A forced backend raises
`ValueError` on a format that engine cannot read, never a silent fallback.

`pages=` selects a PDF page subset, and is valid on the pdf_oxide lane only (any other
format, or `backend="anydoc"` on a PDF, raises `ValueError`):

- a single `int`: one 0-based page;
- a `list` of ints: the explicit set;
- a 2-tuple `(start, stop)`: a half-open range of 0-based page indices (`(0, 2)` on a
  two-page document is both pages; `(1, 3)` selects the pages at indices 1 and 2).

The refusals follow Python's own convention: a wrong type raises `TypeError`
(a bool, float, or str where a page index belongs, e.g. `pages=[True]`, `[1.5]`, `["a"]`, `(True, 2)`; `range(1.0)` and `seq[1.5]`
raise `TypeError` in the stdlib too, and a bool would otherwise coerce through
pyo3's i64 extraction as page 0 or 1); a wrong value or shape raises `ValueError`
(a negative index, an empty list, an empty or backwards range, a tuple that is not a
`(start, stop)` pair, or an int too large for the i64 the binding extracts,
e.g. `pages=[2**70]`). Both classes raise under the GIL, before any native work runs,
each repr'ing the offending value; bounds are validated against the
real page count inside the detached pass. The selection is deduped into document
order (caller-supplied order and repeats are normalized away), the per-page
conversions are joined with pdf_oxide's own inter-page separator, and a full range is
byte-identical to the whole-document conversion.

`password=` unlocks an encrypted PDF, the PDF kinds only (a password on any other
format is `ValueError`, "password= applies to PDF documents only": a
silently-ignored password would leave the caller believing a document is protected
on a lane that cannot know; a non-str `password=` is the same `TypeError`
convention as every argument here). Without it, an encrypted PDF fails closed on
every entry: the door check raises at open, `ValueError`, "PDF is encrypted and
requires a password", never empty output masquerading as "no content" (the
one carve-out is `pdf_security`, which reports the state instead of raising).
On the direct PDF lane that same refusal also carries `.kind == "encrypted"`, so
a caller reads `getattr(exc, "kind", None) == "encrypted"` instead of matching
the message or re-parsing the bytes with `pdf_security`. The tag covers
`PdfDocument.open`, `AsyncPdfDocument.open`, `open_pdf`, and the nine raising
standalone probes (`pdf_classify`, `pdf_extract`, `pdf_outlines`,
`pdf_form_fields`, `pdf_page_count`, `pdf_page_labels`, `pdf_page_markdown`,
`pdf_page_text`, `pdf_link_uris`) plus
their `aio.*` twins, so every entry on the direct PDF lane that can refuse a
locked document reports it the same way. The multi-format entries
(`to_markdown`, `to_text`, and the generic
`page_geometry`/`page_layout`/`page_tables`/`page_images`/
`page_text_chars` probes) route through the convert lane and stay untagged by the encryption gate, so read
an absent `.kind` as "unclassified by this gate", never as "definitely
unencrypted". The tag classifies the encryption gate; it does not promise that a
password unlocks the document. A malformed `/Encrypt` dictionary and an
unsupported `/V`/`/R` revision reach the same door refusal and carry the same
tag, and supplying a password for one of them surfaces the underlying parse error
instead. A wrong password is its own clean `ValueError`, "the password did not
unlock this PDF", with no `.kind`. The unlock rides
the pdf_oxide lane, the default `auto` and forced `oxide` both; `backend="anydoc"`
on a PDF has no unlock and refuses encrypted documents outright.

On the documents surfaces, a classified refusal carries `.kind`, always set on
an otherwise plain built-in `ValueError` (`type(exc) is ValueError`) so existing
`except ValueError` code is unaffected: `"encrypted"` for the encryption gate
and `"page_limit_exceeded"` for a caller `max_pages=` ceiling. Read it with
`getattr(exc, "kind", None)`: an absent attribute means unclassified by those
two documents gates, never "definitely not one of them". Every other documents
refusal (a malformed or corrupt document, an invalid option such as a
`max_pages=` of `0`, an invalid `pages=` selection, a non-PDF `max_pages=`
applicability refusal, an input over `max_bytes=`, a missing path, and the
document's own 50,000-page safety cap) stays untagged.

`max_bytes=` is the input ceiling, and its contract has two halves. An explicit
`max_bytes` binds every engine lane, pdf and HTML included, and is enforced
before the authoritative read or copy: the file's size at open and the buffer's
length on entry (a `data=` call is refused before any engine sees one of its
bytes). Capability-probing surfaces may first sniff/read their bounded 64 KiB
prefix. `max_bytes=None` (the default) is the two-phase doctrine: the read is
bounded from the start, a prefix sniff picks the lane, and then the metered
lanes that hold or amplify input in resident memory (anydoc,
office_oxide, HTML (~23x input; the HTML converter holds the whole input and
output at once, a 48 MiB doctype HTML peaked at 1118 MiB), msg, odf, and the
native WebVTT/SRT transcript parser (decoded text, buffered cues, and rendered
output)) refuse *during* the read at the 32 MiB default ceiling, while the
pdf lane reads under the finite 512 MiB backstop (a memory-safety
floor, not a lane policy). The lane is unknowable before the container sniff,
which is why only the explicit budget can be checked fully pre-read. Over the
ceiling, the call raises `ValueError` naming the ceiling and the `max_bytes=`
override; on the default `data=` ceiling path, the transcript refusal names
those transcript-specific costs rather than the office amplification figures
(default `path=` and explicit `max_bytes=` refusals use the standard budget
refusal wording).

The anydoc amplification, restated at the measured worst case: a many-short-cells
csv amplifies ~146x (a 24 MiB one peaked at 3.4 GiB
RSS, stable across input sizes; the earlier "~36x" figure was a benign
long-cell shape, and short cells are the common upload and the expensive one), so
the 32 MiB default budgets ~4.6 GiB of worst-case headroom on the converting
worker; tighter is often right, and `max_bytes=` is the knob. The motivating
integrator shape, a service capping uploads at 100 MB, passes
`max_bytes=100 * 1024 * 1024` and must budget for the worst case at that
ceiling: ~146x of 100 MiB is ~14 GiB of RSS headroom on the converting worker
(benign csv shapes measure far lower, ~36x; budget for the worst case, not the
benign one).

The opt-in `backend="oxide"` lane's decompression posture (office_oxide
0.1.17, locked): the seam runs a container audit before any engine parses
anything, and both office lanes share it. One policy (`ZipAuditLimits`):
100,000 entries; 128 MiB for any one part; 512 MiB across all parts; and a
1,000× inflate ratio above a 16 MiB floor. The declared pass checks the
entry count, every part's declared size against the per-part ceiling, their
sum against the total ceiling, the declared ratio, and that each part's
local file header agrees with its central-directory record on the file
name, the compression method, and the encryption flag (the local/central
smuggling shapes), refusing a declared span that runs past the end of the
input. The actual pass does not trust declared sizes: the parts themselves
are re-inflated under a hard bound of one byte past what the earlier parts
left of the total, through one reused 64 KiB buffer, measuring the
compressed bytes actually consumed for the ratio. The directory walk that
resolves the central directory carries request-local bounds independent of
`ZipAuditLimits` and `max_bytes=`: it memoizes at most 4,096 distinct
`(base, delta)` directory states, bounds its signature-index tables to
262,144 central-directory offsets and 65,536 ZIP64 matches, and caps its
cumulative central-directory record walk. Crossing these bounds fails
closed: typed surfaces raise `ValueError`, and `sniff` returns `None` on
both the `data=` and `path=` input lanes. An audit refusal is a
`ValueError`. The entry-count and byte-ceiling refusals name their numeric
ceiling, while the ratio refusals name the inflation-ratio limit above its
floor and the directory-walk refusals name the cap, budget, or resolution
failure that stopped the walk; on the anydoc lane, resource-limit refusals
keep that engine's `resource limit exceeded (max_entry_count |
max_entry_bytes | max_total_bytes)` vocabulary. Underneath that seam audit
stand office_oxide's own caps (a 2 GiB package-wide decompressed-byte account, a
1,000× inflate-ratio cap past a 64 MiB floor, embedded-OOXML recursion
bounds, and an XML nesting cap of 100 on a 16 MiB parse stack); the
structure lane opens the package under the seam's own numbers on those
three ceilings, with lazy pictures, so the two cannot disagree on them. Its
per-document text budget
(256 Mi-character ceiling, scaled down for small inputs) truncates with an
explicit notice; tors adds no further general output-size cap. anydoc caps
decompression engine-side with the same entry/part/total numbers; the seam's
audit runs on the anydoc lane too, keeping that engine's
`resource limit exceeded (max_entry_count | max_entry_bytes |
max_total_bytes)` wording. A zip-bomb fixture lane in the suite pins both
engines' caps firing.

`exclude_tags=` is the HTML element-tree filter, `to_markdown`/`to_text` and
[`html_extract`](#torsdocumentshtml_extract) only: each entry must be one tag
name (ASCII letters, digits, or `-`, starting with a letter; names are
lowercased and deduped), and every element so named is dropped from the
conversion together with all of its nested descendants — the web-page
boilerplate filter, `["nav", "aside", "footer"]` being the common shape
([`HTML_BOILERPLATE_TAGS`](#torsdocumentshtml_boilerplate_tags) is the
ready-made set). A wrong Python type (a non-sequence, a bare `str`, a
non-`str` entry) is `TypeError`; a CSS-selector spelling (a combinator,
class, id, attribute, or pseudo-class), a lone surrogate, or a sequence
yielding past the 256-entry batch cap is `ValueError` — the engine silently
skips a selector it cannot parse, so a malformed exclusion is refused at the
boundary instead of silently passing the very content the caller asked to
drop. `None` and an empty sequence convert unchanged. On any format other
than HTML a non-empty list is `ValueError` (`pages=`'s non-PDF refusal, same
doctrine: an argument that could only ever be ignored is an error, never a
silently-ignored one). Tag-name validation runs before any read; the
non-HTML refusal follows format resolution inside the detached pass (an
explicit `format=` names it, otherwise the content markers do), before
engine conversion. With `html_extract(..., main_content=True)` a non-empty
`exclude_tags=` runs as a bounded source-HTML subtree filter before the
main-content extractor selects the article.

**HTML character encoding**: every HTML surface (`to_markdown`, `to_text`,
[`html_title`](#torsdocumentshtml_title), [`html_extract`](#torsdocumentshtml_extract),
[`html_links`](#torsdocumentshtml_links),
and [`document_structure`](#torsdocumentsdocument_structure)) decodes raw HTML bytes
once at the byte boundary using a 4-tier pipeline: (1) BOM sniffing (`UTF-8`,
`UTF-16LE`, `UTF-16BE`, overriding conflicting `<meta>`), (2) a bounded 1,024-byte
WHATWG `<meta>` prescan (`<meta charset>` and `<meta http-equiv="content-type">`,
ignoring `REPLACEMENT` and unknown labels and remapping `UTF-16` → `UTF-8` and
`x-user-defined` → `windows-1252`), (3) a zero-copy valid UTF-8 fast path when
neither a BOM nor a recognized `<meta>` matched, and (4) a bounded 64 KiB
`chardetng` fallback anchored at the first non-ASCII byte with
`Utf8Detection::Allow` and `Iso2022JpDetection::Deny`. Tiers 1 and 2 outrank
UTF-8 validity: a valid UTF-8 `Café` page declaring `<meta charset="windows-1252">`
decodes as `CafÃ©` (prepend a UTF-8 BOM to force UTF-8 on a mislabeled page).
Tier 4 never raises on a wrong guess and decodes the full buffer lossily
(`U+FFFD`) via `decode_without_bom_handling`.

`to_text` is the same conversion, routing, and
`pages=`/`password=`/`max_bytes=`/`exclude_tags=`
semantics, with the markdown normalized to plain text, one text shape for every
format and engine: headings keep their text (markers dropped), list items keep
indentation and numbering, table rows join their cells with `" | "`, code blocks
keep their content without fences, links become `label (url)`. The normalization
runs inside the same detached pass, over the markdown, because each
engine's own plain-text surface differs (pdf_oxide's, measured, merges two-column
layouts line-by-line; the strip preserves the markdown converter's reading-order
blocks). A plain `.msg` body is already literal text and bypasses Markdown
stripping. The strip's inline machinery (link labels, image labels, emphasis)
recurses per nesting level and is depth-bounded at 256: past the bound the
remaining `[…](…)` machinery degrades to literal text instead of recursing toward
a stack overflow: a 30,000-deep `[[[…x…]]()…]()` nest converts (exit 0,
non-empty output) where the unbounded strip crashed the process (the fix's
subprocess pin is in `tests/test_documents_engines.py`; the exact degradation
shape is unit-pinned in `src/gfm_strip_impl.rs`).

A multi-sheet workbook renders whole: anydoc emits each sheet as its own
`## <sheet name>` section (a measured two-sheet workbook, an `Alpha` table over a
`Beta` one, comes back as `## Alpha\n\n|...|\n\n## Beta\n\n|...|`), so per-sheet
output is the caller's split on the `## ` headings. A single-sheet workbook
renders with no `##` heading at all (the table is the whole output; the
committed engines_samples.xlsx does exactly that), so that split must tolerate
its absence. There is no
sheet-selection argument: whole-document output is the shape downstream callers
consume.

**Outlook messages (`.msg`)** render as a concise GFM header block — `# Subject`,
`**From:**`, `**To:**`, `**Cc:**`, `**Date:**`, a `---` rule — over the
highest-priority body part present: `PR_HTML` (under any of its `PtypBinary`,
`PtypString`, or `PtypString8` spellings; the first present wins), else
compressed RTF (through the crate's bounded LZFu decompressor and anydoc's RTF
reader), else plain `PR_BODY`. Only present fields appear, and the header values are the message's
own literal text (`to_text` never unescapes or Markdown-strips them); a message
with no body part renders the header alone. V1 does
not de-encapsulate MS-OXRTFEX `\fromhtml1`, so an HTML-in-RTF message renders
its RTF text; attachments are metadata-only and a depth-0 embedded `.msg` is
reported, never walked. `backend="oxide"`/`"anydoc"` and `pages=`/`password=`/
`exclude_tags=` are refused by name, and the full V1 boundaries, the untrusted
`MsgAttachment.filename` guidance, and the lane's resource bounds are in the
[Outlook messages section](documents.md#outlook-messages-msg).

**WebVTT and SRT transcripts** render directly from the native parser's
parsed cues rather than through the GFM strip: cues whose text is blank are
skipped, a cue with exactly one distinct `<v>` speaker renders
`**{name}:** {text}` in Markdown and `{name}: {text}` in plain text, and a
cue with zero or several speakers renders `{text}` unlabelled. Paragraphs
join with `"\n\n"` and no trailing newline; timestamps, headers, `NOTE`
blocks, `STYLE`, `REGION`, and cue settings are omitted. `to_text` preserves
spoken `*`, `_`, and `\` verbatim. A valid zero-cue WebVTT succeeds and
renders `""`, while an empty or cue-less SRT fails closed with
`ValueError("srt: no valid subtitle cues")`. `backend="oxide"`/`"anydoc"` and
`pages=`/`password=`/`exclude_tags=` are refused by name. The full sniffing,
timestamp recovery, dialect markup, speaker, `NOTE`, and budget rules are in
[WebVTT and SRT transcripts](documents.md#webvtt-and-srt-transcripts).

```python
import tors.documents

fmt, markdown = tors.documents.to_markdown("tests/engines_corpus/engines_page.html")
# (Format.HTML, "# Annual Engineering Report\n\n## Transformer Program\n\nSee the
#  [field handbook](https://handbook.example.com/torque) for torque tables.\n\n...")

fmt, text = tors.documents.to_text("tests/engines_corpus/engines_link.pdf")
# (Format.PDF, "Visit the field handbook (https://handbook.example.com/guide)\n")
#  the /Link annotation survived as `label (url)`: the plain-text link shape

fmt, text = tors.documents.to_text("tests/engines_corpus/engines_units.csv")
# (Format.CSV, "unit | status\nT-101 | healthy\nT-102 | needs review\n")
#  table rows join their cells with " | "

# a page subset: page index 1 only (0-based), byte-identical rule included
fmt, md = tors.documents.to_markdown("tests/engines_corpus/engines_two_page.pdf", pages=1)
# (Format.PDF, "second page line\n")
tors.documents.to_markdown("tests/engines_corpus/engines_two_page.pdf", pages=(0, 2))[
    1
] == tors.documents.to_markdown("tests/engines_corpus/engines_two_page.pdf")[1]
# True: a full range is the whole document, byte-identical
```

A file with no usable extension still converts; the content markers decide:

```python
from pathlib import Path

# engines_report.docx's bytes, saved with no extension (a temp-file download):
tors.documents.to_markdown("upload.bin")
# (Format.DOCX, "Quarterly Review Q3 2026\n\n...")

# ...or never write the temp file at all: the bytes in, the same answer out
data = Path("engines_report.docx").read_bytes()
tors.documents.to_markdown(data=data) == tors.documents.to_markdown("engines_report.docx")
# True: byte-identical, the pinned contract of the in-memory entry
```

An Outlook message renders its header block over the selected body part:

```python
import sys
sys.path.insert(0, "tests")
import tors.documents

from documents import generate_msg_structure

fmt, markdown = tors.documents.to_markdown(data=generate_msg_structure())
# (Format.MSG, "# Quarterly & <numbers> é\n\n**From:** Alice & Bob
#  <alice@example.com>\n\n**Date:** 2026-12-07T16:26:35Z\n\n---\n\nHTML body\n")
fmt, text = tors.documents.to_text(data=generate_msg_structure())
# (Format.MSG, "Quarterly & <numbers> é\n\nFrom: Alice & Bob
#  <alice@example.com>\n\nDate: 2026-12-07T16:26:35Z\n\nHTML body\n")
#  the message's own `&` and `<` in the header stay literal in both spellings
```

**Async**: `await tors.documents.aio.to_markdown(...)` / `to_text(...)` run under
`asyncio.to_thread` (see [`tors.documents.aio`](#torsdocumentsaio) below).

## `tors.documents.HTML_BOILERPLATE_TAGS`

```python
HTML_BOILERPLATE_TAGS: tuple[str, ...] = (
    "nav", "aside", "footer", "script", "style", "noscript",
)
```

The ready-made set for `exclude_tags=` on `to_markdown`/`to_text` and
[`html_extract`](#torsdocumentshtml_extract): the chrome a web page wraps
around its own content (`nav`, `aside`, `footer`) plus the inert/scripting
blocks (`script`, `style`, `noscript`). Excluding an element drops it with
every nested descendant, so one call turns a fetched page into its article
text. The shim re-exports the payload wheel's own tuple (identity, not a
copy), and the pair is pinned equal by the suite.

## `tors.documents.html_title`

```python
def html_title(
    path: str | os.PathLike[str] | None = None,
    *,
    data: bytes | None = None,
    max_bytes: int | None = None,
    max_chars: int | None = None,
) -> str | None: ...
```

The document's own `<title>` text from a file or from bytes, parsed by
`html5ever`'s streaming tokenizer driven by a zero-DOM token sink — no tree
survives the call, and the parser stops feeding at the
chunk boundary after the title closes. Valid UTF-8 is scanned in place; a
document the selected tier must transcode is decoded in an 8 KiB window as
the scan consumes it, so a title in the head never transcodes the body.
Apart from the CALLER's buffer (read in place for valid UTF-8, never copied),
that decode window, the bounded feed chunk (an
8 KiB slice, at most 5× grown by the
`&`-escape that holds the title's character references for the one decode
below), and one small context-stack frame per open `<template>`,
foreign-content, or HTML-in-foreign element the scan passes before that
early exit — for a document with no title, the whole document —
temporary buffers are raw-title-sized, and `max_chars` bounds the returned
string rather than those pre-truncation buffers. Exactly one of `path` (a
regular file: FIFOs/devices/sockets are refused before the read) or `data=`.

`None` is the answer "no title": no `<title>` element at all, an empty one,
or one holding only whitespace/controls — never an error, never an empty
string for a titleless document. A fake `<title>` never wins: titles inside
comments, `<!DOCTYPE …>` bogus comments, `<script>`/`<style>`/`<noscript>`/
`<textarea>`/`<xmp>` raw-text elements, and `<template>` subtrees are
skipped the way a browser's parser would read them. Foreign content is read
the same way: an SVG/MathML `<title>` is that element's own, never the
document's — while a `<title>` inside an HTML integration point
(`<foreignObject>`, `<mtext>`, a `text/html` `annotation-xml`) IS an HTML
title in the document tree, and being first, it is the answer. A frameset
document (a `frameset` start tag the parser accepts) holds no title at all.
What survives is normalized for a database
column: nested markup stripped, entities decoded, C0 controls and DEL
become spaces (no NUL survives — a NUL arrives as U+FFFD and is kept),
whitespace collapsed; `max_chars=` then
truncates at that many code points (a positive `int`, validated before
anything is read). Scanning runs in strictly O(n) time regardless of nesting
depth (no DOM tree is built, and no start tag scans an open-element stack).

`max_bytes=` is the input budget, checked before the read (`path=`) or before
any engine sees the bytes (`data=`) and before encoding detection. Like every input budget on this surface it bounds the
INPUT SIZE, not the engine's peak RSS: the parse itself is early-exit and
zero-DOM, but the ceiling is a byte cap on what is handed in, not on what
an engine might inflate it to. Under `None`, a `path=` read is bounded by
the HTML lane's 32 MiB default ceiling; `data=` scans the caller-held bytes
without that default ceiling.

```python
import tors.documents

tors.documents.html_title("tests/engines_corpus/engines_page.html")
# 'Page Title'
tors.documents.html_title(data=b"<html><body>no head at all</body></html>")
# None
```

**Async**: `await tors.documents.aio.html_title(...)` runs this under
`asyncio.to_thread`.

## `tors.documents.html_extract`

```python
def html_extract(
    path: str | os.PathLike[str] | None = None,
    *,
    data: bytes | None = None,
    exclude_tags: Sequence[str] | None = None,
    max_bytes: int | None = None,
    max_title_chars: int | None = None,
    main_content: bool = False,
) -> HtmlExtractResult: ...
```

The document's own title and its boilerplate-stripped GFM markdown, from
one file read, one byte-boundary encoding decode (BOM → 1,024-byte `<meta>`
prescan → UTF-8 → bounded `chardetng` fallback), and one detached native
call: `html_title`'s scan and the HTML lane's render are paid once, not twice.
`exclude_tags=`, `max_bytes=` (and `path=`/`data=`) are
`to_markdown`'s contract exactly; `max_title_chars=` is a positive
codepoint budget on the title alone, never the body. The whole pass runs
GIL-free.

Two ordering laws the composition relies on:

- **The title is scanned from the RAW HTML before `exclude_tags=` applies**, so
  excluding `head`/`title` cannot erase it: `"head"` in the exclusion list drops
  the title from `.markdown` but never from `.title`.
- **`.markdown` carries no YAML frontmatter**, and a body that legitimately
  opens with a `---` rule keeps it: the leading `---` is the body's own
  markdown, never a frontmatter strip target.

`main_content` is a strict `bool` (default `False`; an explicit `None`,
`int`, or `str` is a `TypeError`). `main_content=False` keeps the conversion
lane's byte-identical markdown. With `main_content=True`, the raw title is
still scanned first, a non-empty `exclude_tags=` runs as a bounded
source-HTML subtree filter before extraction (so excluding `h1`/`h2`/`table`
is applied to the source rather than after the extractor rewrites
headings), and a bounded zero-DOM preflight runs before the DOM is built.
The preflight enforces 200,000 elements, 256 HTML5 implicit-close depth, 256
`<h1>`/`<h2>` headings, 256 metas, 4,096 scalars per `<title>`, `<h1>`, or
`<h2>`, 32 blockquote/list prefix depth, and 64 MiB of Markdown prefix
amplification, and the pre-`legible` exclusion filter additionally enforces
200,000 elements, 256 depth, and a 256 MiB serialized output ceiling; inputs
past any ceiling raise `ValueError`. The extractor (`legible`) then selects the
primary article body with classes preserved for fenced code blocks and
renders it through the HTML Markdown lane. Readability is heuristic, so a
link-index page may still yield a body candidate rather than raising. There
is no whole-page boilerplate fallback: `NoBody` and `NoContent` map to
`ValueError("html main-content extraction found no readable content")`. If
`exclude_tags=` removed the last visible body content and no retained media
or script remains, `.markdown` is `""` and the raw title is still returned.

As with every input budget, `max_bytes=` bounds the input size, not the
conversion's peak RSS (the HTML lane holds input and output at once, ~23x
input measured, so budget the worker for the amplification, the ceiling for
the upload). Under `None`, the conversion lane's 32 MiB default ceiling
applies on both spellings: a `path=` read refuses pre-read; an over-ceiling
`data=` call refuses before the scan, without copying the caller's bytes.

```python
import tors.documents

result = tors.documents.html_extract(
    "tests/engines_corpus/engines_page.html",
    exclude_tags=tors.documents.HTML_BOILERPLATE_TAGS,
)
result.title
# 'Page Title'
result.markdown
# '# Annual Engineering Report\n\n## Transformer Program\n\n...'

page = (
    b"<html><head><title>Ferry timetable</title></head><body>"
    b"<nav><a href='/'>Home</a></nav>"
    b"<article><h1>Harbor ferries</h1>"
    b"<p>The first crossing leaves at six in the morning.</p>"
    b"<p>The last boat returns at nine in the evening.</p>"
    b"</article><footer>Copyright 2026</footer></body></html>"
)
selected = tors.documents.html_extract(data=page, main_content=True)
selected.title
# 'Ferry timetable'
selected.markdown
# '## Harbor ferries\n\nThe first crossing leaves at six in the morning.\n\nThe last boat returns at nine in the evening.\n'
```

(`legible` normalizes `<h1>` headings inside the extracted article to `<h2>` before Markdown rendering.)

**Async**: `await tors.documents.aio.html_extract(...)` runs this under
`asyncio.to_thread`.

## `tors.documents.HtmlExtractResult`

The `html_extract` answer, the native pyclass exposed directly (no re-typing
wrapper: both fields are already the surface's types); `==` is structural
(the two fields), the object is frozen (no interior mutability, no
`#[setter]` can be added later without a contract change), and `repr` is
bounded (a document-sized field is previewed, never serialized).

- `title: str | None` — the title, normalized exactly as
  [`html_title`](#torsdocumentshtml_title) normalizes it (nested markup
  stripped, entities decoded, C0 controls and DEL as spaces, whitespace
  collapsed); `None` when the document has none.
- `markdown: str` — the GFM markdown with every `exclude_tags=` element (and
  its nested descendants) dropped, and no YAML frontmatter.

## `tors.documents.html_links`

```python
def html_links(
    path: str | os.PathLike[str] | None = None,
    *,
    data: bytes | None = None,
    base_url: str | None = None,
    max_bytes: int | None = None,
    max_links: int | None = None,
) -> HtmlLinksResult: ...
```

The clickable hyperlinks from a file or from bytes, in document order with
duplicates preserved verbatim, returned as the frozen, structurally-equal
`HtmlLinksResult`. Only HTML-namespace `<a>` and `<area>` elements carrying
an `href` are emitted: `<link>` and `<base>` are never link entries, and an
empty `href=""` is emitted. Anchor nesting follows HTML5 scope rules: a
nested `<a>` closes an in-scope outer anchor, while an outer anchor separated
by a scope barrier such as `<table>` keeps its descendant text and resumes
until the barrier closes. The pass is one zero-DOM `html5ever` tokenizer
walk over bounded 8 KiB decoded windows, with no DOM allocation, so the GIL
stays free for the whole read, decode, scan, and resolution pass. To prevent
pathological unclosed-tag floods from amplifying stack memory, the scanner
enforces a fail-closed ceiling of 4,096 simultaneously open element frames
(raising `ValueError` past it, while flat and properly closed documents of
any element count stream cleanly).

For each `HtmlLink`, `tag` is `"a"` or `"area"`, `text` is the normalized
visible anchor text (`<area>` uses its normalized `alt` attribute, or `""`
when absent), `href`, `rel`, and `title` are the raw tokenizer-decoded
attributes (entities decoded once, never trimmed or re-escaped; `rel` and
`title` are `None` when absent and `""` when present and empty), and
`resolved_href` is the WHATWG-resolved URL when resolution succeeds and the
scheme is one of `http`, `https`, `mailto`, or `tel`. Active schemes such as
`javascript:`, `data:`, `vbscript:`, `file:`, and `blob:`, malformed URLs,
and relative URLs without a usable base leave `resolved_href` as `None`
while keeping the raw `href` intact.

`base_url=` is an optional absolute, base-capable `http` or `https` URL with
a host, validated before any file read (`TypeError` on a wrong type,
`ValueError` on a malformed, relative, or non-HTTP(S) value). In-document
`<base href>` resolution is two-phase: the first HTML-namespace `<base>`
carrying `href` outside a `<template>` consumes the document-base slot even
when invalid or truncated, every later `<base>` is ignored, and retained
links resolve after the scan so a late `<base>` applies uniformly to earlier
links. If the first `<base href>` is unusable or truncated, it sets
`text_truncated` when cut and the effective base falls back to `base_url=`
(without a fallback, relative hrefs remain unresolved while absolute
allowed-scheme hrefs can still resolve).

Output is bounded by the shared `StructureBudget`. `max_links` defaults to
and is capped at 200,000 entries (`0` or a negative value is `ValueError`, a
`bool` or non-int is `TypeError`, and values above the hard cap are
accepted); observing one link past the cap sets `entries_truncated`. `href`,
`rel`, `title`, and the effective base URL are capped at 32,768 scalar
values, anchor text shares the cumulative 64 MiB text budget, and any
capped field or truncated `<base href>` sets `text_truncated`. Truncated
URLs fail closed: a truncated raw `href` or a resolved URL that exceeds the
field cap or remaining text budget always leaves `resolved_href` as `None`
rather than emitting a prefix.

`max_bytes=` is the input budget, checked before the read (`path=`) or before
the scan (`data=`) and before encoding detection. Under `None`, a `path=`
read is bounded by the HTML lane's 32 MiB default ceiling while caller-held
`data=` is scanned as supplied, matching [`html_title`](#torsdocumentshtml_title).

```python
import tors.documents

page = (
    b"<html><head><base href='https://handbook.example.com/docs/'></head><body>"
    b"<a href='torque' rel='nofollow'>Torque tables</a>"
    b"<a href='javascript:void(0)'>Menu</a>"
    b"</body></html>"
)
result = tors.documents.html_links(data=page)
result.base_url
# 'https://handbook.example.com/docs/'
result.links[0].text
# 'Torque tables'
result.links[0].href
# 'torque'
result.links[0].resolved_href
# 'https://handbook.example.com/docs/torque'
result.links[0].rel
# 'nofollow'
result.links[1].resolved_href is None
# True
```

**Async**: `await tors.documents.aio.html_links(...)` runs this under
`asyncio.to_thread`.

## `tors.documents.HtmlLink`

One clickable hyperlink from [`html_links`](#torsdocumentshtml_links), exposed
as the native frozen pyclass. `==` is structural over all six fields, the
object is frozen, and `repr` previews each text field at 120 code points.

- `tag: str`: `"a"` or `"area"`.
- `text: str`: the normalized visible anchor text (`<area>` uses the
  normalized `alt` attribute, or `""` when absent).
- `href: str`: the raw tokenizer-decoded `href` attribute, never trimmed,
  re-escaped, or canonicalized.
- `resolved_href: str | None`: the WHATWG-resolved URL when resolution
  succeeds and the scheme is `http`, `https`, `mailto`, or `tel`; `None` for
  disallowed schemes, unusable relative URLs, and any truncated or
  over-budget URL.
- `rel: str | None`: the raw decoded `rel` attribute, or `None` when absent.
- `title: str | None`: the raw decoded `title` attribute, or `None` when
  absent.

## `tors.documents.HtmlLinksResult`

The `html_links` answer, exposed as the native frozen pyclass. `==` is
structural over all four fields, the object is frozen, and `repr` previews
at most four links with 120-code-point string previews.

- `links: list[HtmlLink]`: the admitted links in document order, duplicates
  preserved verbatim. Each access materializes a fresh list of native
  objects sharing the result's text without copying it.
- `base_url: str | None`: the effective base URL, field-capped at 32,768
  scalar values, or `None` when no usable base exists.
- `entries_truncated: bool`: `True` when the entry ceiling or the cumulative
  text budget omitted a link (or the links after it).
- `text_truncated: bool`: `True` when a metadata field was capped, an
  entry's text was omitted by the text budget, or a resolved URL was
  truncated or over budget.

## `tors.documents.sniff`

```python
def sniff(
    data: bytes | None = None,
    *,
    path: str | os.PathLike[str] | None = None,
) -> Format | None: ...
```

The standalone content-marker format detector: what a content-sniffed
`to_markdown`/`to_text` call (without an explicit `format=` override) would
resolve these bytes to from content alone, with no extension fallback and no
name hint: the PDF header, the RTF open group, OLE stream names, the ZIP
package metadata, the exact W3C WebVTT signature, the anchored SRT cue witness,
the HTML document marker, and the CSV delimiter-agreement
heuristic (over the first 64 KiB UTF-8 prefix). `sniff` inspects ZIP packages
via a bounded metadata-only preflight (reading the central directory and
capped package metadata streams without inflating full document payloads) and
walks OLE container directory/FAT chains behind a pre-open 50,000-entry
directory guard before opening the container (an OLE container that fails that
guard returns `None` from `sniff` and is refused by the same guard on `anydoc`
and `msg` conversion).

`data` is the bytes (positional, the original spelling) or `path` names a
regular file. The `path` lane reads metadata only: the 64 KiB prefix and, for
a ZIP package, a bounded tail window plus, past it, the bounded
central-directory region and the small package metadata parts. Because both
lanes answer from content alone, a garbage file named `evil.pdf` answers
`None` either way, and `sniff(path=...)` equals `sniff(data=...)` on the same
bytes within the 64 KiB HTML marker window. One other boundary is deliberate:
a package whose central directory region exceeds the path lane's 17 MiB seek
cap (16 MiB of directory records plus the 1 MiB tail window) answers `None`
on the `path=` lane, where an in-memory call can still walk a valid directory
that large. The in-memory call is not exempt from the request-local
directory-walk bounds, which are independent of `ZipAuditLimits` and
`max_bytes=`: at most 4,096 distinct `(base, delta)` directory states,
signature-index tables of 262,144 central-directory offsets and 65,536 ZIP64
matches, and a cumulative central-directory record-walk budget. Crossing
these bounds fails closed: typed surfaces raise `ValueError`, and `sniff`
returns `None` on both the `data=` and `path=` lanes. A `path` that cannot be
opened raises the read lane's `OSError`, and a FIFO, device, or socket is
refused with `ValueError` before `open(2)`.

`sniff` has an awaitable twin in `tors.documents.aio`: on `path=` it opens a
file and seeks through container metadata, while on `data=` it runs a bounded
in-memory pass wrapped for surface symmetry (on small in-memory payloads the
`asyncio.to_thread` hop can exceed the native pass, so call `sniff` directly
in tight in-memory loops).

`None` is not an error: it covers unrecognized content (prose or single-column
text whose extension or explicit `format=` is needed, a declined shape such
as JSON-lines, or not a document at all), ZIP packages whose metadata exceeds
the sniff caps or whose directory walk crosses the request-local bounds
(4,096 distinct `(base, delta)` directory states, signature-index tables of
262,144 central-directory offsets and 65,536 ZIP64 matches, and the cumulative
record-walk budget, independent of `ZipAuditLimits` and `max_bytes=`), and OLE
containers rejected by the pre-open directory guard.
The routing caller's mislabeled-download answer: the bytes'
verdict overrides any label the download carried. An Outlook message is a CFB
container whose MAPI property table makes it one; the legacy `doc`/`xls`/`ppt`
containers and encrypted OOXML packages share the OLE magic but not that table,
so they keep their own answers (`None` for the encrypted package).

The transcript probes are the exact W3C WebVTT signature and the anchored SRT
cue witness: a one-cue SRT is accepted at true EOF, a 64 KiB prefix cut inside
Cue 1 is rejected, a Block-2 continuation must begin like a compatible SRT cue
witness or be a clean prefix truncation, and UTF-8/16/32 BOMs are recognized
(four-byte BOMs before two-byte ones). Numberless SRT is not auto-sniffed;
pass `format="srt"` or an `.srt` name. Dot-millisecond SRT is not auto-sniffed
either, and v1 rejects it even then: only comma-millisecond timestamps are accepted.
`sniff(data=...)` and `sniff(path=...)` inspect the same 64 KiB prefix and
agree byte for byte; the full rules are in
[WebVTT and SRT transcripts](documents.md#webvtt-and-srt-transcripts).

```python
import tors.documents

tors.documents.sniff(b"%PDF-1.7 ...")
# Format.PDF
tors.documents.sniff(b"{\\rtf1\\ansi ...")
# Format.RTF
tors.documents.sniff(b"<!DOCTYPE html>\n<html><body>hi</body></html>")
# Format.HTML
tors.documents.sniff(b"unit,status\nT-101,healthy\nT-102,failing\n")
# Format.CSV (the content heuristic: two non-empty lines, same comma count)
tors.documents.sniff(b"WEBVTT\n\n...")
# Format.VTT
tors.documents.sniff(b"1\n00:00:01,000 --> 00:00:02,000\nHi\n")
# Format.SRT
tors.documents.sniff(b"just some words\nover two lines\n")
# None: prose, the content names no format
tors.documents.sniff(b'{"unit": "T-101", "ok": true}\n{"unit": "T-102", "ok": false}\n')
# None: JSON-lines. The comma counts agree, but the record lines open with `{`,
#  declined by the CSV heuristic; not a documents format, `format=` the escape hatch
```

Three doctrine notes, all probed and pinned. XHTML and UTF-16: an `<?xml version="1.0"?>`
prologue before the doctype is skipped by the HTML marker (XHTML is HTML's XML
serialization), and UTF-8, UTF-16LE, and UTF-16BE BOMs are recognized before the
marker, so `sniff(b'<?xml version="1.0"?><!DOCTYPE html...')` and UTF-16-encoded HTML
documents with a BOM both return `Format.HTML`, while HTML fragments (including UTF-16
fragments like `<div>…</div>`) and every other XML vocabulary (`<svg`, DocBook)
sniff-answer `None`. For UTF-16LE/UTF-16BE inputs, marker detection inspects at
most the first 2,048 bytes (1,024 UTF-16 code units) after the BOM (a UTF-16
document whose marker appears past that prefix returns `None` from `sniff` and
falls back to extension or explicit `format="html"` routing). JSON-lines:
record lines opening with `{` (or `[`) are declined by the CSV heuristic: their
comma counts agree across lines (every record serializes the same keys), so the
delimiter witness alone would claim them, and anydoc's csv parser would then mangle
records that are not cells; json-lines is deliberately not a documents format,
`None` is the answer, and `format=` is the escape hatch, the same hatch a
csv whose first field opens with a brace takes (the guard reads the first
non-empty line). And the answer is the container-true name a content-sniffed
conversion would report: an OLE workbook sniffs `Format.XLS`, a ZIP-based one
`Format.XLSX`, so content-sniffed conversion and `sniff` agree on what the
bytes are (an explicit `format=` overrides sniffing, while malformed or
over-cap OLE containers are refused identically by the shared pre-open OLE
directory guard).

## `tors.documents.has_macros`

```python
def has_macros(
    path: str | os.PathLike[str] | None = None,
    *,
    data: bytes | None = None,
) -> bool: ...
```

The fail-closed macro detector for OOXML packages, ODF packages, and OLE2
compound files, path-first like the rest of the surface with `data=` as the
in-memory spelling. `True` means the container carries macro evidence:

- **OOXML**: a `vbaProject.bin` part at any path, Word's `word/vbaData.xml`
  ([MS-OFFMACRO2] is Word-only, so the Excel and PowerPoint spellings of that
  path are not evidence, and neither is a standalone
  `vbaProjectSignature.bin`), an `xl/macrosheets/*` or
  `xl/intlmacrosheets/*` part, a macro part content type in `[Content_Types].xml`,
  or a macro relationship type in `_rels/.rels` or the three fixed main-part
  relationship files (`word/_rels/document.xml.rels`,
  `xl/_rels/workbook.xml.rels`, `ppt/_rels/presentation.xml.rels`).
- **ODF**: in an archive identified as ODF (by `META-INF/manifest.xml` or an
  `application/vnd.oasis.opendocument.*` `mimetype` entry), any central-
  directory entry under `Basic/` or `Scripts/`, or any `<manifest:file-entry>`
  in `META-INF/manifest.xml` with a `Basic/` or `Scripts/` `full-path` or a
  StarBasic/script `media-type`. Non-ODF ZIP archives (such as Python wheels or
  source archives that happen to contain a `Scripts/` folder) do not trigger
  ODF rules.
- **OLE2**: a root `Macros`, `_VBA_PROJECT_CUR`, or `_VBA_PROJECT` storage, a
  corroborated `PROJECT` + `VBA/_VBA_PROJECT` + `VBA/dir` project, a Word
  6.0/95 FIB whose macro-text count is non-zero, an Excel `ObProj` record or a
  `BoundSheet8` naming a macro sheet or VBA module, or a PowerPoint
  `VBAInfoAtom` that names a project and sets `fHasMacros`.

`False` means non-ZIP/non-OLE input (plain text, PDF, HTML, etc.), a valid
generic ZIP or CFB container with no macro evidence (such as a plain ZIP, JAR,
EPUB, or non-office compound file), or an inspected office container with none
(including a macro-enabled `*.docm`/`.xlsm`/`.pptm` or `...macroEnabled.main+xml`
package with no macro part, and a clean ODF document). Inspection is
non-recursive: embedded documents and attachments (for example, an OOXML
package stored inside an `.msg` attachment stream or an embedded OLE object)
are not opened or scanned.

**It fails closed.** A corrupt, truncated, over-cap, encrypted-uninspectable,
or otherwise unreadable ZIP or OLE2 container raises `ValueError`, never
`False`, so a damaged or over-cap archive can never be read as clean (including
a truncated ZIP-shaped input or a generic ZIP exceeding the 17 MiB / 100,000-
entry central-directory cap). The directory walk also carries request-local
bounds independent of `ZipAuditLimits` and `max_bytes=`: at most 4,096 distinct
`(base, delta)` directory states, signature-index tables of 262,144
central-directory offsets and 65,536 ZIP64 matches, and a cumulative
central-directory record-walk budget. Crossing them fails closed: typed
surfaces raise `ValueError` (unless positive macro evidence decides the answer
first), and `sniff` returns `None` on both the `data=` and `path=` input lanes.
An encrypted OOXML package (`EncryptedPackage`),
an `fEncrypted` Word document, a `FilePass` Excel workbook, a header-token-
encrypted PowerPoint deck, and an ODF package with a corrupt, DTD-bearing,
over-cap, or encrypted `META-INF/manifest.xml` are all refusals unless positive
evidence names their project first. Positive evidence is evaluated first and
short-circuits, so a container that declares its macro part cannot hide it
behind a damaged or encrypted auxiliary part, and every duplicate central-
directory entry of a metadata part is read and unioned rather than trusting
whichever one a reader happens to pick. A document type declaration or a
DTD-only entity in a metadata part is refused rather than expanded.

A bare `bytes`/`bytearray`/`memoryview` passed as `path` is a `TypeError`
telling the caller to pass `data=` (`path must be a str or os.PathLike, not
<type> (pass data=... for raw bytes)`); an `os.PathLike` whose `__fspath__`
returns bytes keeps working.

**Cost**: one bounded metadata pass, GIL-free. A package's 1 MiB tail window
and, past it, its bounded central-directory region (17 MiB total: 16 MiB of
directory records plus the 1 MiB tail, and 100,000 entries) plus the small
metadata parts are read. The request-local directory-walk bounds (at most
4,096 distinct `(base, delta)` directory states, signature-index tables of
262,144 central-directory offsets and 65,536 ZIP64 matches, and a cumulative
central-directory record-walk budget) apply independently of `ZipAuditLimits`
and `max_bytes=`; crossing them fails closed with `ValueError` unless positive
macro evidence decides the answer first, while `sniff` returns `None` on both
input lanes. An OLE2 container's directory and the
specific streams and records the evidence lives in are accessed by seek. No
large part, slide, worksheet, or presentation stream is materialized, so a
500 MiB file costs metadata-sized reads. It has an awaitable twin in `tors.documents.aio`
(on `path=` it offloads file I/O and metadata seeks; on `data=` it is wrapped
for surface symmetry, and on small in-memory payloads the thread hop can
exceed the native pass).

```python
import io
import zipfile
import tors.documents

def _zip_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, body in entries:
            archive.writestr(name, body)
    return buf.getvalue()

# A clean package: inspected, no evidence.
tors.documents.has_macros("tests/engines_corpus/engines_report.docx")
# False

# A macro-enabled package with no macro part (the alias container).
empty_docm = _zip_bytes([
    (
        "[Content_Types].xml",
        b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        b'<Override PartName="/word/document.xml" ContentType='
        b'"application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>',
    ),
    ("word/document.xml", b"<w:document/>"),
])
tors.documents.has_macros(data=empty_docm)
# False

# A package carrying a VBA project part.
macro_docm = _zip_bytes([
    ("word/document.xml", b"<w:document/>"),
    ("word/vbaProject.bin", b"project"),
])
tors.documents.has_macros(data=macro_docm)
# True

# A damaged or encrypted container is never reported clean.
try:
    tors.documents.has_macros(data=empty_docm[: len(empty_docm) // 2])
except ValueError as exc:
    print(exc)
# has_macros: the container opens with a zip local header but carries no end-of-directory record

# An encrypted BIFF workbook without a readable ObProj record fails closed too:
# has_macros: the Workbook stream: the workbook is encrypted (it carries a
# FilePass record) and holds no readable macro project record
```

## `tors.documents.pdf_extract`

```python
def pdf_extract(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    layout: Literal["raw", "visual", "paragraphs"] = "raw",
    max_pages: int | None = None,
) -> tuple[list[str], str]: ...
```

Read a PDF (`path`, or `data=` bytes) and return `(per_page_plain_text, markdown)`, one native pass over one
open document, the parse paid once for both outputs. `per_page_plain_text` is a
`list[str]`, one entry per page in page order: the text-layer-probe view. An
image-only/scanned page is an empty string, not an error, and a zero-page or textless
document yields empty output; routing decisions ("this PDF needs OCR") are the
caller's, made on these values (or on `pdf_classify`'s verdicts), never silently made
here. `markdown` is pdf_oxide's whole-document conversion: heading detection on,
images off, Tagged-PDF structure-tree reading order falling back to XY-Cut on
untagged documents, `/Link` annotations rendered as `[text](uri)`.

**`layout=`** orders each page's plain text and never touches `markdown`
(byte-identical across modes). `"raw"` (the default) is pdf_oxide's own
assembly, byte-identical to every call made without the option. `"visual"` reads the page's detected text flows one at a time: the columns,
crossing bands, table records, and vertical gaps the page's geometry shows become block breaks,
so verified two-column gutters (down to the 9 pt corridor floor) and titles
split across runs read cleanly without interleaving, and a right-aligned value
stays on the line of the entry it belongs to. A page declared `/Rotate 90|180|270`
and a run at a cardinal content angle read in their own upright frame: the gutter
is always render-space x (a half-turned reading frame's gutter is mirrored into
render x and its two column counts swap sides, text whose reading frame is a
quarter turn (`90`/`270`) from the display reads as one flow with
`column_count == 1` and `gutter = None`, and a `/Rotate 90|270` page whose
content is turned to match reads upright in display space and supports two
columns with a render-x gutter), stacked blocks are read band by band, a wrapped
table cell is rebuilt into the record it belongs to with its soft wraps carried into
the line, and a disjoint rotated frame (an upright folio, a sideways margin stamp)
reads as its own block: one strictly above the body reads before it, a margin
stamp or a folio below after it. `"paragraphs"` is that reading
order plus canonical paragraph restoration, so wrapped prose keeps its soft
line breaks while gaining blank-line-separated paragraph blocks: a heading
block (a short line set
larger than the body, in a bold transition, or in all capitals), a list item,
an indented first line, and a short line that wrapped early although the next
line's first word still fit each open a block, while lines of a rebuilt table
record keep the record breaks visual mode chose and take none of the prose
rules. Both ordered modes read classified
page furniture last (declared headers, footers, watermarks, page numbers,
layout and background chrome, and standalone margin page numbers) and keep a
run the engine's running header/footer heuristic
only guesses at (`Pagination(Other)`) in its geometric place. A page whose
layout cannot be
determined (a page rotation that is not a quarter turn, a non-cardinal, mirrored,
or vertically written body run, overlapping orientation frames or more than one
substantial orientation frame, a sideways two-column flow, a dense multi-column
prose grid, a table wider than sixteen columns, a multi-column block that no
table rule verifies, an ambiguous wrapped alignment,
degenerate geometry, below the evidence floor, sub-floor or ambiguous gutters,
or blank/scanned)
declines (`columns is None`)
and falls back to `"raw"` byte for byte rather than interleaving two columns
or inventing paragraphs, and no `/Link` action or URI is ever read into the
text. A non-`str` is
a `TypeError` and a string outside `("raw", "visual", "paragraphs")`
a `ValueError`, both naming `layout`,
raised under the GIL before any file is read or decrypted.

**`max_pages=`** is a pre-extraction ceiling on the document's page count: a
positive `int` (a bool or non-int is a `TypeError`, zero or negative a
`ValueError`, both naming `max_pages`), or `None` (the default) for no caller
ceiling. A document with more pages raises a plain `ValueError`
(`PDF extraction count N exceeds the max_pages ceiling of M`), carrying
`.kind == "page_limit_exceeded"`, after the page tree is counted and strictly
before any page content is read: the refusal
wins even when the first page itself is damaged. Values above 50,000 are
accepted; the 50,000-page document safety cap still applies independently and
stays untagged (it is an open-time structural guard, not a caller policy). The
argument never truncates: an over-limit
call refuses instead of returning a partial document.

**The PDF family's engine lanes and input budget**: `backend=` and `max_bytes=`
on all ten PDF-only functions, the same vocabulary the conversion pair takes.
`backend="auto"` (the default) and `backend="oxide"` both run pdf_oxide, the same
mapping the routing table makes for PDF ("oxide" is the oxide-family engine for
this format), byte-identical output either way. `backend="anydoc"` is refused
before any work runs with a named `ValueError`: a capability refusal, not the
format-level one (PDF+anydoc converts on `to_markdown`/`to_text`), because
anydoc's entire PDF surface is whole-document markdown (`to_markdown(bytes)` is
the one function its PDF module exposes, ~anydoc-0.2.5/src/formats/pdf.rs), and
its only per-page knowledge is the `NeedsOcr` refusal, while these ten calls
are the probe-rich ones: `pdf_extract`'s per-page plain text is the OCR-routing
signal (an image-only page comes back as an empty string, the caller's
route-to-OCR witness), `pdf_page_count` walks the page tree (a count its
reader never returns on success), `pdf_page_labels` reads the numbering tree,
`pdf_page_markdown` converts each selected page separately,
`pdf_page_text` extracts each selected page's text separately, `pdf_security`
inspects `/Encrypt` and `/P` permissions, `pdf_classify` classifies per page,
`pdf_link_uris` walks `/Annots` (anydoc has no annotation surface at all),
`pdf_outlines` walks the outline bookmark tree, and `pdf_form_fields` walks
the AcroForm field tree (anydoc has no bookmark or form-field surface).
Whole-document markdown from anydoc is one `to_markdown(path, backend="anydoc")`
call away. `max_bytes=` is the input budget: an explicit value binds pre-read
exactly as on the conversion pair, the `path=`'s size at open, the `data=`
length on entry, never an over-budget byte read or copied; `None` (the default)
reads the pdf lane under the finite 512 MiB backstop (a memory-safety floor,
raised with an explicit `max_bytes=`); the 32 MiB default ceiling is the
amplified lanes' (anydoc, office_oxide, HTML, msg, odf) during-the-read check, lanes
these PDF-only calls never run.
`password=` unlocks an encrypted PDF; without it a locked PDF fails closed at
open with a plain `ValueError` carrying `.kind == "encrypted"` (check
`getattr(exc, "kind", None) == "encrypted"`), never empty output masquerading
as "no content", while a wrong password raises the separate `"did not unlock"`
`ValueError` with no `.kind` (see the shared `password=` paragraph above for
the recoverability caveat on malformed `/Encrypt` dictionaries and unsupported
encryption revisions; the empty strings above are for unlocked documents, and a
contract failure precedes the work, so an encrypted document under
`backend="anydoc"` surfaces the capability refusal, never the door-check error).

```python
import tors.documents

pages, markdown = tors.documents.pdf_extract("tests/engines_corpus/engines_two_page.pdf")
# (["first page line", "second page line"], "first page line\n\n---\n\nsecond page line\n")
#  per-page plain text + the joined markdown, one open, one pass

# the lane vocabulary: "oxide" is the engine "auto" already routes PDF to,
# "anydoc" a capability refusal pointing at the conversion pair
tors.documents.pdf_extract("tests/engines_corpus/engines_two_page.pdf", backend="oxide") == (
    pages,
    markdown,
)
# True: the same pdf_oxide lane either way, byte-identical answers
try:
    tors.documents.pdf_extract("tests/engines_corpus/engines_two_page.pdf", backend="anydoc")
except ValueError as exc:
    exc
    # ValueError('backend "anydoc" cannot serve the per-page text probe (the
    #  OCR-routing signal): anydoc\'s PDF surface is whole-document conversion
    #  only — to_markdown/to_text with backend="anydoc" (NeedsOcrError is that
    #  lane\'s scanned-page signal); use backend=\'auto\' or \'oxide\' here')
    #  the capability refusal, its message the pointer at the pair
```

**Async**: `await tors.documents.aio.pdf_extract(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.pdf_page_count`

```python
def pdf_page_count(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
) -> int: ...
```

The page tree and nothing else, no content extraction. For gating expensive
downstream work (an OCR or conversion pass that scales with page count) without
paying for any of it. `password=` unlocks an encrypted PDF; without it the entry
fails closed at open with a plain `ValueError` carrying `.kind == "encrypted"`
(see the shared lane note in [`pdf_extract`](#torsdocumentspdf_extract) above).
`backend=`/`max_bytes=` follow that same shared lane note: auto/oxide run
pdf_oxide byte-identically, `backend="anydoc"` the capability refusal (a count
that engine's reader never returns on success), an explicit budget binding
pre-read.

```python
import tors.documents

tors.documents.pdf_page_count("tests/engines_corpus/engines_two_page.pdf")
# 2
```

**Async**: `await tors.documents.aio.pdf_page_count(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.pdf_page_labels`

```python
def pdf_page_labels(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
) -> list[str | None]: ...
```

The page label a reader displays, per page (`"i"`, `"A-1"`, `"12"`): the ISO
32000 §12.4.2 numbering tree and nothing else, no content extraction, one
GIL-free pass. Citations and UIs name pages the way the document does, not by
0-based ordinal — this is the surface that carries those names.

`None` means the page DECLARES no label — no `/PageLabels` tree at all, or the
page sits before the tree's first range (gaps exist only there; the list is
always the page count long, page order) — and is the caller's
fabricate-an-ordinal signal: no label is ever fabricated here. A declared
label is always a `str`, including the empty string: a styleless range (`/S`
absent) with no prefix declares the empty label, and a styleless range WITH a
prefix yields that same string for every page it covers (constant labels — a
per-page counter only the numbered styles carry). A prefix that fails to
decode (unmapped PDFDocEncoding bytes dropped; invalid UTF-16) is silently
lost, so such a page can also answer `Some("")` (styleless) or the bare
number (a style present).

The covering rule is the engine's minus its ordinal fallback: the last range
in the stable-sorted tree with `start_page ≤ i` covers page `i`; two ranges
sharing a start page resolve to the last in traversal order (root `/Nums`
before `/Kids`, kids in array order). Labels render on u64 arithmetic under
the bounded-label law: a label the render builds past 4 KiB bounds OUT to
`None` for that page, never a truncated numeral — the subtractive Roman
render is one char per thousand of the value, so a legal `/St 4294967294`
renders 4,294,967 chars per page (858,994,700 total chars and 1.67 GiB RSS
at 200 pages, measured before the bound), a value display-prohibitive by
construction; decimal and alpha renders are O(log n) and never reach the
bound. The same 4 KiB bound covers the range's `/P` prefix, measured in
Unicode scalar values: a prefix past the bound bounds every page it
covers out to `None` before the number renders; one that fits alone but
not together with the number's render also bounds out, before the
combined label is allocated — so a few-KB tree cannot re-emit a megabyte
prefix on every page it covers. Above that sits a document-wide
16 MiB ceiling on the labels' total UTF-8 output: the label that would
cross it raises `ValueError` for the whole call, never a partial list.
Before rendering, the extraction seam charges a conservative upper bound on
every `/Nums` reference's decoded `/P` against a 16 MiB extraction ceiling and
raises `ValueError` when that bound crosses it (repeated references to one
shared dictionary are charged once per reference). The
arithmetic itself never panics or wraps; an over-u32 `/St`
carries the engine's own parse-time truncation, e.g. `/St 5000000000` reads
back as `705032704`. Rotation and crop are irrelevant
(tree data). A corrupt tree (a non-dict `/PageLabels`, tree node, `/Kids`
member, or label entry) is presented as "no labels" — every page `None`, the
content-read-failure law, the same list a tree-less document answers; that is
a deliberate masking, stated here the way `tables_refused: false` is.

The styles: decimal (`D`), uppercase/lowercase Roman (`R`/`r`, the
subtractive table under the 4 KiB label bound — 4000 is `MMMM`; a value
whose render passes the bound answers `None`, never a truncated numeral),
uppercase/lowercase alpha (`A`/`a`, bijective base-26 — Z
wraps to AA), and the styleless label-only form. `/St` offsets where the
range's numbering starts (positive; `/St 0`/`-3` read as the default 1);
`/P` prefixes as UTF-16BE (with BOM) or PDFDocEncoding text strings.

`backend=`/`password=`/`max_bytes=` follow the family's shared lane note in
the [`pdf_extract`](#torsdocumentspdf_extract) section above: auto/oxide run
pdf_oxide byte-identically, `backend="anydoc"` the capability refusal (the
numbering tree is a surface its reader never renders), an explicit budget
binding pre-read. `password=` unlocks an encrypted PDF; the door governs
UNCHANGED: a locked document raises the door `ValueError` carrying
`.kind == "encrypted"` (never ciphertext
labels: the labels are read from encrypted string objects, and the engine's
extractor would return ciphertext prefixes on a locked file; `open()` is the
only gate), and owner-password-only files authenticate with the empty
password and read their decrypted labels.

```python
import tors.documents
from documents import generate_pdf_page_labels  # tests/documents.py; run from the repo root

tors.documents.pdf_page_labels(data=generate_pdf_page_labels())
# ['iii', 'iv', 'v', 'A-1', 'A-2', 'cover']
#  lower-roman from 3, decimal with the "A-" prefix, the constant "cover"
tors.documents.pdf_page_labels(data=b"%PDF-1.4\n...")   # a tree-less PDF
# [None, None]: declared nowhere — fabricating the ordinal is the caller's call
```

**Async**: `await tors.documents.aio.pdf_page_labels(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.pdf_page_markdown`

```python
def pdf_page_markdown(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[str]: ...
```

One GFM markdown string per selected page: the per-page sibling of
[`to_markdown`](#torsdocumentsto_markdown-torsdocumentsto_text), from **one open and one
parse**. It replaces two workarounds, each with its own defect: the
`for i in range(pdf_page_count(...)): to_markdown(..., pages=[i])` loop
reopens and reparses the document once per page (a full parse paid O(pages)
times), and splitting `to_markdown`'s whole-document output on its
`"\n---\n\n"` separator is unsound the moment a page's own content carries a
literal `---` line. Here the page boundary is the list position, never a text
marker: `"\n---\n\n".join(pdf_page_markdown(..., pages=p)) ==
to_markdown(..., pages=p)[1]` byte-for-byte for every PDF and selection,
including pages whose markdown contains `---` lines.

`pages=None` (the default) returns one entry per physical page in document
order, parallel 1:1 with [`pdf_page_count`](#torsdocumentspdf_page_count),
[`pdf_page_labels`](#torsdocumentspdf_page_labels), and the full
[`page_layout`](#torsdocumentspage_layout); a zero-page PDF returns `[]`. A
blank, empty, or image-only (scanned) page stays `""` at its own index — never
omitted, never an error: "no such page" (a refusal) and "an empty page" (an
entry) never share a value.

`pages=` selects 0-based page indices exactly as
[`to_markdown`'s `pages=`](#torsdocumentsto_markdown-torsdocumentsto_text) does (an `int`, a
list, or a half-open `(start, stop)` tuple; the same `TypeError`/`ValueError`
refusals, bounds validated against the real page count), and it normalizes the
same way: **for an explicit list, the output is parallel to
`sorted(set(pages))` — document order, each selected page once — not to the
caller's input order.** An integer is a singleton selection; a tuple expands
to its half-open range before the same rule applies. Selecting a scanned page
returns its own `""`; skipping it omits that entry. Carry the normalized
physical indices alongside a subset when mapping its entries back to the full
document.

`backend=`/`password=`/`max_bytes=` follow the family's shared lane note in the
[`pdf_extract`](#torsdocumentspdf_extract) section above: auto/oxide run
pdf_oxide byte-identically, `backend="anydoc"` the capability refusal raised
under the GIL before any work runs (its PDF surface is the whole-document
conversion pair), the encrypted door governs unchanged (a locked document
raises the family's `ValueError` with `.kind == "encrypted"`, never empty page
strings), and an explicit budget binds pre-read. The whole open+parse+convert pass runs GIL-free: one
`py.detach`, the family's shape.

`max_pages=` is [`pdf_extract`'s pre-extraction
ceiling](#torsdocumentspdf_extract) applied to the normalized selection's
length: `pages=None` is bounded by the document's page count, and `pages=` by
`sorted(set(pages))`'s length. An over-limit call raises the same plain
`ValueError` after the selection resolves and strictly before the first
selected page is converted, so it is refused even when that page is damaged.
That `ValueError` carries `.kind == "page_limit_exceeded"`, like
`pdf_extract`'s own ceiling. It never truncates.

Citing across surfaces: the per-page lists line up only when they describe the
same bytes. When zipping `pdf_page_markdown` with `pdf_page_labels` or
`page_layout`, hand **the same `bytes` object to every call** (`data=raw`, not
`path=` re-read per call) — then a concurrent rewrite of the file on disk (an
atomic replace, a new revision landing between calls) cannot skew the page
indices the surfaces align on. For a `pages=` subset, also align through the
normalized physical indices (and pass the same selection to `page_layout`);
sharing bytes prevents revision skew, not a full-list/subset length mismatch.

```python
from pathlib import Path

import tors.documents

raw = Path("tests/engines_corpus/engines_two_page.pdf").read_bytes()

tors.documents.pdf_page_markdown(data=raw)
# ['first page line\n', 'second page line\n']

# the join oracle: the list IS the whole-document conversion, page-marked
"\n---\n\n".join(tors.documents.pdf_page_markdown(data=raw)) == (
    tors.documents.to_markdown(data=raw)[1]
)
# True

# a selection normalizes into document order: parallel to sorted(set(pages)),
# never the caller's input order — [1, 0, 1] is pages 0 and 1, once each
tors.documents.pdf_page_markdown(data=raw, pages=[1, 0, 1])
# ['first page line\n', 'second page line\n']

# the citation loop: labels and per-page markdown from the SAME bytes object,
# so a concurrent rewrite of the file on disk can never skew the alignment
labels = tors.documents.pdf_page_labels(data=raw)
marks = tors.documents.pdf_page_markdown(data=raw)
citations = [
    (
        labels[page] if labels[page] is not None else f"page {page}",
        markdown,
    )
    for page, markdown in enumerate(marks)
    if markdown
]
# [('page 0', 'first page line\n'), ('page 1', 'second page line\n')]
#  both labels are None here (no /PageLabels tree): the ordinal fallback is
#  the caller's call, never fabricated on the labels surface. Test explicitly
#  for None: "" is a declared empty label, not a fallback signal.
```

**Async**: `await tors.documents.aio.pdf_page_markdown(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.pdf_page_text`

```python
def pdf_page_text(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
    layout: Literal["raw", "visual", "paragraphs"] = "raw",
    max_pages: int | None = None,
) -> list[str]: ...
```

One plain-text string per selected page: the standalone form of
[`pdf_extract`](#torsdocumentspdf_extract)'s per-page text, from **one open and
one parse**. It is the surface for a caller that wants only the text layer (the
OCR-routing signal): `pdf_extract` returns that list *and* the whole-document
markdown, and this one pays for the text alone, still opening and parsing the
document once instead of reopening it per page.

The cross-surface oracle: for the same selection **and the same `layout=`**, the
list is byte-identical to `pdf_extract(..., layout=...)`'s `[0]` (the whole
document) or to its entries at the normalized physical indices (a `pages=`
subset) — both are the same per-page text pass under the same option.

`layout=` is `pdf_extract`'s option with the same contract: `"raw"` (the
default) is pdf_oxide's own per-page assembly, `"visual"` reads the page's
detected text flows one at a time (block breaks at column, crossing-band,
table-record, and vertical-gap boundaries; a `/Rotate 90|180|270` page and a
cardinal rotated run read in their own upright frame, stacked blocks read band
by band with wrapped table cells rebuilt into whole records, and a disjoint
rotated frame reads as its own block: one strictly above the body first, a
margin stamp or a folio below after it), and `"paragraphs"` adds
canonical paragraph restoration on top of that order (heading blocks, list
items and their continuations, indented first lines, and short lines that
wrapped early, while lines of a rebuilt table record keep the record breaks
visual mode chose and take none of the prose rules). Both
ordered modes read a page's classified furniture last (a typed `/Artifact`
header, footer, watermark, page number, or layout/background chrome, or a
standalone margin page number) and keep a run the engine's running
header/footer heuristic only guesses at
(`Pagination(Other)`) in its geometric place, because that stamp also lands on
ordinary body lines that repeat a digit-collapsed shape near the top or bottom
of consecutive pages. They fall back to `"raw"` byte for byte where the page's
layout cannot be determined. A non-`str` is a `TypeError` and a string
outside `("raw", "visual", "paragraphs")` a `ValueError`, both naming `layout`,
raised under the GIL before any file is read or decrypted.

`pages=None` (the default) returns one entry per physical page in document
order, parallel 1:1 with [`pdf_page_count`](#torsdocumentspdf_page_count),
[`pdf_page_labels`](#torsdocumentspdf_page_labels),
[`pdf_page_markdown`](#torsdocumentspdf_page_markdown), and the full
[`page_layout`](#torsdocumentspage_layout); a zero-page PDF returns `[]`. A
blank, empty, or image-only (scanned) page stays `""` at its own index — never
omitted, never an error: "no such page" (a refusal) and "an empty page" (an
entry) never share a value.

`pages=` selects 0-based page indices exactly as
[`pdf_page_markdown`'s](#torsdocumentspdf_page_markdown) does (an `int`, a list,
or a half-open `(start, stop)` tuple; the same `TypeError`/`ValueError`
refusals, bounds validated against the real page count), and it normalizes the
same way: **for an explicit list, the output is parallel to
`sorted(set(pages))` — document order, each selected page once — not to the
caller's input order.** An integer is a singleton selection; a tuple expands to
its half-open range before the same rule applies. Selecting a scanned page
returns its own `""`; skipping it omits that entry. Carry the normalized
physical indices alongside a subset when mapping its entries back to the full
document.

`backend=`/`password=`/`max_bytes=` follow the family's shared lane note in the
[`pdf_extract`](#torsdocumentspdf_extract) section above: auto/oxide run
pdf_oxide byte-identically, `backend="anydoc"` the capability refusal raised
under the GIL before any work runs (its PDF surface is the whole-document
conversion pair), the encrypted door governs unchanged (a locked document
raises the family's `ValueError` with `.kind == "encrypted"`, never empty page
strings), and an explicit budget binds pre-read. The whole open+parse+extract pass runs GIL-free: one
`py.detach`, the family's shape.

`max_pages=` is [`pdf_extract`'s pre-extraction
ceiling](#torsdocumentspdf_extract) applied to the normalized selection's
length, with the same plain `ValueError` carrying `.kind ==
"page_limit_exceeded"` and the same pre-extraction
precedence described for
[`pdf_page_markdown`](#torsdocumentspdf_page_markdown). It never truncates.

Citing across surfaces: the per-page lists line up only when they describe the
same bytes. When zipping `pdf_page_text` with `pdf_page_labels` or
`page_layout`, hand **the same `bytes` object to every call** (`data=raw`, not
`path=` re-read per call) — then a concurrent rewrite of the file on disk (an
atomic replace, a new revision landing between calls) cannot skew the page
indices the surfaces align on. For a `pages=` subset, also align through the
normalized physical indices.

```python
from pathlib import Path

import tors.documents

raw = Path("tests/engines_corpus/engines_two_page.pdf").read_bytes()

tors.documents.pdf_page_text(data=raw)
# ['first page line', 'second page line']

# the cross-surface oracle: the list IS `pdf_extract`'s per-page text
tors.documents.pdf_page_text(data=raw) == tors.documents.pdf_extract(data=raw)[0]
# True

# a selection normalizes into document order: parallel to sorted(set(pages)),
# never the caller's input order — [1, 0, 1] is pages 0 and 1, once each
tors.documents.pdf_page_text(data=raw, pages=[1, 0, 1])
# ['first page line', 'second page line']

# the citation loop: labels and per-page text from the SAME bytes object,
# so a concurrent rewrite of the file on disk can never skew the alignment
labels = tors.documents.pdf_page_labels(data=raw)
texts = tors.documents.pdf_page_text(data=raw)
citations = [
    (
        labels[page] if labels[page] is not None else f"page {page}",
        text,
    )
    for page, text in enumerate(texts)
    if text
]
# [('page 0', 'first page line'), ('page 1', 'second page line')]
#  both labels are None here (no /PageLabels tree): the ordinal fallback is
#  the caller's call, never fabricated on the labels surface. Test explicitly
#  for None: "" is a declared empty label, not a fallback signal.
```

**Async**: `await tors.documents.aio.pdf_page_text(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.pdf_security`

```python
def pdf_security(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
) -> PdfSecurity: ...
```

The typed encryption/permissions probe: report the document's security state;
never unlock beyond the supplied password, never raise for a state the caller
asked about. Right now "can I read this document and what does it allow" is
answered by poking (open it, try `authenticate("")`, look at `permissions()`,
then see which call refuses); this answers it in one call — and the
fail-closed door stays every content surface's single encryption authority:
this surface REPORTS state instead of raising on it (the doctrine's one
documented carve-out).

The four fields, read together (they are not one boolean). **Reading rule**:
`readable = !encrypted || unlocked_with_supplied_password ||
owner_password_only`.

- `encrypted: bool` — the document carries an `/Encrypt` entry (handler
  present, or the trailer names one), before and regardless of any
  authentication.
- `unlocked_with_supplied_password: bool` — the content was readable under
  the credentials THIS call held: the supplied password's result when one
  was given, else the empty-password open law (`password=None` MEANS the
  implicit empty attempt, never "no attempt"). A supplied password on an
  unencrypted document is a no-op, never an error.
- `permissions: PdfPermissions | None` — the declared `/P` permission flags
  (below): `None` when unencrypted AND when the `/Encrypt` dict fails to
  initialize; `Some` otherwise, INCLUDING pre-authentication. `/P` is
  advisory (§7.6.3.2): this probe reports, callers enforce.
- `owner_password_only: bool` — the empty password authenticated: the
  owner-password-only shape whose content surfaces read fine with no
  password. An inference from the open's own single implicit empty attempt,
  never a credential-kind probe (the engine never exposes user-vs-owner):
  an empty OWNER password with a non-empty USER password also reports true.
  Honest meaning: "the empty string opens this document".

The trap cell, named: **a wrong supplied password on an owner-password-only
document reports `unlocked=False, owner_password_only=True`** while
`pdf_page_count(…, "wrong")` raises — the door is deliberately stricter than
the reading rule; never read `unlocked == false` as "locked".

Three distinct states collapse into `encrypted == True && permissions is
None` and are NOT distinguishable: a malformed `/Encrypt` dict, an
unsupported `/V`/`/R`, and a crypto-policy denial (`fips_strict`'s R≤4/MD5
refusal). A caller cannot tell "needs a password" from "this build/policy
refuses the cipher" — deliberate, and the report is IDENTICAL with or
without a supplied password. `Some(permissions)` vs `None` reads "the /P
dict parsed and its flags are these" vs "no password answer exists in this
build". One password is tried per call (the supplied one) plus the open's
own single implicit empty attempt: no amplification, no dictionary walk.

`backend=`/`max_bytes=` follow the family's shared lane note in the
[`pdf_extract`](#torsdocumentspdf_extract) section above (auto/oxide
byte-identical, `"anydoc"` the capability refusal — the /Encrypt state is a
report its reader never makes — an explicit budget binding pre-read).

```python
import tors.documents
from documents import ENGINES_CORPUS  # tests/documents.py; run from the repo root

report = tors.documents.pdf_security(data=ENGINES_CORPUS["pdf_two_page"])
report.encrypted, report.permissions
# (False, None): no /Encrypt dict, no /P to report

# an RC4-128 user-locked fixture (the helper in tests/documents.py, the
# same behavioral fixture the fail-closed door tests use)
from documents import encrypted_pdf

report = tors.documents.pdf_security(data=encrypted_pdf())
report.encrypted, report.unlocked_with_supplied_password
# (True, False): locked, and no password was supplied
report = tors.documents.pdf_security(data=encrypted_pdf(), password="torque")
report.unlocked_with_supplied_password, report.owner_password_only
# (True, False): the right password unlocks; the empty string does not
```

**Async**: `await tors.documents.aio.pdf_security(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.PdfDocument`

```python
class PdfDocument:
    @staticmethod
    def open(path: str | os.PathLike[str] | None = None, data: bytes | None = None,
             password: str | None = None, backend: Backend | str = Backend.AUTO,
             max_bytes: int | None = None) -> PdfDocument
    @property
    def closed(self) -> bool
    @property
    def page_count(self) -> int
    def security(self) -> PdfSecurity
    def close(self) -> None
    def __enter__(self) -> PdfDocument
    def __exit__(self, exc_type, exc, tb) -> None
    def classify(self, treat_invisible_text_as_scanned: bool = False,
                 pages=None, max_pages: int | None = None) -> PdfClassification
    def extract(self, layout: Literal["raw", "visual", "paragraphs"] = "raw",
                max_pages: int | None = None) -> tuple[list[str], str]
    def link_uris(self, max_pages: int | None = None) -> list[list[str]]
    def outlines(self, max_pages: int | None = None) -> list[PdfOutlineItem]
    def form_fields(self, max_pages: int | None = None) -> list[PdfFormField]
    def page_labels(self) -> list[str | None]
    def page_markdown(self, pages=None, max_pages: int | None = None) -> list[str]
    def page_text(self, pages=None, layout: Literal["raw", "visual", "paragraphs"] = "raw",
                  max_pages: int | None = None) -> list[str]
    def to_markdown(self, pages=None) -> str
    def to_text(self, pages=None) -> str
    def page_geometry(self, max_pages: int | None = None) -> list[PageGeometry | None]
    def page_layout(self, pages=None, max_pages: int | None = None) -> list[PageLayout]
    def page_tables(self, pages=None) -> list[PageTables]
    def page_images(self, pages=None,
                    decode: Literal["container", "pixels"] | None = None,
                    max_image_bytes: int | None = None) -> list[PageImagesData]
    def page_text_chars(self, pages=None) -> list[PageCharsData]
```

A PDF opened once and read many times. `PdfDocument.open` runs the standalone
family's source, password, backend, and `max_bytes` validation plus the native
depth scans, parse, fail-closed encryption door, page-tree walk, and checked
page count once. A locked PDF raises at `open` unless `password=` unlocks it;
[`pdf_security`](#torsdocumentspdf_security) remains the non-raising
locked-state probe. That refusal is a plain `ValueError` with pdf_oxide's
message verbatim plus `.kind == "encrypted"`, so
`getattr(exc, "kind", None) == "encrypted"` classifies it without matching the
text or re-reading the bytes; a wrong password is the separate "did not
unlock" refusal, with no `.kind`. The tag classifies the encryption gate and
does not promise that a password unlocks the document (a malformed `/Encrypt`
dictionary reaches the same refusal). The nine raising standalone `pdf_*`
probes and the async twin below carry the same tag. A read refused by the
caller's `max_pages=` ceiling raises its standalone twin's plain `ValueError`
carrying `.kind == "page_limit_exceeded"`. `backend="anydoc"` is
refused before any work runs (this surface needs the per-page engine anydoc's
PDF lane does not expose).

The reads share the standalone calls' per-page implementations, so their
answers cannot drift: `page_count` and `security()` are the cached `O(1)`
reads captured at open, and the fifteen engine-backed methods
(`classify`, `extract`, `link_uris`, `outlines`, `form_fields`, `page_labels`,
`page_markdown`, `page_text`, `to_markdown`, `to_text`, `page_geometry`,
`page_layout`, `page_tables`, `page_images`, `page_text_chars`) take the same
options and return the same values as their standalone twins
([`pdf_classify`](#torsdocumentspdf_classify),
[`pdf_extract`](#torsdocumentspdf_extract),
[`pdf_outlines`](#torsdocumentspdf_outlines),
[`pdf_form_fields`](#torsdocumentspdf_form_fields), and the sections below),
except that handle `to_markdown` and `to_text` return `str` directly rather
than `(Format, str)` because the handle is already a PDF. Each one releases
the GIL and runs on the native parser stack exactly as the standalone call
does.

Lifecycle: `closed` is safe to read after `close()`, `close()` is idempotent,
and newly issued reads after close raise `ValueError("PdfDocument is closed")`.
Already in-flight detached reads keep their own `Arc` reference and finish
cleanly even if `close()` runs concurrently. The class is a context manager
whose `__exit__` closes and returns `None`. The native class keeps the document
behind a mutex holding an `Arc`: readers clone the `Arc` briefly and never hold
the lock across a read, `close()` releases the document off the GIL, and
finalization also drops it off the GIL whenever the interpreter can be attached
(falling back to dropping in place when it cannot, such as during GC traversal
or interpreter shutdown).

```python
import tors.documents
from tests.documents import ENGINES_CORPUS  # run from the repository root

with tors.documents.PdfDocument.open(data=ENGINES_CORPUS["pdf_two_page"]) as doc:
    doc.page_count           # 2, cached at open
    doc.outlines()           # [], no outline tree in this document
    doc.form_fields()        # [], no AcroForm in this document
    doc.page_markdown()      # the same two strings as pdf_page_markdown
    doc.to_text()            # the same text as to_text(...)[1]
# closed here; doc.page_count now raises ValueError("PdfDocument is closed")
```

**Async**: [`tors.documents.aio.AsyncPdfDocument`](#torsdocumentsaio) is the
awaitable twin, with `open_pdf(...)` as its async context manager.

## `tors.documents.pdf_link_uris`

```python
def pdf_link_uris(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[list[str]]: ...
```

The `/Annots` link walk: for every page, the URIs of its link annotations whose action
is a URI, in annotation order, one `list[str]` per page, page order, empty lists for
pages without link annotations. This is the raw navigation surface, deliberately
beside the markdown's inline `[text](uri)` links because the two answer different
questions: the markdown carries links whose visible text belongs in prose; this walk
carries every URI, including ones behind link rectangles whose text is not itself a
link (a "click here" button, an image, a bare rectangle) which no text rendering
surfaces at all. The caller that motivated it measured the difference on real
resumes: 60 documents, 16 links from the text layer, 34 from the annotations, a
quarter of candidates gained a LinkedIn/GitHub URL no text shape would show.

Verbatim and narrow, both on purpose: the lists are never deduped or canonicalized
(callers canonicalize differently: per-page review panels vs whole-document
projections), and only URI actions surface (`GoTo` is in-document navigation,
`GoToR` a remote file; neither is a web URI, and neither is fabricated into one).
Malformed annotation dictionaries are skipped by the engine's parser, not propagated
as page failures. `backend=`/`max_bytes=` follow the family's shared lane note in
the [`pdf_extract`](#torsdocumentspdf_extract) section above; the annotation walk
is pdf_oxide's reader (auto/oxide byte-identically), and `backend="anydoc"` the
capability refusal: anydoc has no annotation surface at all.
`password=` unlocks an encrypted PDF; without it the entry fails closed at open
with a plain `ValueError` carrying `.kind == "encrypted"` per the
[`pdf_extract`](#torsdocumentspdf_extract) shared note above (never empty lists
masquerading as "no links").

**`max_pages=`** is the same pre-inspection ceiling the extraction and
inspection surfaces take, charged against the document's total page count
(this walk has no `pages=` selection): a positive `int` (a bool or non-int is
a `TypeError`, zero or negative a `ValueError`, both naming `max_pages`), or
`None` (the default) for no caller ceiling. A document with more pages raises
a plain `ValueError` (`PDF extraction count N exceeds the max_pages ceiling of
M`), carrying `.kind == "page_limit_exceeded"`, after the page tree is
counted and before any page's annotations are read,
so the refusal wins even when the first page itself is damaged. Values above
50,000 are accepted; the 50,000-page document safety cap still applies
independently and stays untagged. The argument never truncates: an over-limit
call refuses
instead of returning a partial walk.

```python
import tors.documents

tors.documents.pdf_link_uris("tests/engines_corpus/engines_link.pdf")
# [["https://handbook.example.com/guide"]]: page 0's one link annotation
tors.documents.pdf_link_uris("tests/engines_corpus/engines_two_page.pdf")
# [[], []]: no link annotations anywhere, empty lists, never fabricated
tors.documents.pdf_link_uris("tests/engines_corpus/engines_link.pdf", max_pages=1)
# [["https://handbook.example.com/guide"]]: the one-page fixture fits a budget of 1
tors.documents.pdf_link_uris("tests/engines_corpus/engines_two_page.pdf", max_pages=1)
# ValueError: PDF extraction count 2 exceeds the max_pages ceiling of 1
```

**Async**: `await tors.documents.aio.pdf_link_uris(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.pdf_outlines`

```python
def pdf_outlines(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PdfOutlineItem]: ...
```

The document's bookmarks in flat preorder: one `PdfOutlineItem` per
`/Outlines` entry, ordered exactly as a reader expands the tree. Each item
carries its decoded `title` (`""` when `/Title` is absent or not a PDF text
string), its 0-based nesting `level` (`0` at top level), its 0-based preorder
`parent` index (`None` exactly when `level == 0`, otherwise strictly less than
its own index), its resolved physical `page_index` (`None` when absent,
dangling, or non-local), and `uri` for a `/A << /S /URI /URI (...) >>` action
only.

Destination rules: `/Dest` wins over `/A` whenever both appear, even when
`/Dest` resolves to nothing; `/A /S /GoTo` resolves `/D` locally; `/A /S /URI`
decodes `/URI` into `uri` and leaves `page_index` `None`; every other action
(`/GoToR`, `/GoToE`, `/Launch`, `/Named`, `/JavaScript`, missing or unknown)
leaves both `page_index` and `uri` `None`, so a remote file target is never
attributed to a local page. Explicit local destinations `[page_ref, ...]`
resolve through the document's page index; named destinations resolve through
a single lazy index over catalog `/Dests` and `/Names -> /Dests` preserving
raw byte keys, unwrapping `<< /D [...] >>` dictionaries and indirect
references. Unresolved names and dangling page references answer `None`.

A document with no `/Outlines` (or `/Outlines null`) returns `[]` without
building a page index. A non-dictionary `/Outlines`, a cyclic or duplicated
outline item reference, a cyclic or shared named-destination tree, and any
graph or text budget breach raise `ValueError` and return no partial list.
Per-call caps: at most 100 graph levels, 200,000 examined graph nodes, and
16 MiB of cumulative decoded text; a walk at a cap succeeds and one past it
refuses.

`backend=`/`max_bytes=`/`password=`/`max_pages=` follow the PDF family's
shared lane note in the [`pdf_extract`](#torsdocumentspdf_extract) section
above: `"auto"` and `"oxide"` run pdf_oxide byte-identically, `"anydoc"` is the
capability refusal raised under the GIL before any work runs, `password=`
unlocks an encrypted PDF (a locked document fails closed with
`.kind == "encrypted"`), an explicit `max_bytes=` binds pre-read, and
`max_pages=` is a pre-inspection ceiling on the document's total page count,
refused with `.kind == "page_limit_exceeded"` after the page tree is counted
and before any outline work runs. The whole read, open, and walk runs
GIL-free in one `py.detach`; entries are owned and stay valid after
`PdfDocument.close()`.

```python
import tors.documents
from tests.documents import generate_pdf_outline_guide  # run from the repository root

items = tors.documents.pdf_outlines(data=generate_pdf_outline_guide())
items
# [PdfOutlineItem(title="Overview", level=0, parent=None, page_index=0, uri=None),
#  PdfOutlineItem(title="Install", level=1, parent=0, page_index=1, uri=None),
#  PdfOutlineItem(title="Web manual", level=2, parent=1, page_index=None, uri="https://handbook.example.com/guide"),
#  PdfOutlineItem(title="Appendix", level=0, parent=None, page_index=1, uri=None)]
[(item.level, item.parent, item.page_index) for item in items]
# [(0, None, 0), (1, 0, 1), (2, 1, None), (0, None, 1)]
```

**Async**: `await tors.documents.aio.pdf_outlines(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.pdf_form_fields`

```python
def pdf_form_fields(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PdfFormField]: ...
```

The document's AcroForm terminal fields and their visual widgets, in document
preorder. Only terminal fields are emitted: non-terminal grouping containers
(such as `topmostSubform[0]`) and anonymous junk dictionaries are skipped, and
widgets on pages that are not linked from `/AcroForm /Fields` are not
synthesized. `/FT`, `/Ff`, and `/V` inherit down `/Kids` with local overrides,
`/T` composes by dot-join into the field name, and `/TU` and choice `/Opt`
stay local to the field that carries them. A missing or unrecognized `/FT`
maps to `"unknown"` instead of failing the document. `/AcroForm /XFA` XML is
not parsed.

The field type vocabulary and its value rules:

- `"text"`: decoded `/V` string, or `None` when absent. A stream-valued `/V`
  returns `None` (the stream decryptor boundary is not exposed).
- `"checkbox"`: always `bool`. `/V /No` is `True`, `/Off` or an empty name is
  `False`, an absent `/V` falls back to any widget whose `/AS` is non-empty and
  not `"Off"`, and a `/V` that is neither a name nor a boolean is `False`.
- `"radio"`: `str | None`. `/V /Off` or an empty name is `None`; an absent `/V`
  falls back to the first widget whose `/AS` is non-empty and not `"Off"`.
- `"push_button"`: always `None`.
- `"combo_box"` / `"list_box"`: `str | list[str] | None` from `/V`; `/Opt`
  entries surface as `(export_value, display_label)` pairs in source order
  (`[export, display]` pairs keep both; a single string sets both equal).
- `"signature"`: always `bool`: `True` when `/V` resolves to a non-empty
  dictionary, `False` otherwise. This is presence only and never
  cryptographic verification: it does not check signer identity, document
  integrity, or certificate trust.
- `"unknown"`: best-effort `str`, `bool`, or `list[str]` from `/V`, else
  `None`.

`flags` is the effective unsigned 32-bit `/Ff` value (`0` when absent or
present-`null`); the derived `read_only` and `required` properties read bits 1
and 2. An absent `/Ff` inherits from its parent (defaulting to `0` at root), a
present `null` `/Ff` overrides inherited flags to `0`, and every other
non-integer, negative, or `> u32::MAX` `/Ff` value, or a `/FT /Btn` carrying
both the Radio (`1 << 15`) and Pushbutton (`1 << 16`) bits, fails closed with
`ValueError`.

Widget placement and geometry: each widget resolves its `/P` page through a
lazy page index, and only when at least one linked widget has no resolvable
`/P` does the call perform a single lazy scan of page `/Annots` arrays,
stopping once every widget is placed. An unplaced widget reports
`page_index = None` and `bbox = None` without failing the document; a placed
widget's `/Rect [x1, y1, x2, y2]` is normalized to
`(min(x1, x2), min(y1, y2), |x2 - x1|, |y2 - y1|)` and transformed through the
page's render frame into render-space `(x, y, w, h)` points: bottom-left
origin, y-up, CropBox intersected with MediaBox and `/Rotate` applied,
unclipped. Zero-width and zero-height boxes are valid. `bbox` is `None` when
`/Rect` is absent or non-finite, the widget is unplaced, or the page frame is
invalid. `appearance_state` is the raw `/AS` name. `on_state` is the active
`/AS` when it is non-empty, not `"Off"`, and present in `/AP /N`; otherwise
the lexicographically smallest non-empty non-`"Off"` key in `/AP /N`; otherwise
`None`.

Cyclic or shared field references, malformed `/AcroForm` or `/Fields`
values, and graph or text budget breaches fail closed with `ValueError` and no
partial output. Per-call caps: at most 100 graph levels, 200,000 examined
graph nodes, and 16 MiB of cumulative decoded text (each examined `/Annots`
entry, `/Opt` entry, and `/AP /N` entry charges the node budget).

`PdfFormField.__repr__` never prints `value` or `tooltip` (form values can
carry passwords, account numbers, or other PII): it prints a bounded `name`
preview, the field type, whether a value is set, and the options and widgets
counts only.

`backend=`/`max_bytes=`/`password=`/`max_pages=` follow the PDF family's
shared lane note in the [`pdf_extract`](#torsdocumentspdf_extract) section
above. The whole read, open, walk, and shared-view construction runs GIL-free
in one `py.detach`; entries stay valid after `PdfDocument.close()`.

```python
import tors.documents
from tests.documents import generate_pdf_form_survey  # run from the repository root

fields = tors.documents.pdf_form_fields(data=generate_pdf_form_survey())
[f.name for f in fields]
# ['applicant.name', 'applicant.agree', 'applicant.plan', 'applicant.contact', 'applicant.signature']
fields[0]
# PdfFormField(name="applicant.name", field_type="text", value_set=True, options=0, widgets=1)
fields[0].value, fields[0].tooltip, fields[0].read_only
# ('Ada Lovelace', 'Legal name', True)
fields[0].page_index, fields[0].bbox
# (0, (72.0, 700.0, 228.0, 20.0))
fields[2].options
# [('standard', 'standard'), ('pro', 'Pro plan')]
fields[3].value, [w.page_index for w in fields[3].widgets]
# ('email', [0, 1])
fields[3].widgets[1].bbox  # page 1 is rotated 90 degrees
# (100.0, 520.0, 20.0, 20.0)
fields[4].field_type, fields[4].value  # value dictionary present, not verified
# ('signature', True)
```

**Async**: `await tors.documents.aio.pdf_form_fields(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.pdf_classify`

```python
def pdf_classify(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    treat_invisible_text_as_scanned: bool = False,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_pages: int | None = None,
) -> PdfClassification: ...
```

The text-vs-image preflight over a PDF: no content conversion, no OCR,
no page rasterization (note that `pdf_oxide`'s `gather_page_signals` inspects
embedded images to measure image coverage and codec signals). The answer to
"does this PDF have a text layer, or does it need OCR", as a `PdfClassification`
(below): every inspected page's `PageKind` verdict, the inspected pages needing
OCR, the two derived routing booleans, and per-page inspection signals via
`.pages`.
Encrypted documents fail closed on every entry (`ValueError` carrying
`.kind == "encrypted"` at open per the [`pdf_extract`](#torsdocumentspdf_extract)
shared note above, pdf_oxide's security rule: a security state is never masked
as "all pages empty"; the one carve-out is `pdf_security`, which reports the
state instead of raising); `password=` unlocks one. Errors returned by `classify_page` (such as a missing
`/MediaBox`, a corrupt/null page object, or a `/Count` exceeding the `/Kids`
tree) also fail closed with a `ValueError` (or `OSError` on I/O errors) naming
the 0-based page index
(unlike `classify_document`'s blanket downgrade to `"empty"`). `pdf_oxide
0.3.78`'s best-effort `gather_page_signals` (its `extract_images(page)` call is
`unwrap_or_default()`d, and `extract_images_filtered` likewise) swallows image
decode failures instead of returning an error, so an undecodable image contributes
no measured area and `image_area_ratio` is `0.0` when none of the page's rasters
can be decoded. A textless page the
engine therefore calls `"empty"` whose MediaBox-clipped drawn raster box areas,
summed over paints (including overlaps) and counting only images at least two
pixels wide and tall, cover at least a hundredth of the page is reported as the
scan it is (`"scanned"` with reason `"no_text_layer_present"`) and enters
`pages_needing_ocr`, its measured signals unchanged. Genuine blank pages, unused
image resources, sub-threshold or off-page boxes, zero-area matrices, and images
with a pixel dimension below two stay `"empty"`. Drawn-raster recovery applies
only to textless `"empty"` pages, so an undecodable JBIG2 or JPX scan stamped
with clean native text (such as a page number or header) still classifies as
`"text"` under the engine's decode-blind short-text heuristic. Each selected
page is checked against the call-scoped Form XObject expansion guard before
`classify_page` runs: on unencrypted PDFs, pages or multi-page calls exceeding
the per-page or per-call nested Form XObject expansion or image-handle ceilings
fail closed with `ValueError` naming the 0-based page index before image
extraction runs (on encrypted PDFs, the guard bounds only page-level Form `Do`
and direct inline or XObject image counts without decrypting Form streams;
nested encrypted Form-to-Form fan-out remains an upstream `pdf_oxide` residual).
Errors returned by the handle or MediaBox reads also fail closed with page
context; the handle API's existing best-effort degradation for skipped
`/Contents` array members,
content-operator syntax damage, and non-budget skipped Form XObjects still
yields no boxes. Unselected pages outside `pages=` are never inspected:
retrying healthy pages with `pages=[i]` isolates them, whereas retrying an
over-budget or damaged page alone refuses identically (skipping or dropping that
page avoids its refusal).
`backend=`/`max_bytes=` follow the family's shared lane
note in the [`pdf_extract`](#torsdocumentspdf_extract) section above: auto/oxide
run pdf_oxide byte-identically, `backend="anydoc"` the capability refusal
(per-page classification; that engine's only per-page knowledge is the binary
needs-OCR refusal), an explicit budget binding pre-read.

`PageKind` is the per-page vocabulary: `"text"` (a native text layer), `"scanned"`
(image-dominated: OCR the page), `"image_text"` (hybrid: native text plus image
regions), `"mixed"`, or `"empty"`.
**`"empty"` is distinct from `"scanned"`**, and the distinction is the point: a blank
page is neither extractable nor an image to recover (not an error, not OCR work),
so `pages_needing_ocr` deliberately excludes it while including `"scanned"`,
`"image_text"`, and `"mixed"` pages. `has_text` is true when at least one
inspected page is `text`/`image_text`/`mixed` (under the default policy,
extraction will yield something; with `treat_invisible_text_as_scanned=True`,
an invisible OCR sidecar reclassified as `scanned` yields `has_text=False`
even though `pdf_extract` still returns that sidecar text); `image_only` is
true when every inspected page is `scanned` and there is at least one
inspected page (under the default policy, nothing local can read those pages
and they should be routed to an OCR stage; with
`treat_invisible_text_as_scanned=True`, an all-sidecar document reclassified
as `scanned` also yields `image_only=True` even though `pdf_extract` still
returns that sidecar text).

`pages=` (an `int`, a list, or a half-open `(start, stop)` tuple) classifies
only the selected 0-based pages, normalized into document order exactly as
[`pdf_page_markdown`'s `pages=`](#torsdocumentspdf_page_markdown) is, with
the same `TypeError`/`ValueError` refusals. Unselected pages, damaged ones
included, are never inspected, so they cannot poison the selection; a
document-level failure at open (malformed bytes, encryption, an invalid page
tree) still fails the whole call. `page_count` stays the document's total
physical page count, while `pages`, `page_kinds`, `pages_needing_ocr`,
`has_text`, and `image_only` describe only the selected pages: a subset of
scanned pages is `image_only` even when the rest of the document has text,
and the OCR indices are the selected pages' physical indices (with gaps),
not offsets into the subset. `pages=[]` raises the selection `ValueError`
(`pages= selected no pages: pass None for the whole document`).

**`max_pages=`** is a pre-inspection ceiling on the NORMALIZED `pages=`
selection (the document's page count when `pages=None`): an over-limit call
raises a plain `ValueError` (`PDF extraction count N exceeds the max_pages
ceiling of M`), carrying `.kind == "page_limit_exceeded"`, before any page is
classified, so it is refused even when the
first selected page is damaged. Argument validation for `max_pages=` runs last
among the binding-level option parses, under the GIL, so source-argument,
`backend=`, `max_bytes=`-value, flag, and `pages=`-shape errors precede an
invalid `max_pages=` value; at execution time, filesystem, input-budget
(`max_bytes=`), open/authentication, and `pages=` range errors also precede the
`max_pages=` ceiling, which runs after selection resolution and before page
classification. A `bool` or non-`int` is a `TypeError` and a value below one a
`ValueError`, both naming `max_pages`. Values above the document's own
50,000-page cap are accepted (that cap is the document's, enforced
independently at open).

The indices here are 0-based, like every page number this surface names; see the
convention note in the [`tors.documents`](#torsdocuments) section above.

**Short clean text is text, never a scan.** A page the engine reports as
`scanned` with reason `"glyph_mapping_missing"` whose only defect is the
engine's unfenced fragmented-word ratio becomes `text` with reason
`"native_text_high_confidence"`: the page carries one to seven words, no
raster image drawn on the page, at most 20% garbled glyphs, and words the
engine's own quality gate calls clean. The repair runs before the overlay
below and before `page_kinds`, `pages_needing_ocr`, `has_text`, and
`image_only` are derived; the measured per-page signals and word-shape
evidence are never re-measured or changed.

**`treat_invisible_text_as_scanned=True`** reports a forged scan as the scan it
is. An upstream `text` page whose image covers at least half the page
(`image_area_ratio >= 0.50`, with the page's drawn image boxes as the fallback
when that measurement falls short) and whose text is at least half invisible `3 Tr`
drawing (`invisible_text_ratio >= 0.50`) becomes `scanned` with reason
`"text_layer_below_threshold"` — the OCR sidecar text OCR itself wrote over a
scan is not a native text layer a caller can extract. The overlay runs BEFORE
`page_kinds`, `pages_needing_ocr`, `has_text`, and `image_only` are derived, so
every routing answer stays coherent; the measured per-page signals
(`text_area_ratio`, `image_area_ratio`, `invisible_text_ratio`,
`text_char_count`, and the word-shape evidence) are never re-measured or
changed. Image-free invisible text and invisible text under a small image keep
their verdict: there is no scan to re-OCR. The flag is strict: any non-`bool`
value (an `int` included) is a `TypeError` naming it, raised under the GIL
before any file is read or decrypted.

```python
import tors.documents

cls = tors.documents.pdf_classify("tests/engines_corpus/engines_mixed.pdf")
# PdfClassification(page_count=2, page_kinds=[<PageKind.TEXT: 'text'>,
#                   <PageKind.SCANNED: 'scanned'>], pages_needing_ocr=[1])
cls.has_text, cls.image_only, cls.pages_needing_ocr
# (True, False, [1]): page index 1 (0-based: the second page) is the scan

cls = tors.documents.pdf_classify("tests/engines_corpus/engines_blank.pdf")
# PdfClassification(page_count=1, page_kinds=[<PageKind.EMPTY: 'empty'>], pages_needing_ocr=[])
#  blank ≠ scanned: nothing to extract, nothing to recover, no OCR routing
```

**Async**: `await tors.documents.aio.pdf_classify(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.page_geometry`

```python
def page_geometry(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PageGeometry | None]: ...
```

The declared-box geometry probe: one entry per unit of the resolved format —
PDF pages, docx sections, pptx slides, xlsx worksheets (the raw layer's
kind filter: a chartsheet or dialog tab is NOT a unit — the same filter
the structure surface's sheet list applies, so the surfaces agree on the
same workbook), legacy
doc/xls/ppt sections — `None` where that unit declares no box, `[]` only for
zero units. Each `Some` entry is a `PageGeometry` (below): the render extent
in points with the axes swapped for a 90/270 PDF rotation (the turn already
applied), the engine-normalized `/Rotate` (a non-right-angle declaration
reports 0), and the declared CropBox reduced to the MediaBox (the effective
crop) as `crop` provenance — never re-applied. The unit-and-length table,
the office rows' raw-layer reads, and the office-row caveat are in
[documents.md](documents.md#page-geometry-and-layout).

`backend=` is `"auto"`/`"oxide"` — identical on this surface for every format
(the geometry lane is a property of the format, not a choice) — while
`"anydoc"` is refused where geometry is obtainable (pdf and the office
families: the capability refusal, raised before the authoritative read and
option parsing when the probe resolves the format — a ZIP whose outer directory lies past the prefix
resolves that tail directory first, and only one that will not defers
both decisions to the full read) and, with otherwise valid arguments, answered
`[None]` on the no-geometry row (no engine runs there, so no backend is
capability-refused; the `password=` and `max_pages=` applicability refusals
still apply). `pages=` does not exist on this surface: a page index cannot name
a section/slide/worksheet. `password=` unlocks an encrypted PDF; an explicit
`max_bytes=` binds before the read, `None` keeps the 32 MiB default ceiling
on the office leg (its parse amplifies the container into resident memory)
and on `msg` under `format=None` (its OLE sniff opens the container on either
input lane). Explicit `format="msg"` takes the zero-read door; the pdf row
and the other no-geometry rows carry no default ceiling. An input over an
explicit nonzero `max_bytes=` budget is refused at the source gate before the
core sequence; zero is threaded into that sequence. Within the core, refusal
order is: the format resolves first, then
the capability refusal, then the password-kind refusal, then the `max_pages=`
PDF-only refusal, then the zero-`max_bytes` refusal, then the engine's own
encrypted doors. On a PDF, the caller page ceiling follows the open and
page-tree count.

**`max_pages=`** is a pre-inspection ceiling on the document's page count.
This surface has no `pages=` selection (a page index cannot name a
section/slide/worksheet), so the ceiling is charged against the TOTAL count,
and it is strictly PDF-only: a non-PDF format raises `ValueError`
(`max_pages= applies to PDF documents only, not "docx"`) before its engine
runs, including on the no-geometry zero-read formats such as an explicit
`format="html"` or `format="msg"`. An over-limit PDF raises a plain
`ValueError` (`PDF extraction count N exceeds the max_pages ceiling of M`)
carrying `.kind == "page_limit_exceeded"`,
before the first page's box is read; the PDF-only applicability refusal above
stays untagged.

```python
import tors.documents

tors.documents.page_geometry("tests/engines_corpus/engines_two_page.pdf")
# [PageGeometry(width_pt=612.0, height_pt=792.0, rotation=0, crop=None),
#  PageGeometry(width_pt=612.0, height_pt=792.0, rotation=0, crop=None)]
tors.documents.page_geometry(data=b"unit,status\nT-101,healthy\nT-102,failing\n")
# [None]: a single-flow format's one entry, unit = whole document
```

A message is also a single flow of no declared geometry (`[None]` here, and
one empty unit on `page_layout`/`page_tables`/`page_images`/`page_text_chars`);
`format=None` bounds its OLE sniff at the 32 MiB default, while explicit
`format="msg"` takes the zero-read door, so the file's contents are never read
(its path is still validated).

**Async**: `await tors.documents.aio.page_geometry(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.page_layout`

```python
def page_layout(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
    max_pages: int | None = None,
) -> list[PageLayout]: ...
```

The layout probe: per unit of the resolved format's geometry lane, the
unit's geometry plus — PDF pages only — the page's text spans, text lines
(words nested), image boxes, and — where the detector can verify the page's
structure — structural column evidence (`columns`) and visual reading order
(`visual_order`, a full permutation of `0..len(spans)`), all in the page's
declared render space
(**points, bottom-left origin, y-up; /Rotate applied; one transform owned by
the library**, the same frame `page_geometry` declares; boxes are unclipped,
the page box is the consumer's clip; coordinates are single-precision f32 —
expect ~1e-4 pt quantization). Both `columns` and `visual_order` are `None`
on declined/indeterminate PDF pages and on every non-PDF row. One open per
call. Office rows serve their declared geometry with empty layout lists (no
office engine exposes text/image boxes); the no-geometry formats answer one
`geometry=None` entry.

The three honesty laws a highlight/evidence consumer must read first (full
statements in [documents.md](documents.md#page-geometry-and-layout)):
`rotation_degrees != 0` means the box is the engine's flattened
approximation and MUST NOT be used as a highlight box (wrong at every
non-zero content rotation, on any page); `is_artifact` reports the engine's
artifact stamp from either provenance (a declared `/Artifact`, or its running
header/footer heuristic), so `is_artifact == false` is NOT evidence of body
text and `is_artifact == true` is not proof of furniture (see the ordered
layouts' own rule below); and image boxes are
never visibility-filtered — an image wholly outside the visible box is
still returned with out-of-range coordinates, so the consumer clips.
Verified edge: the `rotation_degrees` flag does NOT cover
vertical writing — a WMode-1 run (tategaki; a Type0 font whose `/Encoding`
CMap name ends in `-V`, e.g. `/Identity-V`) carries
`rotation_degrees == 0.0` while its box is the flattened fiction at its
worst: measured (pdf_oxide 0.3.78, a 24pt 2-glyph run at (300, 700)):
span bbox `(300, 700, -48, 24)` — the run's vertical advance (-24 pt per
glyph) flattened onto x as a NEGATIVE width, the glyphs' true ink a
column at `(300, 652, 24, 72)` with zero overlap — and the line surface
re-lays the glyphs over the normalized box and reports the REVERSED text
(`"BA"` for `"AB"`, box `(252, 700, 48, 24)`). The engine's span carries
`wmode == 1`, but wmode is deliberately cut from this surface; treat
vertical-writing sources as outside the highlight-box guarantee entirely.

The text is its own stream, grounded per line: a line's text is its words'
texts joined with exactly one space (and no word's text carries
whitespace), so word offsets inside `line.text` are cumulative word lengths
plus one separator per gap. It is a reconstruction, not a slice of the
page: ground into this stream by line, never into `extract_text` output
(no `concat(spans) == extract_text` invariant exists).

`pages=` is PDF-only (a page index cannot name a section): a non-`None`
selection on any other format raises the conversion lane's own `ValueError`;
on a PDF it normalizes sort+dedup into document order, the output is
parallel to the NORMALIZED selection, and every entry carries its
`page_index` (the empty-selection and out-of-range errors are the
byte-pinned ones `to_markdown` raises). **`max_pages=`** is a pre-inspection
ceiling on that normalized selection's length: an over-limit call raises a
plain `ValueError` (`PDF extraction count N exceeds the max_pages ceiling of
M`) carrying `.kind == "page_limit_exceeded"`,
before any page is read, so it is refused even when the first
selected page is damaged. It is strictly PDF-only, refused on every other row
before the engine dispatch exactly as `pages=` is (that applicability refusal
stays untagged). `backend=`/`password=`/`max_bytes=`
behave exactly as on `page_geometry`, refusal order included (a malformed
`pages=`/`max_pages=`/`max_bytes` reports after the capability refusal).

Failure semantics on PDF pages are fail-closed for every error `pdf_oxide`
surfaces across its selected-page frame, text, and image-handle reads, as well
as for tors's call-scoped Form XObject expansion guard: errors returned by
`pdf_oxide` (for example, truncated or `null` page objects, `/Count > /Kids`,
missing or dangling `/MediaBox` targets, unreadable indirect `/XObject`
dictionary targets, or surfaced single-stream `/Contents` errors such as broken
`/FlateDecode` or non-stream targets) and unencrypted pages or multi-page calls
exceeding the nested Form XObject expansion or image-handle ceilings (or
encrypted PDFs exceeding page-level Form `Do` or direct inline or XObject image
counts without decrypting Form streams; nested encrypted Form-to-Form fan-out
remains an upstream `pdf_oxide` residual) raise `ValueError` (or `OSError`
on I/O errors) carrying 0-based page-index and read-stage context instead of
discarding them into blank entries. Stage labels (e.g. `(media box)`,
`(images)`) identify the failing read call rather than the damaged object, so a
broken `/Contents` stream or over-budget Form XObject expansion surfaces under
`images`. Failure is all-or-nothing across the requested selection while
unselected pages outside `pages=` are never inspected: retrying healthy pages
with `pages=[i]` isolates them, whereas retrying an over-budget or damaged page
alone refuses identically (skipping or dropping that page avoids its refusal).
Valid degenerate extents (`/MediaBox [0 0 0 0]`) short-circuit to
`geometry=None` with empty `spans`/`lines`/`images` before content reads run
(no frame to map into), so content corruption on a degenerate-extent page is
not reported. Beyond tors's own Form XObject expansion guard, `page_layout`
propagates only errors that `pdf_oxide` returns: failures that `pdf_oxide`
silently tolerates internally (for example, individual broken `/Contents` array
members, element-level `/MediaBox` coercion, unreadable `/CropBox` fallback to
`/MediaBox`, dangling or non-dictionary `/Resources`/`/Font` entries falling
back to defaults or empty spans, or non-budget individual `Operator::Do`
XObject misses) are not surfaced by the engine and still return partial or
default results. Honest empty outputs still succeed: valid blank pages,
scanned/image-only pages, undefined `/Contents` indirect references (resolved to
`null` by `pdf_oxide` per ISO 32000-1 §7.3.9), and decoded streams containing
unparseable content-stream tokens return the page's geometry with empty
`spans`/`lines` (and `images` as present).

```python
import tors.documents

pages = tors.documents.page_layout("tests/engines_corpus/engines_two_page.pdf")
pages[0].page_index, pages[0].spans[0].text, pages[0].spans[0].bbox
# (0, 'first page line', (50.0, 700.0, 71.36399841308594, 12.0))
line = pages[1].lines[0]
line.text, [(w.text, w.bbox) for w in line.words]
# ('second page line', [('second', (50.0, 700.0, 38.68798828125, 12.0)),
#                       ('page', (92.02398681640625, 700.0, 26.68798828125, 12.0)),
#                       ('line', (122.0479736328125, 700.0, 18.6719970703125, 12.0))])
" ".join(w.text for w in line.words) == line.text  # the join law, per line
# True
tors.documents.page_layout("tests/engines_corpus/engines_report.docx", pages=[0])
# ValueError: pages= applies to PDF documents only, not "docx"
```

**Async**: `await tors.documents.aio.page_layout(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.page_tables`

```python
def page_tables(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
) -> list[PageTables]: ...
```

The per-cell table-box probe: per unit of the resolved format's geometry lane,
the unit's geometry plus — PDF pages only — the page's detected tables with
per-cell text and boxes, all in the page's declared render space (**points,
bottom-left origin, y-up; /Rotate applied; one transform owned by the library**,
the same frame `page_layout` maps; boxes are unclipped — a cell box may lie
outside the page box, the consumer clips). One open per call. Office rows serve
their declared geometry with `tables: []` (tables are PDF-only in v1); the
no-geometry formats answer one `geometry=None` entry.

`tables_refused` is the entry's honesty flag, TRUE iff the surface deliberately
declined to serve a page whose inputs indicate possible table content. The
reading rule: `tables_refused: true` with `geometry.rotation != 0` → **frame
incoherence** — on pages where `/Rotate` and the drawn content disagree
(notably /Rotate 180 with ruled tables: the detector compares text in one frame
against rulings in another — a ruled table vanishes there, a 180-symmetric one
comes back with every cell's text 180°-swapped), this surface reports no tables
rather than wrong ones; `true` at rotation 0 → **the edge cap** (a page with
more table primitives than the markdown lane's own 1500-edge bail-out;
detection skipped) or **the unreadable path walk** (fail-closed: a failed
`extract_paths` refuses the page rather than deciding "no rulings" from an
input it couldn't read). FALSE for no-tables pages, for content-stream failures
(unknowable — `tables: []` stays indistinguishable from a no-tables page by
design), and on office rows (there `tables: []` is the
per-format capability statement and the entry's `format` field is the marker).

The three honesty laws a table consumer must read first (full statements in
[documents.md](documents.md#page-geometry-and-layout)): **cell boxes are
GEOMETRY, not ownership** — an empty intersection cell carries a box that is
declared grid geometry, not a claim on the text inside it, so cell bboxes must
NOT be used to subtract text from other surfaces (the engine's own assembly
needs per-cell token budgets to do that safely); **the table set is the public
spatial detector's answer** (spatial-only, unconsolidated) — `to_markdown`
renders a different, private pipeline (structure-tree-first for tagged PDFs,
fragment consolidation, the RTL guard, the edge cap, the relaxed wide-table
retry), so the sets can differ on ANY PDF; and **content inside a detected
table's area may appear in both this surface and `page_layout`** — neither
de-dups the other, there is no identity join.

`pages=`/`backend=`/`password=`/`max_bytes=` and the refusal order behave
exactly as on `page_layout` (the byte-pinned `pages=` errors, the capability
refusal first, the encrypted door before the `pages=` validation, `max_bytes`
inert on the pdf lane except the zero-value refusal, the office leg's 32 MiB
ceiling binding even though `tables` is always `[]` there).

```python
import tors.documents

# a no-tables page: empty, never an error, never a refusal
entry = tors.documents.page_tables("tests/engines_corpus/engines_two_page.pdf")[0]
entry.tables, entry.tables_refused
# ([], False)

# an office row: tables are PDF-only in v1 — `tables: []` is the per-format
# capability statement, and the entry's `format` field is the marker
tors.documents.page_tables("tests/engines_corpus/engines_report.docx")
# [PageTables(page_index=0, format="docx", geometry=None, tables=[], tables_refused=False)]

# the cells: the test suite's ruled 2x2 fixture (tests/documents.py's
# generate_pdf_table_ruled; run from the repo root)
from documents import generate_pdf_table_ruled

entry = tors.documents.page_tables(data=generate_pdf_table_ruled())[0]
entry.tables[0].col_count, entry.tables[0].has_header
# (2, False)  — has_header is always False on the ruled (intersection) branch
[(cell.text, cell.bbox) for cell in entry.tables[0].rows[0].cells]
# [('A', (100.0, 700.0, 200.0, 100.0)), ('B', (300.0, 700.0, 200.0, 100.0))]
entry.tables_refused
# False  — True would mean the surface declined: rotation != 0 names frame
#          incoherence, rotation 0 names the edge cap
```

**Async**: `await tors.documents.aio.page_tables(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.page_images`

```python
def page_images(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
    decode: str | None = None,
    max_image_bytes: int | None = None,
) -> list[PageImagesData]: ...
```

The image-bytes probe: per PDF page, the
page's image handles — the **unfiltered** walk (no 8×8 gate, no max-pixels filter,
paint order; never `extract_images`, which silently drops sub-8×8 images and
swallows per-image decode errors) — with each image's evidence in the page's
declared render space (the same mapped boxes `page_layout`'s `images` carry), and —
only under `decode` — the bytes behind the handles. One open per call.

`decode=None` (the default) decodes nothing: metadata only, every entry's
`data.kind == "not_requested"`. `decode="container"` serves the CONTAINER bytes: a
DCT filter anywhere in the chain → the JPEG passthrough **with decryption included**
(the raw stream bytes are ciphertext on an unlocked encrypted PDF and are never
served); a bare `/JPXDecode` stream → its container sniffed from the stream's own
bytes (`"jp2"` for the 12-byte signature box, `"j2k_codestream"` for the SOC marker)
— served only when the image is inline or the document is unencrypted, else the
typed `unsupported` error naming both the feature gate and the encrypted cause;
anything else stays `not_requested` (the `filters` list says why).
`decode="pixels"` decodes every image to the engine's own classification: raw
samples, or the typed errors — on the shipped wheel a JBIG2/JPX pixel decode is the
engine's `Unsupported` verbatim (feature-gated).

`data` is the **always-present four-way sum** (`"not_requested" | "container" |
"raw" | "error"`); every arm getter is `None` unless `kind` names it — "no bytes" is
never two different things. A decode failure is a **visible typed entry**
(`error_kind: "decode" | "unsupported" | "size_cap"`), siblings intact. Caps: 256
MiB per image, 512 MiB per call cumulative — the caps bind on **actual bytes**: the
chain-aware pre-decode estimate (the container's own size for a DCT chain, the packed
bits for CCITT, the unpacked one-byte-per-component arithmetic otherwise) is the
advisory pre-labour check, and the same caps re-run on each decode's ACTUAL output
immediately after it, before the bytes enter the payload (one chain class
under-estimates by construction: a Flate→DCT chain is applied innermost-first, so the
container is the INFLATED stream — measured 3,898 stored bytes → 4,000,000 container
bytes). The over-cap image is a typed `size_cap` entry
(`scope`/`limit_bytes`/`needed_bytes`) — refused, never truncated; the call budget is a
budget checked at decode time, so an under-estimated chain can push the call past it by
at most one image's inflation (that entry refuses, scope `call`; entries already served
stand); `max_image_bytes=` overrides the per-image ceiling (raising it past the engine's
env-read `PDF_OXIDE_MAX_DECOMPRESS_MB` cannot make the ENGINE decode more).

The honesty flags, stated where the engine leaves them: an image XObject with a
missing or non-positive `/Width`·`/Height` yields NO handle at all (this surface
cannot see it); a missing/unparseable `/ColorSpace` reports `DeviceRGB` with
`color_space_declared == False`; a non-budget Form-subtree error is dropped by
the engine itself. Ordinary content-stream parse or read errors still degrade
to `images: []` with geometry intact, whereas an unencrypted page or multi-page
call that exceeds the call-scoped nested Form XObject expansion or image-handle
ceilings (or an encrypted PDF whose page-level Form `Do` or direct inline or
XObject image counts exceed those ceilings without decrypting Form streams;
nested encrypted Form-to-Form fan-out remains an upstream `pdf_oxide` residual)
fails closed with `ValueError` naming the 0-based page index and aborts the call
(unselected pages outside `pages=` are never inspected: retrying healthy pages
with `pages=[i]` isolates them, whereas retrying an over-budget page alone
refuses identically and skipping that page avoids its refusal). A caller who
needs certainty about the paint count must compare `len(images)` with the
render's. Identity: `(page_index, paint_order)` pairs with `page_layout`'s
`images`: the two surfaces are separate opens, so a changed file between the
calls breaks the pairing. Office rows carry `images: []` with `format`
provenance (embedded-image placements for XML OOXML come from
[`document_images`](#torsdocumentsdocument_images)).

```python
import sys
sys.path.insert(0, "tests")
import tors.documents

from documents import generate_pdf_layout_dct, generate_pdf_layout_gradient

# the container passthrough: hash the JPEG the file itself carries
entry = tors.documents.page_images(data=generate_pdf_layout_dct(), decode="container")[0]
img = entry.images[0]
(img.color_space, img.data.kind, img.data.container, len(img.data.bytes))
# ("DeviceRGB", "container", "jpeg", 301)

# the pixel decode: the gradient's own bytes
entry = tors.documents.page_images(data=generate_pdf_layout_gradient(), decode="pixels")[0]
img = entry.images[0]
(img.data.kind, img.data.pixel_format, len(img.data.pixels), img.data.bpc)
# ("raw", "grayscale", 4096, 8)
```

**Async**: `await tors.documents.aio.page_images(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.page_text_chars`

```python
def page_text_chars(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    password: str | None = None,
    backend: Backend | str = Backend.AUTO,
    pages: int | list[int] | tuple[int, int] | None = None,
    max_bytes: int | None = None,
) -> list[PageCharsData]: ...
```

The char-boxes probe: per PDF page, the
page's per-character boxes from the **cached span parse** (`extract_spans` →
`TextSpan::to_chars()` per span — never `extract_chars`, which is raw-only and
includes content the span path drops at the crop), a flat list in reading order.
The join law (when both surfaces serve the page): `"".join(c.char for c in chars if c.span_index == s)` ==
`page_layout(p).spans[s].text` **exactly** (both sides iterate the same parse).

The char box is the **advance box from the baseline**: `y` is the baseline (the
em-box law — the box extends one font-size upward; descenders hang BELOW the box's
bottom edge), `h` is the span's font size, `w` the char's advance. The honesty
fields: `wmode` (a vertical run's char boxes are the engine's flattened fiction —
displaced one advance LEFT of their origins, stacked along x; measured — never
pretend `wmode == 1` chars are highlight-able) and `x_measured` (span-constant:
`True` = the engine's measured origins — drift ≈ the 0.5 pt tolerance + sub-point
interpolation; `False` = the prefix-sum/uniform arm — the TJ-kerning drift class,
bounded only by measurement; a highlight box built from `x_measured == False` chars
is APPROXIMATE). On a page whose rotation the engine applied to a span, the chars
are derived from the span's unmapped box and mapped forward (the mapped frame's
glyph order runs right-to-left; the derivation otherwise lands every box mirrored —
~35 pt off, measured).

Substring highlight: ground `spans[s].text[i:j]` by the chars with
`span_index == s` and `index_in_span ∈ [i, j)` (code points — Python string
slicing aligns); the union of their boxes is the highlight box, and the WHOLE-span
box is the span's own mapped box, never the char union.

```python
import sys
sys.path.insert(0, "tests")
import tors.documents

from documents import generate_pdf_layout_baseline

page = tors.documents.page_text_chars(data=generate_pdf_layout_baseline())[0]
"".join(c.char for c in page.chars[:5]), page.chars[0].bbox[:2]
# ("Hello", (72.0, 700.0))  — y is the baseline; descenders hang below
```

**Async**: `await tors.documents.aio.page_text_chars(...)` runs this under
`asyncio.to_thread` so the event loop stays responsive across the call.

## `tors.documents.detect_page_furniture`

```python
def detect_page_furniture(
    pages: Sequence[str],
    *,
    header_lines: int = 3,
    footer_lines: int = 3,
    min_pages: int = 3,
    min_ratio: float = 0.5,
) -> PageFurniture: ...
```

The cross-page running-header/footer detector over page text you already
hold: a sequence of page strings in (each page split on CRLF, LF, or CR
without normalizing its text), a frozen
[`PageFurniture`](#torsdocumentspagefurniture) report out. Page furniture is
the collective term for the running elements repeated at page edges: running
headers, footers, page numbers, watermarks, and Bates stamps. The detector is
text-only and two-track: lines whose normalized text repeats at the same
physical edge (`fingerprint="exact"`) and lines whose digit runs collapse
onto one template (`fingerprint="numeric_template"`, so `Page 1`, `Page 2`,
and `Page 3` form one `page #` pattern). Three priority-ordered evidence
lanes can qualify a candidate: a document-wide coverage quorum
(`evidence="quorum"`), a parity-scoped quorum for recto/verso books
(`parity="odd"`/`"even"`), or a validated contiguous run
(`evidence="run"`) for chapter-scoped headers. Edge peeling then keeps
only contiguous matches inward from each edge, so a lookalike in the page
body cannot stay in the match list.

**Parameters**: `header_lines=` and `footer_lines=` bound how many
non-empty lines are considered from each edge (0 to 16, `ValueError`
outside; 0 disables that band). `min_pages=` is the minimum non-empty page
count the document and each supporting evidence lane must carry (2 or
more; the default 3 emits no patterns for a two-page document). For the
document-wide quorum, `min_ratio=` is the minimum fraction of non-empty
pages a candidate must cover (a finite float in (0.0, 1.0]). A parity
quorum requires at least `min_pages` matches in one 1-based parity lane,
at least 85% of the cluster's support in that lane, and lane coverage of
at least `max(min_ratio, 0.60)`. Run evidence applies only when the slot's
textual variability score (distinct exact fingerprints divided by total
candidate occurrences) is strictly below 0.50, requiring a contiguous
non-empty-page run of at least `max(min_pages, 4)` pages overall or
`max(min_pages, 3)` pages within one parity lane.

**Candidate rules**: trimmed candidate lines must contain at least one
alphanumeric character (punctuation-only dividers are skipped) and be at
most 256 Unicode scalars long. On the numeric track, canonical
case-uniform Roman numerals collapse only in standalone folios (such as
`iv` or `- iv -`) or explicit pagination cues (such as `page iv`, `p. iv`,
or `iv of x`). Lines containing currency symbols (`$`, `¢`, `£`, `¤`, `¥`,
the Unicode Currency Symbols block `U+20A0`..`U+20CF` such as `€`, `₩`,
and `₹`, and fullwidth currency signs `＄`, `￠`, `￡`, `￥`, `￦`),
percent signs (`%`, `％`), decimal or comma-grouped numbers (including
dotted section folios such as `Page 4.1`), numeric outline prefixes
(including forms preceded by up to four common list bullets or dashes,
such as `• 1.`, `● 1.`, or `• • 1.`), or single-number heading labels
(such as `Chapter 1`) are excluded from numeric-template clustering.

**Errors**: a bare `str`, `bytes`, or `bytearray` for `pages` is a
`TypeError` (`pages must be a sequence of str, not a bare str`), as is a
non-str page entry, a non-int (bool included) for a count knob, or a
`min_ratio=` value that is a bool or not a number; `ValueError` for a
count or ratio out of range, more than 200,000 pages, and
`UnicodeEncodeError` for a lone surrogate in any page. All of that validation
completes under the GIL
before the analysis pass, which runs GIL-free over borrowed page slices.

```python
import tors.documents

pages = [
    "Quarterly Review\nBody alpha text.\nPage 1\n",
    "Quarterly Review\nBody bravo text.\nPage 2\n",
    "Quarterly Review\nBody charlie text.\nPage 3\n",
]
report = tors.documents.detect_page_furniture(pages)
report.patterns[1]
# FurniturePattern(band="footer", slot=0, fingerprint="numeric_template",
#                  template="page #", sample="Page 1", pages=[0, 1, 2],
#                  coverage=1.0, parity="all", evidence="quorum")
report.strip(pages)
# ['Body alpha text.\n', 'Body bravo text.\n', 'Body charlie text.\n']
```

**Honest limits** (the same detection limits the
[documents guide](documents.md#running-headers-and-footers) states): a
table or form whose identical line repeats at the exact same edge slot on
every page is indistinguishable from running furniture to a text-only
scan, so inspect `lines` (and each pattern's `pages`) before stripping a
corpus you cannot regenerate; and `pdf_page_text(layout="visual"|"paragraphs")`
reads a page's classified `/Artifact` furniture at the page tail rather
than its visual edge position, which shifts the band and edge rank that
marked furniture occupies. Detect and strip on the same `layout=` you
extracted with. Report memory is linear in matched lines and bounded by the
page and slot limits; see [`PageFurniture`](#torsdocumentspagefurniture) for
the bound.

**Async**: `await tors.documents.aio.detect_page_furniture(pages)` runs
the analysis under `asyncio.to_thread`; the report's `strip` is a sync
in-memory pass over strings you already hold, so hop it explicitly when
the loop must stay free: `await asyncio.to_thread(report.strip, pages)`.

## `tors.documents.PageFurniture`

The frozen, structurally comparable report
[`detect_page_furniture`](#torsdocumentsdetect_page_furniture) returns;
`==` is structural and the `repr` previews the lists (three entries, then a
`… N more` marker). The report holds its matched lines and expected text
packed into a few buffers rather than one heap object per line, so memory is
linear in matched lines and bounded by the 200,000-page and 16-slot limits:
about 520 MB (roughly 495 MiB) of line, span, and terminator metadata plus
the matched text bytes and per-pattern records (including page lists) at the
6.4 million matched-line worst case, or about 100 MB (roughly 93 MiB) plus
text and pattern records at the default 3 plus 3 slots over 200,000 pages.
There is no separate line cap or truncation:
`strip` needs the complete exact match set to fail closed. Pattern leaves
are built from the report on each `patterns` access, so retaining a
`FurniturePattern` does not keep the report or its sibling patterns alive.
Attributes:

- `page_count: int`: the number of pages examined.
- `non_empty_page_count: int`: the number of pages with at least one
  non-empty line (the denominator `coverage` is measured against).
- `patterns: list[FurniturePattern]`: the qualified patterns in
  deterministic first-seen order. Returns a fresh list on each access;
  bind once before looping.
- `lines: list[FurnitureLine]`: every matched physical line, in ascending
  page and line index order. Returns a fresh list on each access; bind
  once before looping, or use `page_lines(page_index)` for per-page
  lookups.
- `page_lines(page_index: int) -> list[FurnitureLine]`: the matched lines
  on one page (`IndexError` out of range; `page_index must be in 0..N, got
  V`).
- `strip(pages, *, band="both") -> list[str]`: remove the selected
  matched lines from the pages you pass and return the stripped copies.
  `band="both"` (the default) strips both edges, `"header"` and
  `"footer"` one each; anything else is a `ValueError`. The sequence must
  have exactly the report's page count (`ValueError` on mismatch: `page
  count mismatch: report has N pages, received M`) and each selected line
  must still carry its detected content and terminator (fail-closed: the
  pass refuses the whole batch rather than strip a shifted span). Unselected
  bands are not revalidated. A page with nothing selected for removal comes
  back as the same `str` object it went in as.

## `tors.documents.FurniturePattern`

One detected running header or footer pattern; `==` is structural (the
nine fields). `parity` and `evidence` reflect pre-peel qualification,
while `pages` and `coverage` are recomputed from the matches surviving
edge peeling. Attributes:

- `band: Literal["header", "footer"]`: the physical edge the pattern
  belongs to.
- `slot: int`: the zero-based non-empty-line rank from that edge.
- `fingerprint: Literal["exact", "numeric_template"]`: the normalization
  track that formed the pattern.
- `template: str`: the canonical normalized template (lowercased, digit
  runs collapsed on the numeric track).
- `sample: str`: the first observed trimmed original line, terminator
  excluded.
- `pages: list[int]`: the zero-based matched pages after peeling,
  ascending and unique. Returns a fresh list on each access; bind once
  before looping.
- `coverage: float`: the fraction of non-empty pages the pattern covers
  after peeling.
- `parity: Literal["all", "odd", "even"]`: the 1-based human-page parity
  scope that supported the pattern during pre-peel qualification: `"odd"`
  maps to indices `0, 2, 4, ...`, and `"even"` to indices `1, 3, 5, ...`.
- `evidence: Literal["quorum", "run"]`: the evidence lane that qualified
  the pattern before edge peeling.

## `tors.documents.FurnitureLine`

One matched physical line in one page string; `==` is structural. Offsets
are half-open Python codepoint positions into the page text, excluding the
line terminator, so `page[start:end]` is the line's content. Attributes:

- `page_index: int`: the zero-based page index.
- `line_index: int`: the zero-based physical line index, blank lines
  included.
- `band: Literal["header", "footer"]`: the physical edge the line
  belongs to.
- `start: int` / `end: int`: the inclusive start and exclusive end
  codepoint offsets of the line content.
- `pattern_index: int`: the index of the owning pattern in
  [`PageFurniture.patterns`](#torsdocumentspagefurniture).

## `tors.documents.PageImagesData` / `PageImageEntry` / `ImageBytes`

The `page_images` classes, exposed directly (the `PageGeometry` deviation note
applies); `==` is structural. `PageImagesData`: `page_index`, `format` (the
provenance marker), `geometry` (the `page_geometry` entry — the images are STILL
enumerated when it is `None`, their `bbox` `None`; a DEGENERATE
zero/non-finite-extent box is the same None-frame answer — the bytes are
frame-independent, only the box is gated), `images` (paint order).
`PageImageEntry`: `bbox` (`None` when no usable frame), `width_px`/`height_px` (the
DICTIONARY's), `rotation_degrees`, `paint_order`, `color_space` (spelled:
`"DeviceGray" | "DeviceRGB" | "DeviceCMYK" | "Indexed" | "CalGray" | "CalRGB" |
"Lab" | "ICCBased(n)" | "Separation" | "DeviceN" | "Pattern"`),
`color_space_declared`, `indexed_base`, `bits_per_component` (the DICTIONARY's),
`byte_size_compressed`, `filters` (spelled, outermost first, an unlisted filter
keeping its raw name), `is_inline`, `data`.

`ImageBytes` (`PageImageEntry.data`): `kind` (`"not_requested" | "container" |
"raw" | "error"`), then the arm getters — `bytes`/`container` (`"jpeg" | "jp2" |
"j2k_codestream"`), `pixels`/`width_px`/`height_px`/`components`/`bpc`/
`pixel_format` (`"rgb" | "grayscale" | "cmyk"` — a display tag that can lie about
the stride: `components`/`bpc` are the honest one)/`samples_are_raw` (TRUE is the
common case: "nothing transformed this buffer", never "undecoded")/
`decode_folded_in` (the narrower `/Decode` fact plate routing reads)/`icc`
(name-only: the profile's bytes are not carried)/`ccitt` (the seven CCITT params
`(k, columns, rows, black_is_1, end_of_line, encoded_byte_align, end_of_block)` —
the packed stream is served verbatim, so without them the payload cannot be
decoded at all), and `error_kind`/`message`/`scope`/`limit_bytes`/`needed_bytes`.

## `tors.documents.PageCharsData` / `TextChar`

The `page_text_chars` classes, exposed directly; `==` is structural.
`PageCharsData`: `page_index`, `format`, `geometry`, `chars` (reading order).
`TextChar`: `char` (one Unicode scalar — code-point indexing),
`bbox` (`(x, y, w, h)`, y the baseline), `span_index`, `index_in_span`, `wmode`,
`x_measured`.

## `tors.documents.PdfClassification`

The `pdf_classify` result: the preflight's answer with the routing rules derived
exactly once (the `has_text`/`image_only` rules live in the native getters; the typed
view adds typing only) and per-page inspection signals exposed lazily via `pages`.
Attributes: `page_count: int` (the document's total physical page count,
independent of `pages=`), `page_kinds: list[PageKind]` (every inspected page's
verdict, page order), `pages_needing_ocr: list[int]` (the 0-based physical
indices of inspected pages needing OCR: `"scanned"`, `"image_text"`, and
`"mixed"` pages — empty for a born-digital selection, every inspected page for
a scan, the difference for a mixed one; `"empty"` blank pages are excluded),
`has_text: bool`, `image_only: bool`, and `pages: list[PageClassification]`
(inspected-page verdicts and supporting signals in 0-based physical page order,
materialized lazily as a fresh list on each access; bind `pages = cls.pages`
once before indexed access in a loop to avoid repeated O(N) materialization).
Under a `pages=` selection, every attribute except `page_count` describes only
the inspected pages. The `repr` is the construction shape shown above; it
previews up to 3 entries per list (`… N more` when truncated).

## `tors.documents.PageClassification`

One page's `pdf_classify` verdict and supporting inspection signals
(`PdfClassification.pages[]`). Exposed directly as a native read-only pyclass
(lazily materialized as a fresh list on each `.pages` access, avoiding eager per-page
marshalling under the GIL); `==` is structural across all fourteen fields. Signal values
reflect `pdf_oxide`'s best-effort `gather_page_signals` pass (`text_char_count` is the
Unicode scalar count `s.text.chars().count()` of non-artifact native text, and
`gather_page_signals` inspects embedded images to compute `image_area_ratio`). That
field is the decode-based measurement: an image whose codec or payload cannot be
decoded contributes no area, so it is `0.0` when none of the page's rasters can be
decoded, even though the page paints them. The
verdict and `reason` therefore also read the page's drawn image boxes: a textless page
the engine called `"empty"` whose MediaBox-clipped drawn raster box areas, summed over
paints (including overlaps) and counting only images at least two pixels wide and tall,
cover at least a hundredth of the page is reported as `"scanned"` with reason
`"no_text_layer_present"` while `image_area_ratio` keeps reporting what the engine measured.

Attributes:

- `page_index: int` — 0-based page index.
- `kind: str` — per-page verdict string (`"text"`, `"scanned"`, `"image_text"`,
  `"mixed"`, or `"empty"`), comparing equal to `PageKind` enum members. An
  unknown future upstream page kind fails closed with `ValueError` (unlike
  `reason`, which degrades to `"unrecognized"`).
- `reason: Literal["ok", "native_text_high_confidence", "no_text_layer_present",
  "text_layer_below_threshold", "glyph_mapping_missing",
  "encrypted_no_extract_permission", "image_table_reconstructed",
  "image_table_no_structure", "chart_not_transcribed",
  "ocr_requested_but_unavailable", "ocr_low_confidence_fallback", "empty",
  "unrecognized"]` —
  machine-readable diagnostic reason for the verdict (frozen `snake_case` token
  from the closed 13-value diagnostic vocabulary; `"unrecognized"` degrades an
  unknown future upstream diagnostic reason without failing document routing).
- `text_char_count: int` — non-artifact Unicode scalar count from the native text layer.
- `text_area_ratio: float` — clamped `[0.0, 1.0]` ratio of native text-box area to
  page area.
- `image_area_ratio: float` — clamped `[0.0, 1.0]` ratio of summed CTM-transformed
  image area to page area, measured over the images the engine could decode.
  Undecodable images contribute no area, so a page whose rasters all fail to decode
  reports `0.0`. A `"scanned"` page reporting
  `image_area_ratio == 0.0` is a scan recovered from its drawn image boxes rather
  than from a decode. An `"empty"` page can also report `0.0` when its only draws
  are ignored or below the recovery floor.
- `invisible_text_ratio: float` — ratio `[0.0, 1.0]` of text-showing bytes drawn under
  PDF rendering mode `3 Tr` (invisible OCR-sidecar text) to all text-showing bytes.
- `garbled_ratio: float` — ratio `[0.0, 1.0]` of replacement (`U+FFFD`), control, and
  private-use characters to total extracted text characters.
- `vector_path_count: int` — count of painted vector paths on the page.
- `fragmented_word_ratio: float | None` — ratio `[0.0, 1.0]` of words of two scalars
  or fewer to the page's word count: the broken-CMap signature, where every glyph
  arrives as its own "word". `None` below 8 words, and on any page where fewer than
  90% of the alphabetic scalars belong to a script with space-delimited words
  (Latin, Cyrillic, Greek, Arabic, Hebrew, Devanagari) — CJK, Thai, Lao, Khmer,
  Myanmar, Tibetan, unknown scripts — where the ratio would measure tokenisation
  rather than extraction quality.
- `consecutive_repeat_ratio: float | None` — ratio `[0.0, 1.0]` of adjacent equal
  word pairs to the page's word count: the 2-column born-digital scramble
  signature. `None` below 8 words. Script-agnostic: repeated tokens are evidence
  whatever the script.
- `mean_word_length: float | None` — mean length in alphabetic scalars of the page's
  plain words (edge punctuation trimmed; digit-bearing, identifier, path, URL,
  email, and hex-digest tokens excluded; combining diacritics carry no length, so
  NFC and NFD measure alike). `None` below 24 alphabetic scalars, and under the
  same supported-script share as `fragmented_word_ratio`.
- `run_together_ratio: float | None` — ratio `[0.0, 1.0]` of the page's alphabetic
  scalars that sit in plain words of 20 scalars or more: a length heuristic for
  run-together (missing-word-space) text. Character-weighted, so one long token
  among short words reads far higher than its token share; legitimate long
  compound words in compounding languages (such as German, Dutch, or Finnish)
  can also trigger this heuristic. `None` under the same conditions as
  `mean_word_length`.
- `columns: ColumnLayout | None` — the page's structural column evidence (below),
  `None` when the detector cannot determine it. Additive evidence only: an
  unknown column structure is never a classification failure, and the same verdict
  is on `page_layout`'s entry for the same page.

## `tors.documents.ColumnLayout`

One page's structural column evidence: the text flows the page's geometry shows,
reported on both `PageClassification.columns` and `PageLayout.columns` (the native
frozen pyclass exposed directly; `==` is structural across all six fields). It is
`None`, never an instance, wherever the detector cannot determine the structure:
a page rotation that is not a quarter turn, a non-cardinal, mirrored, or
vertically written body run, overlapping orientation frames or more than one
substantial orientation frame, a sideways two-column flow, sub-floor or ambiguous
gutters, a dense multi-column prose grid, a table wider than sixteen columns, a
multi-column block that no table rule verifies, an ambiguous wrapped alignment, a
degenerate or below-evidence-floor page, and every non-PDF `page_layout` row. A
page declared `/Rotate 90|180|270` and a run at a cardinal content angle read in
their own upright frame, so `gutter` is always render-space x: a half-turned
reading frame's gutter is mirrored into render x and its two column counts swap
sides, text whose reading frame is a quarter turn (`90`/`270`) from the display
reads as one flow (`column_count == 1`, `gutter = None`), and a `/Rotate 90|270`
page whose content is turned to match reads upright in display space and supports
two columns with a render-x gutter.
Attributes:

- `column_count: int`: the number of text flows: `1` or `2` in this version.
- `gutter: tuple[float, float] | None`: the gutter corridor `(x0, x1)` in
  render-space points; `None` exactly when `column_count == 1`.
- `left_line_count: int`: the emitted visual lines of a single-column page
  (including any full-width heading or banner lines, rebuilt table record lines,
  and the lines of any minor orientation frame), or the render-left lines of a
  two-column page.
- `right_line_count: int`: `0` on a single-column page, or the render-right
  lines of a two-column page. On a half-turned page the reading-left column is
  the render-right one, so the two counts are swapped while the reading order
  still emits the reading-left column first.
- `vertical_overlap_ratio: float | None`: how far the two columns' vertical
  extents overlap, clamped to `[0.0, 1.0]`; `None` exactly when
  `column_count == 1`.
- `crossing_ratio: float | None`: the share of the page's alphabetic scalars
  outside the two body flows, including crossing rows, table bands, and minor
  orientation frames, `[0.0, 1.0]`; `None` exactly when `column_count == 1`.

The `repr` names the class and every field:
`ColumnLayout(column_count=2, gutter=(203.4, 230.0), left_line_count=6, right_line_count=6, vertical_overlap_ratio=1.0, crossing_ratio=0.18)`
(the numbers are the page's own measurements).

## `tors.documents.PdfSecurity`

The `pdf_security` answer: the four security fields the reading rule composes
(`readable = !encrypted || unlocked_with_supplied_password || owner_password_only` —
see [the function section](#torsdocumentspdf_security) for the owner-only +
wrong-password trap cell and the three-state conflation). The native pyclass exposed
directly (no Python wrapper view: the fields are bools and an optional
`PdfPermissions`, nothing to re-type — the `PageGeometry` deviation note applies);
`==` is structural (the four fields), so two calls over the same bytes compare
naturally. Attributes:

- `encrypted: bool` — the document carries an `/Encrypt` entry (handler present, or
  the trailer names one), before and regardless of any authentication.
- `unlocked_with_supplied_password: bool` — the content was readable under the
  credentials THIS call held: the supplied password's result when one was given, else
  the empty-password open law (`password=None` MEANS the implicit empty attempt,
  never "no attempt").
- `permissions: PdfPermissions | None` — the declared `/P` flags: `None` when
  unencrypted AND when the `/Encrypt` dict fails to initialize; `Some` otherwise,
  including pre-authentication. Advisory (§7.6.3.2): the probe reports, callers
  enforce.
- `owner_password_only: bool` — the empty password authenticated (the
  owner-password-only shape): an inference from the open's own single implicit empty
  attempt, never a credential-kind probe; an empty OWNER password with a non-empty
  USER password also reports true ("the empty string opens this document").

The `repr` names the class and every field:
`PdfSecurity(encrypted=True, unlocked_with_supplied_password=False, permissions=None, owner_password_only=False)`.

## `tors.documents.PdfPermissions`

One decoded `/P` permission flag set (`pdf_security`'s `permissions`): the eight
named bits of the §7.6.3.2 Table 22 decode plus the raw integer. The native pyclass
exposed directly (the `PageGeometry` deviation note applies); `==` is structural
(the nine fields). Callers enforcing a policy should prefer the named bits and keep
`raw_p` for provenance. Attributes (all `bool` unless noted): `print_low_res` (bit
3), `modify` (bit 4), `copy` (bit 5), `annotate` (bit 6), `fill_forms` (bit 9, rev ≥
3), `accessibility` (bit 10, rev ≥ 3), `assemble` (bit 11, rev ≥ 3),
`print_high_res` (bit 12, rev ≥ 3), and `raw_p: int` — the raw `/P` integer, the
engine's `*i as i32` view: a `/P` outside i32 (e.g. 4294967292) reports truncated
(−4), so "lossless" holds only WITHIN i32 (the two's-complement form the spec itself
writes). The `repr` names the class, every bit, and `raw_p`.

## `tors.documents.PdfOutlineItem`

One `pdf_outlines` bookmark in flat preorder. A native frozen read-only
pyclass exposed directly; `==` is structural across all five fields and
`__repr__` previews `title` and `uri` to 120 code points. Entries are owned
and stay valid after `PdfDocument.close()`. Attributes:

- `title: str`: decoded `/Title` (`""` when absent or not a PDF text string).
- `level: int`: 0-based nesting depth (`0` for top-level bookmarks).
- `parent: int | None`: 0-based preorder parent index; `None` exactly when
  `level == 0`, otherwise strictly less than this item's own index.
- `page_index: int | None`: resolved 0-based physical page index; `None` when
  absent, dangling, or non-local.
- `uri: str | None`: `/A << /S /URI /URI (...) >>` target only; `None`
  otherwise.

The `repr` names the class and every field:
`PdfOutlineItem(title="Overview", level=0, parent=None, page_index=0, uri=None)`
(the title and URI are bounded previews).

## `tors.documents.PdfFormWidget`

One `pdf_form_fields` visual widget: its resolved page placement, render-space
box, raw appearance state, and deterministic appearance key. A native frozen
read-only pyclass exposed directly; `==` is structural across all four fields
and `__repr__` bounds the two state strings. Attributes:

- `page_index: int | None`: resolved 0-based physical page index; `None`
  when unplaced.
- `bbox: tuple[float, float, float, float] | None`: render-space
  `(x, y, w, h)` in points (bottom-left origin, y-up, CropBox intersected with
  MediaBox and `/Rotate` applied, unclipped); `None` when unplaced, when
  `/Rect` is absent or non-finite, or when the page frame is invalid.
- `appearance_state: str | None`: raw `/AS` appearance state name.
- `on_state: str | None`: deterministic non-`"Off"` appearance key from
  `/AP /N`.

The `repr` names the class and every field:
`PdfFormWidget(page_index=0, bbox=(72.0, 660.0, 20.0, 20.0), appearance_state="Yes", on_state="Yes")`.

## `tors.documents.PdfFormField`

One `pdf_form_fields` terminal field: its name, type, value, tooltip, options,
flags, derived helpers, and visual widgets. A native frozen read-only pyclass
exposed directly; `==` is structural across all fields. `__repr__` never
prints `value` or `tooltip` (form values can carry passwords or other PII);
it shows a bounded `name` preview, `field_type`, a `value_set` boolean, and the
`options` and `widgets` counts only. Attributes:

- `name: str | None`: dot-qualified `/T` chain; `None` when anonymous.
- `field_type: Literal["text", "checkbox", "radio", "push_button",
  "combo_box", "list_box", "signature", "unknown"]`: the field type
  vocabulary name.
- `value: str | bool | list[str] | None`: the typed field value (see the
  value rules under [`pdf_form_fields`](#torsdocumentspdf_form_fields)).
- `tooltip: str | None`: local `/TU` tooltip; `None` when absent.
- `options: list[tuple[str, str]]`: local choice `/Opt` entries as
  `(export_value, display_label)` pairs.
- `flags: int`: effective unsigned 32-bit `/Ff` flags (`0` when absent or
  present-`null`).
- `read_only: bool`: derived from `flags & 1`.
- `required: bool`: derived from `flags & 2`.
- `page_index: int | None`: the first widget's page index, or `None` when
  headless or the first widget is unplaced.
- `bbox: tuple[float, float, float, float] | None`: the first widget's
  render-space box, or `None` when headless or the first widget is unplaced or
  has no valid box.
- `widgets: list[PdfFormWidget]`: visual widgets in `/Kids` order (each entry
  shares the field's widget handles, so retaining one widget releases the
  parent field and its siblings).

The `repr` shape:
`PdfFormField(name="applicant.name", field_type="text", value_set=True, options=0, widgets=1)`.

## `tors.documents.NeedsOcrError`

```python
class NeedsOcrError(ValueError):
    pages: list[int]  # the 0-based page indices needing OCR
    page_count: int
```

Raised by `to_markdown`/`to_text` when the anydoc backend hits a PDF with
scanned/image-only pages: the "route this document to an OCR stage" signal, as an
exception because the conversion cannot proceed on those pages. A
`ValueError` subclass, so a broad `except ValueError` still catches it.
`.pages` holds 0-based page indices, the same convention as `pages=` and
`PdfClassification.pages_needing_ocr` (anydoc's 1-based numbers are re-based once, at
the core's seam); `.page_count` the document's page count.

```python
import tors.documents

try:
    tors.documents.to_markdown("tests/engines_corpus/engines_scanned.pdf", backend="anydoc")
except tors.documents.NeedsOcrError as exc:
    exc.pages, exc.page_count
    # ([0], 1): page index 0 of 1 needs OCR
```

The default `"auto"` routing sends PDF to pdf_oxide, whose lane yields empty text for
scanned pages instead (`pdf_extract`/`pdf_classify` are the preflight calls); the
exception is the anydoc lane's answer.

## `tors.documents.PageKind`

```python
class PageKind(StrEnum):
    TEXT = "text"
    SCANNED = "scanned"
    IMAGE_TEXT = "image_text"
    MIXED = "mixed"
    EMPTY = "empty"
```

One page's `pdf_classify` verdict, a `StrEnum` whose members are their
accepted strings (`str(PageKind.TEXT) == "text"`, `f"{PageKind.TEXT}" == "text"`). `"empty"` is deliberately distinct from `"scanned"` (see
[`pdf_classify`](#torsdocumentspdf_classify) above): a blank page is
neither extractable nor an image to recover, and `pages_needing_ocr`
excludes it.

## `tors.documents.document_structure`

```python
def document_structure(
    path: str | os.PathLike[str] | None = None,
    data: bytes | None = None,
    format: Format | str | None = None,
    backend: Backend | str = Backend.AUTO,
    max_bytes: int | None = None,
    max_cell_chars: int | None = None,
) -> DocumentStructure: ...
```

The structure surface: one report whose resolved
`format` discriminates and whose `payload` is exactly one of
[`DocxStructure`](#torsdocumentsdocxstructure) /
[`XlsxStructure`](#torsdocumentsxlsxstructure) /
[`PptxStructure`](#torsdocumentspptxstructure) /
[`OdtStructure`](#torsdocumentsodtstructure) /
[`OdsStructure`](#torsdocumentsodsstructure) /
[`OdpStructure`](#torsdocumentsodpstructure) /
[`HtmlStructure`](#torsdocumentshtmlstructure) /
[`MsgStructure`](#torsdocumentsmsgstructure) /
[`VttStructure`](#torsdocumentsvttstructure); narrow with
`isinstance(report.payload, ...)`. The full routing table, refusal
families, and per-format disclosures are the [Document structure
section](documents.md#document-structure) of
[documents.md](documents.md); in brief:

- **docx**: the body's blocks from the office_oxide RAW layer — the
  heading ladder (`level` clamped 1..=6 plus the raw 0-based
  `outline_level`; parity with `backend="oxide"` markdown holds on the
  `outlineLvl` subset, the convention rung is a disclosed superset),
  effective-property list state (style-carried `numPr` included), the
  block-text walk (hidden runs, breaks/tabs, text-box prose), table grids
  with gridSpan/vMerge spans and `tblCaption`, hyperlinks (href/anchor
  split), real pictures (rid + extension + declared extents in points),
  the section partition (`sections = len(section_breaks) + 1` over the admitted
  break prefix), note counts, `unreadable_parts`.
- **xlsx**: the worksheets (hidden and macro sheets served, each carrying
  its own name and state; declared tab order in `tabs`; chart/dialog tabs
  named in `chartsheets`), the
  used range COMPUTED from the parsed cells (styled-empty cells included;
  the declared `<dimension>` rides beside it for provenance), values AS
  THE FILE STATES THEM (`type`-discriminated `bool | float | str | None`,
  shared strings dereferenced and bounded at the per-cell text cap),
  numeric date/datetime/time/duration number formats decoded in place to
  strict ISO-8601 with `raw_serial` and `number_format_id` /
  `number_format` provenance, formulas text+cache both labeled, merged
  ranges, sheet hyperlinks, comments, defined names.
- **pptx**: the deck's slides from the office_oxide RAW layer — each
  slide's index, name, `hidden` flag, and `damage`; its shapes flattened
  iteratively in preorder (`parent` is always `< index`; the closed `kind`
  vocabulary `shape | picture | group | table | graphic | connector |
  ole_object`), each with its text-body paragraphs (`kind`, `level`,
  `text`, declared bullet as `list_format`/`start_number`/`marker`, and
  the runs' hyperlinks), alt text, placeholder role and index, its
  click-action link, its table (rows/cols, header flags, cells with spans
  and merge flags), and its picture metadata (relationship id, format, and
  a linked picture's target — never bytes); speaker notes as paragraphs;
  slide comments with their resolved author; `has_macros`;
  `unreadable_parts`. A `ppsx` slideshow package resolves as `pptx` and is
  served identically on both lanes (`anydoc` and `office_oxide`).
- **odt**: this crate's own streaming `content.xml` reader — the body's
  blocks (headings with their declared outline level and style name,
  paragraphs, list containers and items with their nesting depth, tables,
  frames, groups), the footnote/endnote bodies, the annotation comments,
  hyperlinks, and metadata-only image references.
- **ods**: the same reader — the sheets, typed cell values as the file
  states them (`office:value-type`), formulas, spans, covered cells, header
  rows, and a grid extent trailing empty filler repeats never grow.
  `max_cell_chars` caps typed string values (including `date`/`time` strings)
  and formulas, setting `value_truncated`/`formula_truncated` and
  `text_truncated`.
- **odp**: the same reader — the pages, their frame blocks, speaker notes,
  and comments.
- **html**: the conversion lane's own parse run once with the structure
  collector on — the flat node array (the NINE reachable kinds, parents
  precede children), heading `id` attributes, link annotations with byte
  ranges and url/title, table grids with row/col/spans/header cells; the
  conversion output is discarded. Declared image dimensions are NOT
  served (the collector drops img attributes — the disclosed v1 gap).
- **msg**: the crate's own Outlook `.msg` reader — the sender and the
  To/Cc/Bcc recipients (an SMTP address preferred over an X.500 DN, the
  directory named by `address_type`), subject, message class, internet
  message id, in-reply-to, `sent_at` and `received_at` kept apart, and
  every body part raw (`body_format` names the part the property table
  selects; `body_html` is untrusted raw email HTML and is `None` for an
  MS-OXRTFEX `\fromhtml1` message, which v1 does not de-encapsulate). Attachments are metadata only — the payload
  stream's declared size, never its bytes.
- **vtt/srt**: the crate's native WebVTT/SRT transcript parser: the unified
  [`VttStructure`](#torsdocumentsvttstructure) for both wire formats (the wire
  format is `report.format`, never duplicated in the payload): timed `cues`
  (`index`, verbatim `cue_id`, exact integer-millisecond `start_ms`/`end_ms`,
  distinct `<v>` `speakers`, semantic `text`), the optional WebVTT `header`,
  WebVTT `NOTE` bodies in `notes`, and bounded `"line N: ..."`
  `unreadable_parts` diagnostics. Overlaps, nonmonotonic starts, zero-duration
  and inverted cues are preserved verbatim without diagnostics; malformed
  timing and stray blocks skip only that block with a diagnostic; cues past
  the 64-entry nesting limit skip with a diagnostic. A valid zero-cue WebVTT
  succeeds with `cues = []` and renders `""`; an empty or cue-less SRT fails
  closed with `ValueError("srt: no valid subtitle cues")`. The full sniffing,
  dialect markup, speaker/multi-voice, `NOTE`, timestamp recovery, and budget
  rules are in [WebVTT and SRT transcripts](documents.md#webvtt-and-srt-transcripts).

Entries carry container anchors, never boxes — no coordinates anywhere
(the coordinate surfaces are `page_geometry`/`page_tables`/`page_layout`).
Every refused format (pdf, doc/xls/ppt, rtf/epub/csv)
refuses on EVERY backend with a format-level `ValueError` fired before
the authoritative whole-document read (a ZIP whose outer directory lies past the prefix resolves that tail
directory first, and only one that will not defers the refusal to
that read); the served office rows refuse
`backend="anydoc"` as a capability; odt/ods/odp are served by this crate's
own reader on `backend="auto"` only (`backend="oxide"` is conversion's
`UnsupportedBackend` refusal because office_oxide cannot read ODF, while
`backend="anydoc"` is a capability refusal because anydoc's ODF lane is
whole-document markdown only); html's and msg's forced
backends are
conversion's own
`UnsupportedBackend` pair; vtt/srt are served by the native transcript
parser on `backend="auto"` only, with `backend="oxide"` and
`backend="anydoc"` conversion's `UnsupportedBackend` pair (and
`format="webvtt"` aliases `vtt`); an OLE container under the Excel kind refuses
with the legacy-xls-or-encrypted-xlsx union message. There is NO
`password=` parameter: no served format accepts one. An explicit
`max_bytes=` binds pre-read; `None` keeps the 32 MiB default ceiling on
every served row; the 200,000-entry payload cap is one running budget
over every materialized entry OBJECT (docx blocks, their nested tables,
links, images, section breaks, and reported footnote/endnote/comment
counts; xlsx metadata entries — worksheets,
chartsheets, tabs, unreadable sheets, unreadable parts, defined names, merged
cells, hyperlinks, comments — and cells; pptx slides, shapes, paragraphs,
tables, cells, links, images, comments, notes, and unreadable parts; ODF
blocks, tables and their cells, links, images, note/comment bodies, sheets,
slides, and unreadable parts; html
nodes and their grid cells; VTT/SRT cues, every distinct speaker within each
emitted cue, `NOTE` bodies, a nonempty header, and diagnostics) that truncates with
`entries_truncated` (the kept prefix keeps the reading-order invariants;
on xlsx, metadata is marshalled in Phase 1 before cells in Phase 2 so
normal-sized metadata survives cell-count truncation while hostile
metadata counts stay bounded), never refusing. The msg row's own caps
are separate and smaller (2,048 recipients, 2,048 attachments, 32
`unreadable_parts`); a resource-safety refusal fails the call there
instead of truncating.
`max_cell_chars=` bounds each emitted file-controlled variable-length xlsx
text field (worksheet names, declared dimensions, worksheet damage notices,
merged-cell ranges, tab names, chartsheet names, unreadable-sheet names,
and unreadable-part names,
defined name/value/sheet-name fields, hyperlink cell_ref/href/anchor/tooltip
fields, comment cell_ref/author/text fields, cell string/error values, and
cell formulas), and on ods each typed string cell value (including `date` and
`time` values, which are declared typed strings) and formula,
in Unicode scalar values (`None` applies the 32,768 default, one above
Excel's documented 32,767-character in-cell limit; on xlsx, decoded ISO-8601
temporal values are bounded by construction and never cut, whereas ods
`date`/`time` values are typed strings (`OdfCell.value` is `str`), so they are
capped at `max_cell_chars` and set `value_truncated`) and all
file-controlled variable-length text across the payload (including per-cell
`number_format` codes; generated/static fields such as `XlsxCell.ref`,
computed `used_range`, `type`, and `state` are bounded by construction)
also stays inside a 64 MiB cumulative logical emitted-text budget (metadata
first, then cells; interned shared strings and memoized `number_format`
strings charge per referencing cell); capped items set their truncation
flag (`value_truncated`, `formula_truncated`, or `text_truncated`), any cap
or budget stop sets `text_truncated` on the payload (and omitting sheets,
cells, or metadata entries sets `entries_truncated`, plus
`XlsxSheet.comments_truncated` if a sheet's comment list stopped early),
and a non-`None` cap on a docx, pptx, odt, odp, html, msg, or vtt/srt row is a
`ValueError` (never silently ignored). A number-format code past 255 scalar values is
omitted
and reported on `number_format_omitted`, never truncated mid-token.
Every DOCX, XLSX, PPTX, ODF, and VTT/SRT (`VttStructure`) payload additionally
keeps its emitted text inside
the same shared 64 MiB cumulative budget and its bounded metadata fields (names, style
ids, hrefs, anchors, tooltips, alt text, markers, unreadable-part names,
damage notices, and the transcript header, cue ids, speaker names, and
diagnostics) inside a 32,768-scalar-value per-field cap; prose is never
shortened, and an entry whose text does not fit is omitted whole and both
truncation flags are set. Transcript `unreadable_parts` stops at 100
diagnostics and sets `entries_truncated` on overflow; a shortened transcript
metadata field sets `text_truncated`.
`format=` is trusted and never re-sniffed — the fix-it is
[`sniff`](#torsdocumentssniff).

```python
import sys
sys.path.insert(0, "tests")
import tors.documents

from documents import generate_xlsx_structure

report = tors.documents.document_structure(data=generate_xlsx_structure())
report.format
# "xlsx"
payload = report.payload
isinstance(payload, tors.documents.XlsxStructure)
# True
[(sheet.name, sheet.state, sheet.used_range) for sheet in payload.sheets]
# [("Visible", "visible", "A1:D5"), ("Hidden", "hidden", None), ("VeryHidden", "veryHidden", None)]
payload.chartsheets
# ["ChartTab"]
[(tab.name, tab.kind) for tab in payload.tabs]
# [("Visible", "worksheet"), ("Hidden", "worksheet"), ("VeryHidden", "worksheet"), ("ChartTab", "chart")]
cell = payload.sheets[0].cells[0]
(cell.ref, cell.type, cell.value)
# ("A1", "string", "unit label")

from documents import generate_msg_structure

message = tors.documents.document_structure(data=generate_msg_structure()).payload
isinstance(message, tors.documents.MsgStructure)
# True
(message.sender.name, message.sender.address, message.sender.address_type)
# ("Alice & Bob", "alice@example.com", "SMTP"): the SMTP spelling wins over an X.500 DN
[(person.name, person.address, person.address_type) for person in message.cc]
# [("Carol", "/o=Contoso/cn=Carol", "EX")]: the directory is preserved
(message.sent_at, message.received_at)
# ("2026-12-07T16:26:35Z", "2026-12-07T16:26:40Z"): submission, delivery — never conflated
(message.body_format, message.body_html, message.body_text, message.has_rtf)
# ("html", "<p>HTML body</p>", "Plain body text.", False): every raw body part
attachment = message.attachments[0]
(attachment.index, attachment.filename, attachment.size_bytes, attachment.method)
# (0, "quarterly.txt", 16, "by_value"): metadata only, the payload never read
message.attachments[1].method
# "embedded_msg": a depth-0 embedded message, reported and not walked

transcript = b"WEBVTT Kind: captions\nLanguage: en-US\n\n00:00:01.000 --> 00:00:02.000\n<v Alice>Hello &amp; welcome</v>\n"
report = tors.documents.document_structure(data=transcript)
report.format
# "vtt"
payload = report.payload
isinstance(payload, tors.documents.VttStructure)
# True
payload.header
# "Kind: captions\nLanguage: en-US"
cue = payload.cues[0]
(cue.start_ms, cue.end_ms, cue.speakers, cue.speaker, cue.text)
# (1000, 2000, ["Alice"], "Alice", "Hello & welcome")
tors.documents.to_markdown(data=transcript)
# (Format.VTT, "**Alice:** Hello & welcome")

srt = b"1\n00:00:01,000 --> 00:00:02,000\nFish &amp; Chips <b>bold</b>\n"
tors.documents.to_text(data=srt)
# (Format.SRT, "Fish &amp; Chips bold")
```

Temporal decoding and the cell-text cap, against real workbooks:

```python
import sys
sys.path.insert(0, "tests")
import tors.documents

from documents import generate_xlsx_temporal, generate_xlsx_shared_text

report = tors.documents.document_structure(data=generate_xlsx_temporal())
cells = report.payload.sheets[0].cells
[(c.ref, c.type, c.value, c.raw_serial) for c in cells[:4]]
# [("A1", "date", "2026-01-02", 46024.0),
#  ("A2", "datetime", "2026-01-02T03:04:05.12", 46024.12783703703),
#  ("A3", "time", "12:30:15", 0.5210069444444444),
#  ("A4", "duration", "PT36H30M", 1.520833333333333)]
cells[0].number_format_id, cells[0].number_format
# (164, "yyyy-mm-dd")

big = tors.documents.document_structure(
    data=generate_xlsx_shared_text("x" * 40_000, cells=2),
    max_cell_chars=100,
)
cell = big.payload.sheets[0].cells[0]
(len(cell.value), cell.value_truncated, big.payload.text_truncated)
# (100, True, True)
```

**Async**: `await tors.documents.aio.document_structure(...)` runs this
under `asyncio.to_thread` so the event loop stays responsive across the
call.

## `tors.documents.DocumentStructure`

The `document_structure` report: the resolved format's name plus exactly
one per-format payload (the compile-time one-of is the core's enum). `==`
is structural (both fields). The structure payload classes and their nested
entries are read-only native classes: attributes have getters only.
Attributes: `format: str` (the resolved
format's vocabulary name — the same spelling the refusals use, provenance
only) and `payload: DocxStructure | XlsxStructure | PptxStructure |
OdtStructure | OdsStructure | OdpStructure |
HtmlStructure | MsgStructure | VttStructure` (a fresh native object per access,
structurally equal to
its siblings; `isinstance` is the narrowing — a `format` string cannot
narrow it statically).

## `tors.documents.DocxStructure`

The docx payload; `==` is structural (all ten fields). Attributes:
`blocks: list[DocxBlock]` (the body's blocks, body order), `sections: int`
(THE PARTITION LAW: `section_breaks`' length + 1 over the admitted break
prefix — not the declared `SectionProperties` count; a document with no
body-level sectPr is ONE section; check `entries_truncated` when the entry
budget cut raw breaks), `section_breaks: list[int]` (the admitted prefix of
`body.section_breaks`, check `entries_truncated` when raw breaks were cut;
section i covers body elements `[prev_break, section_breaks[i])`),
`footnotes`/`endnotes`/
`comments: int` (body counts; v1 keeps note BODIES out),
`unreadable_parts: list[str]` (the raw layer's cannot-parse records,
capped and bounded — the report-the-loss law), `entries_truncated: bool` (the
running entry budget counts blocks, nested tables, cells, links, images,
section breaks, and reported footnote/endnote/comment counts, plus the raw
layer's own omitted unreadable parts past its report cap), `text_truncated: bool` (the
cumulative 64 MiB text budget omitted an entry, whose text went with it, or
a bounded metadata field was capped at 32,768 scalar values; prose is never
shortened — a paragraph that does not fit is omitted whole), and
`has_macros: bool` (the document part's `vbaProject` relationship signal: a
cheap hint, never a security decision — the standalone fail-closed
`has_macros()` check is the authority).

## `tors.documents.DocxBlock`

One docx body block; `==` is structural (all fourteen fields). Attributes:
`index: int` (position in `body.elements`), `section: int`, `kind: str`
(`"heading" | "list_item" | "paragraph" | "table"` — heading wins over
list: a numbered heading is a heading carrying numPr), `text: str` (the
walked visible text — hidden runs resolved, breaks/tabs verbatim,
text-box prose recursed; `""` for table blocks), `level: int | None`
(headings: the markdown depth, clamped 1..=6), `outline_level: int | None`
(headings: the ladder's raw 0-based level 0..8), `style_id: str | None`
(the raw `w:pStyle` string), `num_id: int | None` / `ilvl: int | None` /
`list_format: str | None` / `start_number: int | None` (the EFFECTIVE
numbering state — style-carried numPr included; `start_number` is the
level's own start, not a rendered ordinal), `table: DocxTable | None`
(`kind == "table"` only), `links: list[DocxLink]`, `images: list[DocxImage]`.

## `tors.documents.DocxTable`

One docx table's grid; `==` is structural (all five fields). Attributes:
`rows: int`, `cols: int` (`grid.len()`), `col_widths_twips: list[int]`
(the `w:tblGrid`, verbatim), `cells: list[DocxCell]` (row-major; a
vMerge-continue cell is emitted as its own cell, inside the Restart span
it continues), `caption: str | None` (the `w:tblCaption`).

## `tors.documents.DocxCell`

One docx table cell; `==` is structural (all five fields). Attributes:
`row: int`, `col: int` (0-based; the gridSpan-accumulated start column),
`text: str`, `row_span: int` (the vMerge walk; 1 otherwise), `col_span:
int` (`w:gridSpan`, clamped 1..=1000).

## `tors.documents.DocxLink`

One docx hyperlink; `==` is structural (all five fields). Attributes:
`text: str` (the runs' text, bounded by the cumulative 64 MiB text budget
like the paragraph's own prose, never chopped at a scalar count), `href:
str | None` (the rels-resolved
external URL), `anchor: str | None` (the internal bookmark name —
exactly one of `href`/`anchor` is set), `fragment: str | None` (a
fragment an external link ALSO declares), `tooltip: str | None`.

## `tors.documents.DocxImage`

One docx picture (a drawing with a relationship id; bytes never cross
this surface); `==` is structural (all seven fields). Attributes:
`relationship_id: str`, `file_ext: str | None` (from the package's image
map), `description: str | None` (the alt text), `width_pt: float | None` /
`height_pt: float | None` (the declared extent, EMU ÷ 12700.0; `None`
when not positive — an undeclared extent is 0), `inline: bool`,
`decorative: bool`.

## `tors.documents.PptxStructure`

The pptx payload; `==` is structural (all five fields). Attributes:
`slides: list[PptxSlide]` (presentation order, hidden slides included),
`has_macros: bool` (the presentation part's `vbaProject` relationship
signal: a cheap hint, never a security decision — the standalone
fail-closed `has_macros()` check is the authority),
`unreadable_parts: list[str]` (the raw layer's `(part, reason)` pairs
rendered `part: reason`, capped at 100 entries and at 32,768 scalar values
per entry), `entries_truncated: bool` (the running entry budget counts
slides, shapes, paragraphs, tables, cells, links, images, comments, notes,
and unreadable parts — each is an entry object — and the raw layer's own
omitted unreadable parts past its report cap), and `text_truncated: bool`
(the cumulative 64 MiB text budget omitted an entry, or a bounded metadata
field was capped at 32,768 scalar values). Shape geometry is deliberately
absent: a caller wanting boxes is on `page_geometry`.

## `tors.documents.PptxSlide`

One slide; `==` is structural (all seven fields). Attributes: `index: int`
(0-based presentation order — the container anchor), `name: str | None`
(the `<p:cSld name>`), `hidden: bool` (`<p:sld show="0">`: the author hid
the slide from the show; its content is still reported), `shapes:
list[PptxShape]` (the flattened preorder list), `notes:
list[PptxParagraph]` (the speaker notes' paragraphs; `[]` when the slide
has no notes part), `comments: list[PptxComment]`, and `damage: str |
None` (why the slide's part could not be read; the slide keeps its place
so a renderer can show the damage where it was).

## `tors.documents.PptxShape`

One flattened shape; `==` is structural (all twelve fields). `parent` is
always `< index`, so the tree is recoverable from the flat list alone.
Attributes: `index: int`, `parent: int | None` (the containing group's
index), `id: int` (the `cNvPr` id, file-controlled, an anchor only),
`kind: str` (`"shape" | "picture" | "group" | "table" | "graphic" |
"connector" | "ole_object"`; `"graphic"` covers a graphic frame whose
content is flattened text — a chart, a SmartArt diagram, or inline text —
and `"table"` a graphic frame holding a DrawingML table), `name: str |
None`, `paragraphs: list[PptxParagraph]`, `alt_text: str | None`,
`placeholder: str | None` (`p:ph type`), `placeholder_index: int | None`
(`p:ph idx`), `table: PptxTable | None`, `image: PptxImage | None`, and
`link: PptxLink | None` (the shape's own click action, separate from the
hyperlinks on the runs inside it; its `text` is empty).

## `tors.documents.PptxParagraph`

One text-body paragraph; `==` is structural (all seven fields). Attributes:
`kind: str` (`"paragraph" | "list_item"` — a list item when the file
declares a bullet or auto-number on it; a paragraph that inherits its
bullet from the placeholder reports `"paragraph"`, since the raw layer
does not resolve inheritance), `level: int` (`a:pPr lvl`), `text: str`
(runs and field display text joined, each `a:br` a newline),
`list_format: str | None` (`"char" | "auto_num" | "picture"` when the
file declares a bullet), `start_number: int | None` (`auto_num` only: the
declared `startAt` when it is not 1), `marker: str | None` (`char` only:
the literal marker character; numbering schemes are described by
`list_format`/`start_number`, not by a rendered marker), and `links:
list[PptxLink]` (the hyperlinks of the runs inside it).

## `tors.documents.PptxTable`

One DrawingML table; `==` is structural (all five fields). Attributes:
`rows: int`, `cols: int` (the widest cell extent, `col + col_span`, so every
cell ends inside the grid even when the file declares a contradictory
`gridSpan` on an `hMerge` continuation),
`first_row_header: bool` (`<a:tblPr firstRow="1">`; a table declaring no
header reports `False`), `last_row_header: bool`, and `cells:
list[PptxCell]` (row-major; merge-continuation cells the raw layer parses are
included and never hidden by this layer, while `office_oxide 0.1.17` drops
self-closing `<a:tc/>` elements; see
[documents.md](documents.md#document-structure)).

## `tors.documents.PptxCell`

One table cell; `==` is structural (all eight fields). Attributes: `row:
int`, `col: int` (0-based; an `hMerge` continuation takes the next physical
cell slot, normally inside a preceding `gridSpan`, while any other cell starts
after earlier non-continuation spans), `text:
str` (its paragraphs joined, one per line), `row_span: int` / `col_span:
int` (the declared `rowSpan`/`gridSpan`, clamped; 1 when undeclared; the
declared column extent starts at `col` and always ends within `cols`),
`h_merge: bool` / `v_merge: bool` (merge-continuation cells the raw layer
parses are reported and never hidden by this layer; `office_oxide 0.1.17` drops
self-closing `<a:tc/>` elements, see
[documents.md](documents.md#document-structure)), and `links: list[PptxLink]`.

## `tors.documents.PptxLink`

One hyperlink; `==` is structural (all four fields). Attributes: `text:
str` (the hyperlinked runs' text, bounded by the cumulative 64 MiB text
budget like `PptxParagraph.text`; empty for a shape-level click action),
`href: str | None` (the external URL), `anchor: str | None` (the internal
target, `ppaction://...` included; both target fields are capped at 32,768
scalar values), and `tooltip: str | None`.

## `tors.documents.PptxImage`

One picture's metadata — bytes never cross this surface; `==` is
structural (all three fields). Attributes: `relationship_id: str | None`
(`a:blip r:embed`), `file_ext: str | None` (the image part's format,
`"png"`, `"jpeg"`, …), and `link_target: str | None` (a linked picture's
external target: the image lives outside the package).

## `tors.documents.PptxComment`

One slide comment; `==` is structural (both fields). Attributes: `author:
str | None` (when the deck's author list resolves the comment's id; capped
at 32,768 scalar values) and `text: str` (the comment body, bounded by the
cumulative 64 MiB text budget like prose).

## `tors.documents.OdtStructure`

The odt payload from this crate's own streaming `content.xml` reader;
`==` is structural (all seven fields). Attributes: `blocks:
list[OdfBlock]` (document order), `footnotes: list[OdfBlock]` /
`endnotes: list[OdfBlock]` (the `text:note-body` bodies, reference order),
`comments: list[OdfBlock]` (`office:annotation` bodies), `unreadable_parts:
list[str]` (a corrupt, unreadable, or over-cap (> 2 MiB)
`META-INF/manifest.xml`, reported without inspecting its declarations only
when the plaintext content parsed; a readable manifest within the 2 MiB cap
declaring `manifest:encryption-data` refuses fail-closed; capped at 100
entries and 32,768 scalar values per entry), `entries_truncated: bool`, and
`text_truncated: bool`.

## `tors.documents.OdsStructure`

The ods payload; `==` is structural (all four fields). Attributes:
`sheets: list[OdfTable]` (document order), `unreadable_parts: list[str]`,
`entries_truncated: bool`, and `text_truncated: bool`.

## `tors.documents.OdpStructure`

The odp payload; `==` is structural (all four fields). Attributes:
`slides: list[OdpSlide]` (document order), `unreadable_parts: list[str]`,
`entries_truncated: bool`, and `text_truncated: bool`.

## `tors.documents.OdpSlide`

One odp page; `==` is structural (all five fields). Attributes: `index:
int` (0-based document order), `name: str | None` (`draw:name`), `blocks:
list[OdfBlock]` (frames, paragraphs, tables, and groups), `notes:
list[OdfBlock]` (the `presentation:notes` bodies; `[]` when absent), and
`comments: list[OdfBlock]`.

## `tors.documents.OdfBlock`

One ODF block; `==` is structural (all seven fields). Attributes: `kind:
str` (`"heading" | "paragraph" | "list" | "list_item" | "table" |
"frame" | "group"`, from the raw element), `text: str` (inline runs
joined, `text:s` space runs expanded within the cumulative budget; `""`
for list containers, groups, and table blocks), `level: int | None`
(headings: the declared `text:outline-level`; lists and list items: the
0-based nesting depth), `style_name: str | None` (the raw
`text:style-name`/`draw:style-name`), `table: OdfTable | None`,
`links: list[OdfLink]` (on ODT/ODP `"table"` blocks, table-cell hyperlinks
attach here in row-major order), and `images: list[OdfImage]` (metadata only;
on ODT/ODP `"table"` blocks, table-cell inline images attach here in row-major
order).

## `tors.documents.OdfTable`

One ODF table or spreadsheet sheet; `==` is structural (all five fields).
Attributes: `name: str | None` (`table:name`), `rows: int` / `cols: int`
(the populated grid extent: a trailing run of empty repeated cells or rows
never grows it, and it is clamped at 1,048,576), `header_rows: int` (the
rows declared inside `table:table-header-rows`), and `cells:
list[OdfCell]` (row-major; empty filler cells are not emitted, a
`table:covered-table-cell` is emitted with `covered=True`).

## `tors.documents.OdfCell`

One ODF table cell; `==` is structural (all ten fields). On ODT/ODP tables,
hyperlinks and inline images from cells attach to the owning `"table"`
`OdfBlock` in row-major order; ODS sheets report values, text, and formulas
only. Attributes: `row:
int`, `col: int` (0-based; span-accumulated), `value: bool | float | str |
None` (as the file states it through `office:value-type`; a `date`/`time`
value is its declared string rather than a decoded calendar value, so unlike
xlsx decoded temporals it is capped at `max_cell_chars` on ods and sets
`value_truncated`), `text: str` (the
cell's paragraphs joined, one per line — prose, never chopped at a scalar
count), `formula: str | None` (`table:formula`, verbatim), `row_span: int`
/ `col_span: int` (`table:number-rows-spanned` / `-columns-spanned`, 1 when
undeclared, clamped to the 1,048,576 grid ceiling), `covered: bool`,
`value_truncated: bool` (the typed value was
capped at `max_cell_chars` on ods, or at the shared field cap elsewhere),
and `formula_truncated: bool`.

## `tors.documents.OdfLink`

One ODF hyperlink (`text:a`); `==` is structural (all three fields).
Attributes: `text: str` (the linked runs' prose, bounded by the cumulative
text budget), `href: str | None` (`xlink:href`), and `title: str | None`
(`xlink:title`).

## `tors.documents.OdfImage`

One ODF image reference — bytes never cross this surface; `==` is
structural (all three fields). Attributes: `href: str | None`
(`xlink:href`: a package path or an external URL), `name: str | None` (the
enclosing frame's `draw:name`), and `alt_text: str | None` (`svg:title`,
then `svg:desc`).

## `tors.documents.XlsxStructure`

The xlsx payload; `==` is structural (all ten fields). Attributes:
`sheets: list[XlsxSheet]` (kind-filtered from the raw layer's own
worksheet list — hidden and macro sheets served, never zip'd against
`workbook.sheets`), `chartsheets: list[str]` (the chart/dialog tab names,
capped at `max_cell_chars`), `tabs: list[XlsxTab]` (the workbook's declared
tabs in `xl/workbook.xml` `<sheets>` order, capped at `max_cell_chars`;
`tabs[i]` is the declared workbook ordinal for the emitted prefix, and
untruncated `sheets` lists parsed worksheets/macros in the same order as
their resolved tabs, except that an ambiguous duplicate-name group keeps its
parsed sheets while all its tabs are `unknown`; the shared entry or text
budget stops `tabs` at a prefix, while `sheets` and other metadata may be
complete or partial depending on charge order),
`defined_names: list[XlsxDefinedName]`,
`date1904: bool`, `unreadable_sheets: list[str]` (capped at
`max_cell_chars`), `unreadable_parts: list[str]` (non-sheet package parts
that could not be read or parsed — such as a malformed `xl/styles.xml`,
which leaves numeric date serials undecoded as ordinary `"number"` cells,
or a damaged relationship part — capped at `max_cell_chars`),
`entries_truncated: bool` (the unified 200,000-entry cap across metadata
entries and cells, upstream unreadable-sheet/part report omission, or the
cumulative text budget omitted sheets, cells, or metadata entries — never
set merely because a field was shortened), `text_truncated: bool` (any
file-controlled variable-length text field was capped at `max_cell_chars`,
or the cumulative text budget omitted an entry), and
`number_format_omitted: bool` (a number format's code exceeded 255 scalar
values and was omitted; its cells stay non-temporal with
`number_format=None`).

## `tors.documents.XlsxTab`

One declared workbook tab; `==` is structural (both fields). Attributes:
`name: str` (the tab's declared name, capped at `max_cell_chars`) and
`kind: str` (`"worksheet" | "macro" | "chart" | "dialog" | "unreadable" |
"unknown"`: the raw layer's sheet kind, `"unreadable"` when the declared
name matched `unreadable_sheets`, or `"unknown"` when the raw layer produced
neither a parsed worksheet nor an unambiguous unreadable record, including
a duplicated declared name with mixed outcomes or a report omitted past the
upstream 100-entry cap).

## `tors.documents.XlsxSheet`

One xlsx worksheet; `==` is structural (all thirteen fields). Attributes:
`name: str` (capped at `max_cell_chars`), `state: str` (`"visible" |
"hidden" | "veryHidden"`), `used_range: str | None` (COMPUTED from the
parsed cells — min/max over every present cell, styled-but-empty included —
never the declared dimension), `declared_dimension: str | None` (capped at
`max_cell_chars`, provenance), `max_row: int | None` / `max_col: int |
None` (the used range's 0-based numeric bounds; `None` for an empty sheet),
`cells: list[XlsxCell]` (row-major, sparse), `merged_cells: list[str]`
(ref strings, capped at `max_cell_chars`), `hyperlinks:
list[XlsxHyperlink]`, `comments: list[XlsxComment]`, `formulas_dropped:
int` (count of formulas dropped upstream by the parser, such as an
oversized shared-formula master > 8,192 chars and its followers or
followers past the parser's text budget; never incremented for local
`max_cell_chars` capping), `comments_truncated: bool` (True when
comments were omitted upstream by the parser or locally by the 200,000-
entry cap or the 64 MiB cumulative text budget; not set merely for
per-comment text capping), and `damage: str | None` (set when the
worksheet's XML is malformed or truncated and only rows before the damage
were salvaged: describes what was kept and where parsing stopped; capped at
`max_cell_chars` and charged against the cumulative 64 MiB text budget;
`None` for intact worksheets).

## `tors.documents.XlsxCell`

One xlsx cell; `==` is structural (all twelve fields). Attributes:
`ref: str` ("B3"), `row: int` / `col: int` (0-based), `type: str`
(`"number" | "string" | "boolean" | "error" | "date" | "datetime" |
"time" | "duration" | "empty"` — a numeric cell whose cell-level number
format (`<c s="...">`, with one-level `cellStyleXfs` fallback; formats
carried only on `<row s="...">` or `<col style="...">` are not inherited)
is a date, datetime, time or elapsed-duration format is decoded to strict
ISO-8601; unmodelled era tokens and `>3`-digit fractional seconds fall back
conservatively to `"number"`; a date format with a fractional serial emits
`"datetime"` and a datetime format at exact midnight emits `"date"`; a
time-only format on a datetime serial decodes its fractional time of day
and wraps a midnight-rounding fraction to `"00:00:00"`; `t="d"` cells strip
any trailing timezone offset as wall-clock Excel semantics; an
out-of-range, phantom `1900-02-29`, negative calendar/time, or non-finite
serial keeps its declared type with `value=None` and `raw_serial` set),
`value: bool | float | str | None` (the file's own value, discriminated by
`type`, never coerced; text is bounded at the per-field cap — 32,768
Unicode scalar values by default, one above Excel's documented 32,767
in-cell limit — on codepoint boundaries with no ellipsis; decoded ISO-8601
values are bounded by construction and never cut), `formula: str | None`
(the resolved `<f>` formula text — including shared-formula follower
expansion — capped at `max_cell_chars`), `has_cached_value: bool` (a
formula whose cached `<v>` is absent reports False; a `t="e"` cell with no
`<v>` parses to the empty error string and reports True; if upstream
dropped a shared formula, `formula` is `None` and `has_cached_value` is
`False` while the cached value itself remains on the cell), `raw_serial:
float | None` (the serial on a numeric cell whose format decoded as
temporal, a refused or non-finite serial included — `<v>NaN</v>` surfaces
as NaN, as the file states it; `None` everywhere else), `number_format_id:
int | None` and `number_format: str | None` (the effective cell-level
number format's id and code — row- and column-carried styles on
`<row s="...">` / `<col style="...">` are not inherited; the id is `None`
when unstyled or on unoverridden General, and the code is `None` on
General, when omitted for size, or when no canonical text is carried (reserved
CJK locale ids 27–36 and 50–58, or an undeclared custom id) — for reserved CJK
locale ids 27–36 and 50–58, the four-locale intersection classifies 27–31, 36,
50–51, 54, 57–58 as dates and 32–33 as times, while locale-ambiguous 34, 35,
52, 53, 55, 56 and undeclared custom ids stay ordinary numeric cells with
`number_format_id` preserved unless overridden by an explicit `<numFmt>`),
`value_truncated: bool` (this cell's value text was cut at
`max_cell_chars`; numeric, boolean, temporal and empty cells are never
truncated), and `formula_truncated: bool` (this cell's formula text was cut
at `max_cell_chars`).

## `tors.documents.XlsxDefinedName`

One defined name; `==` is structural (all six fields). Attributes:
`name: str` (capped at `max_cell_chars`), `value: str` (capped at
`max_cell_chars`), `local_sheet_id: int | None` (0-based into the
WORKBOOK's own sheet list — chartsheets included — verbatim),
`local_sheet_name: str | None` (resolved when in range, capped at
`max_cell_chars`), `hidden: bool`, and `text_truncated: bool` (True when
`name`, `value`, or `local_sheet_name` was cut at `max_cell_chars`).

## `tors.documents.XlsxHyperlink`

One xlsx sheet hyperlink; `==` is structural (all five fields).
Attributes: `cell_ref: str` (capped at `max_cell_chars`), `href: str |
None` / `anchor: str | None` (exactly one is set, the DocxLink split;
capped at `max_cell_chars`), `tooltip: str | None` (capped at
`max_cell_chars`), and `text_truncated: bool` (True when `cell_ref`,
`href`, `anchor`, or `tooltip` was cut at `max_cell_chars`).

## `tors.documents.XlsxComment`

One xlsx cell comment; `==` is structural (all four fields).
Attributes: `cell_ref: str` (capped at `max_cell_chars`), `author: str |
None` (capped at `max_cell_chars`), `text: str` (capped at
`max_cell_chars`), and `text_truncated: bool` (True when `cell_ref`,
`author`, or `text` was cut at `max_cell_chars`).

## `tors.documents.HtmlStructure`

The html payload; `==` is structural (both fields). Attributes:
`nodes: list[HtmlNode]` (the flat array, reading order, parents before
children — the auto-built Group tree IS the heading tree) and
`entries_truncated: bool` (the running entry budget counts nodes AND
their grid cells — a cell is an entry object; the kept prefix stays
index-sound; children
filtered to kept indices; cells inside a stopped table drop with the
table). No second tables list: the Table nodes carry
the grids.

## `tors.documents.HtmlNode`

One html node (the NINE reachable kinds); `==` is structural (all
fourteen fields). Attributes: `id: str` (the crate's deterministic node
id), `parent: int | None` (always earlier), `children: list[int]`,
`attributes: dict[str, str] | None` (headings carry `{"id": ...}` when
the source heading had one; image nodes carry `None` — the collector
drops img attributes, the disclosed v1 gap), `kind: str` (`"heading" |
"paragraph" | "list" | "list_item" | "table" | "image" | "code" |
"quote" | "group"`; an unreachable variant is a typed refusal, never a
silent `kind=None`), `text: str | None`
(heading/paragraph/list_item/code), `level: int | None` (heading 1-6; a
Group: the level that created it), `ordered: bool | None` (list),
`language: str | None` (code), `label: str | None` (Group: the creating
heading's text — the crate's `label` and `heading_text` are the same
string), `src: str | None` / `alt: str | None` (image), `grid:
HtmlGrid | None` (table), `annotations: list[HtmlAnnotation]`.

## `tors.documents.HtmlGrid`

One html table grid; `==` is structural (all three fields). Attributes:
`rows: int`, `cols: int`, `cells: list[HtmlGridCell]` (origin cells,
ordered by (row, col), sparse under spans; a table's first bare `<tr>`
is the collector's own header inference).

## `tors.documents.HtmlGridCell`

One html grid cell; `==` is structural (all six fields). Attributes:
`content: str`, `row: int`, `col: int` (0-based), `row_span: int`,
`col_span: int`, `is_header: bool`.

## `tors.documents.HtmlAnnotation`

One inline annotation on an html node's text; `==` is structural (all
five fields). Attributes: `kind: str` (`"link" | "bold" | "italic" |
"underline" | "strikethrough" | "code" | "subscript" | "superscript" |
"highlight"`), `start: int` / `end: int` (byte offsets into the node's
text, half-open), `url: str | None` / `title: str | None` (links:
verbatim href, the `title` attribute). A link's enclosing section is the
nearest GROUP ancestor (walk `parent`); headings have no children — a
heading CREATES a Group sibling — and a link on a heading lives on the
Heading node itself.

## `tors.documents.MsgStructure`

The msg payload: the crate's own Outlook `.msg` reader over the MESSAGE's
MAPI properties. `==` is structural (all seventeen fields). Attributes:
`sender: MsgPerson | None`, `to: list[MsgPerson]`, `cc: list[MsgPerson]`,
`bcc: list[MsgPerson]` (the `PidTagRecipientType` partition), `subject:
str | None`, `message_class: str | None`, `sent_at: str | None`
(`PidTagClientSubmitTime`) and `received_at: str | None`
(`PidTagMessageDeliveryTime`) as separate RFC 3339 UTC fields,
`message_id: str | None`, `in_reply_to: str | None`, `body_format: str`
(`"html" | "rtf" | "plain" | "none"` — the part the property table
selects), `body_text: str | None` (the raw `PR_BODY`), `body_html: str |
None` (the raw decoded `PR_HTML` — untrusted email HTML, sanitize before
rendering in a browser or webview; `None` for an MS-OXRTFEX `\fromhtml1`
message, whose HTML v1 does not de-encapsulate; `PR_HTML` may be a
`PtypBinary`, `PtypString`, or `PtypString8` value, and the first present
spelling wins. The UTF-16LE `PtypString` value decodes as UTF-16LE; the other
two decode through an explicit `PidTagInternetCodepage`, else an explicit
`PidTagMessageCodepage`,
else the HTML lane's BOM/`<meta charset>`/UTF-8/`chardetng` decoder), `has_rtf: bool`,
`attachments: list[MsgAttachment]` (metadata only), `unreadable_parts:
list[str]` (independent metadata losses — an unassigned codepage, an
unrepresentable FILETIME, a missing value or payload stream, a recipient
without a usable type, a non-storage root entry carrying a collection prefix,
or a declared collection count above the storages found — capped at 32), and
`entries_truncated: bool`
(true when the 2,048-recipient, 2,048-attachment, or 32-part cap was
exceeded; never set for a resource-safety refusal, which fails the call).

Migration note: earlier releases ignored string-typed `PR_HTML`
(`0x1013001F` / `0x1013001E`), so a damaged or missing string-typed HTML
stream fell back to RTF or plain text during conversion. Those spellings are
now recognized and own `PR_HTML` when present: a damaged string-typed
`PR_HTML` now fails conversion (`to_markdown` / `to_text`) with `ValueError`,
while `MsgStructure` records one `unreadable_parts` entry and degrades to the
remaining body parts.

## `tors.documents.MsgPerson`

One message address; `==` is structural (all three fields). Attributes:
`name: str | None` (the display name), `address: str | None` (an SMTP
spelling wins over an X.500 DN), `address_type: str | None` (`"SMTP"`
when the address came from an SMTP property; otherwise the message's own
`PidTagAddressType`, e.g. `"EX"` for an X.500 DN).

## `tors.documents.MsgAttachment`

One attachment's metadata — the payload bytes never cross this surface;
`==` is structural (all seven fields). Attributes: `index: int` (the
message's own attachment number), `filename: str | None` (long over short
over display name, NUL-stripped — UNTRUSTED, the message chooses it),
`mime_type: str | None`, `content_id: str | None`, `size_bytes: int |
None` (a by-value payload stream's declared length, never read; `None` for
every other `method`, which keeps its payload elsewhere), `method: str`
(`"by_value" | "embedded_msg" | "reference" | "ole" | "other"`, a
depth-0 embedded `.msg` reporting `"embedded_msg"`), `is_inline: bool`
(`content_id` present). `filename` is untrusted email metadata: never join it
to a filesystem path without sanitization (see
[Outlook messages](documents.md#outlook-messages-msg)).

## `tors.documents.VttStructure`

The unified WebVTT/SRT transcript payload from the native parser; `==` is
structural over the stored fields (all six). Attributes: `cues: list[VttCue]`
(document order, never sorted: overlaps, nonmonotonic starts, zero-duration,
and inverted cues are preserved verbatim), `header: str | None` (raw WebVTT
header text, LF-normalized, signature trailing text plus pre-cue lines;
`None` when empty and always `None` for SRT), `notes: list[str]` (WebVTT
`NOTE` bodies in document order, LF endings; always `[]` for SRT),
`unreadable_parts: list[str]` (bounded `"line N: <reason>"` diagnostics for
skipped malformed cue blocks, stray blocks, and cues past the 64-entry
nesting limit; capped at 100), `entries_truncated: bool` (the shared
200,000-entry budget, the 64 MiB cumulative-text budget, or diagnostic
overflow stopped emission), and `text_truncated: bool` (the text budget
omitted an entry whole, or a metadata field was capped at 32,768 Unicode
scalars). Metadata fields (`header`, `cue_id`, speaker names, diagnostics)
are capped at 32,768 scalars; prose (`VttCue.text`, `NOTE` bodies) is never
truncated mid-entry. The wire format is `report.format`, never a payload
field. The full contract is in
[WebVTT and SRT transcripts](documents.md#webvtt-and-srt-transcripts).

## `tors.documents.VttCue`

One timed WebVTT or SRT cue; `==` is structural over the stored fields (all
six, `speaker` is derived). Attributes: `index: int` (contiguous 0-based
position in the emitted `cues` list), `cue_id: str | None` (verbatim WebVTT
identifier line or SRT counter string, leading zeroes preserved; `None` when
omitted), `start_ms: int` / `end_ms: int` (exact integer milliseconds),
`speakers: list[str]` (distinct nonempty WebVTT `<v>` voice names in
first-appearance order, exact-name deduplicated within the cue; always `[]`
for SRT), `speaker: str | None` (derived property: `speakers[0]` when
`len(speakers) == 1`, otherwise `None`; stores nothing), and `text: str`
(semantic plain cue text with dialect markup stripped and internal `\n`
preserved). `VttCue` and `VttStructure` are frozen read-only native classes;
a retained `VttCue` does not keep its parent structure or sibling cues
alive.

## `tors.documents.document_images`

```python
def document_images(
    path: str | os.PathLike[str] | None = None,
    *,
    data: bytes | None = None,
    format: Format | str | None = None,
    include_bytes: bool = True,
    max_bytes: int | None = None,
    max_images: int | None = None,
    max_image_bytes: int | None = None,
    max_total_bytes: int | None = None,
) -> DocumentImagesResult: ...
```

The bounded, relationship-driven, per-placement embedded-image extractor for
XML OOXML packages (`docx`/`docm`/`dotx`/`dotm`, `pptx`/`pptm`/`ppsx`/`ppsm`/
`potx`/`potm`, `xlsx`/`xlsm`/`xltx`/`xltm`) and inline HTML `data:image/*`
elements (`<img src>`, `<input type="image" src>`, and SVG `<image href\|xlink:href>`).
All options after `path` are strictly keyword-only. There is no `backend=`,
`password=`, `pages=`, `decode=`, `elements=`, or `schemes=` parameter.

Each returned [`DocumentImage`](#torsdocumentsdocumentimage) is one placement
in deterministic reading or presentation order with verified raw bytes
(optional), SHA-256, header-probed dimensions and isotropic DPI, provenance
(`source_path`, `location`, `section`, `section_label`, `heading`), and
explicit accessibility/caption metadata (`alt_text`, `caption`). Repeated
placements of one underlying source stay distinct entries sharing one decoded/
inflated payload; `.data` returns a fresh copy-on-access `bytes`.

`include_bytes=False` performs the same bounded verification, CRC checking,
header/DPI probing, and SHA-256 hashing into a per-source scratch buffer that
is dropped after metadata construction: every metadata field, counter, flag,
and diagnostic is identical, `data` is `None`, and zero Python image `bytes`
are allocated. This is bounded verification/hashing, not zero-work header-only
scanning.

`max_images` defaults to 256 (clamped to 10,000) and counts admitted
placements; `max_image_bytes` defaults to 16 MiB (clamped to 128 MiB) and
`max_total_bytes` to 64 MiB (clamped to 512 MiB), both keyed by the normalized
OPC member path (or exact tokenizer-decoded HTML `data:` URL). Repeated
placements of one logo share one source and charge `max_total_bytes` once, so
`sum(image.size_bytes)` can exceed `max_total_bytes` while native retained
payload remains bounded by it. Auto-detected path reads inspect at most the
bounded 64 KiB prefix for non-ZIP capability refusals; for a ZIP prefix they
walk the central directory once to resolve the kind and XLSB-workbook flag,
and reuse both the prefix and that parsed directory for extraction. If a
closer-to-EOF candidate exceeded a directory cap, extraction repeats the walk
to preserve fail-closed selected-read behavior. An explicit `max_bytes` binds
before ZIP directory inspection or any authoritative read (OOXML path default
512 MiB, HTML path default 32 MiB; caller-held `data=` is scanned as
supplied).

Refused formats fail closed with `ValueError` before whole-file reads: PDF
(use [`page_images`](#torsdocumentspage_images)), XLSB, ODF, legacy
OLE2/encrypted CFB, MSG, RTF, EPUB, CSV/TSV, VTT/SRT, unknown, and interleaved
OPC ZIP.
A supported document with zero in-scope placements succeeds with
`images=[]`. OOXML v1 covers DOCX main-body placements (not headers, footers,
footnotes, endnotes, or comments), PPTX slides (not layouts, masters, or
notes), and XLSX worksheet drawings (not legacy VML or rich-value cell
images). External URLs and unreferenced orphan media are never fetched or
emitted; v1 excludes HTML `<object data>`, CSS `url(...)`, `srcset`,
`<video poster>`, `<embed>`, and `<link>`. The HTML pass tracks open-context
frames only for `<template>` and foreign-content nesting (`<svg>`/`<math>`
roots and non-void HTML elements inside them), and enforces a fail-closed
ceiling of 4,096 simultaneously open context frames (raising `ValueError`
past it, while ordinary HTML elements outside those contexts and properly
closed documents stream cleanly).

Returned bytes are raw, unsanitized document payloads (SVG can carry active
script/XSS when rendered unsanitized); all text provenance fields are
untrusted input; header probing never decodes pixels or allocates from
declared dimensions, but dimensions are encoded intrinsic dimensions without
EXIF rotation or a pixel cap, so downstream renderers must apply their own
overflow-safe pixel cap. There is no network or secondary filesystem access.

**Async**: `await tors.documents.aio.document_images(...)` runs this under
`asyncio.to_thread`; task cancellation detaches the await without interrupting
in-flight native work on the executor thread.

## `tors.documents.DocumentImage`

The frozen native placement view. Attributes: `index: int` (0-based ordinal),
`media_type: str` (canonical lowercase MIME essence),
`format: str | None` (`"png"`, `"jpeg"`, `"gif"`, `"webp"`, `"bmp"`,
`"tiff"`, `"ico"`, `"svg"`, `"emf"`, `"wmf"`, or `None`),
`width_px`/`height_px: int | None` (encoded intrinsic dimensions from
header-only probing), `dpi: int | None` (exact isotropic declared DPI from
PNG `pHYs` or JPEG APP0 `JFIF\0`), `size_bytes: int` (verified
inflated/decoded count), `sha256: str` (lowercase 64-character hex),
`source_path: str | None` (normalized OPC archive member path, `None` for
HTML), `location: str | None` (substrate-honest placement anchor:
`<part>#<rId>` for DOCX/PPTX, A1 `from` cell or `None` for XLSX, and
`img[N]`/`input[N]`/`svg-image[N]` for HTML), `section: int` (logical
provenance ordinal: `0` before the first non-empty heading and `1..N` for
non-empty headings on DOCX/HTML (not a DOCX `sectPr` index); 0-based slide
or worksheet index `0..N-1` on PPTX/XLSX), `section_label: str |
None` (structural slide/worksheet name), `heading: str | None`,
`alt_text: str | None`, `caption: str | None`, and `data: bytes | None` (fresh
immutable copy per access when `include_bytes=True`). `==` is structural over
all fields including raw bytes; `repr` never prints raw image bytes and
bounds string previews to 120 codepoints.

## `tors.documents.DocumentImagesResult`

The frozen native `document_images` report; `==` is structural. Attributes:
`format: Literal["docx", "xlsx", "pptx", "html"]`, `images:
list[DocumentImage]` (fresh list on each access), `entries_truncated: bool`,
`bytes_truncated: bool`, `text_truncated: bool`, `skipped_oversized: int`
(placements whose unique source exceeded `max_image_bytes`; per-image oversize
alone sets neither truncation flag), and `unreadable_parts: list[str]`
(bounded recoverable diagnostics, capped at 100 entries and 32,768 scalars per
string, fresh list on each access). `repr` previews at most three images and
three diagnostics with `… N more`.

## `tors.documents.PageGeometry`

One `page_geometry` entry: a unit's declared render box, in points. The
native pyclass exposed directly (no Python wrapper view: the deliberate
deviation from the `PdfClassification` wrapper precedent — a geometry entry
carries nothing to re-type); `==` is structural (the four fields), so
`page_geometry(path) == page_geometry(path, backend="oxide")` is a plain
list equality. Attributes:

- `width_pt: float` / `height_pt: float` — the unit's render extent,
  positive and finite; the axes swapped for a 90/270 PDF rotation (the turn
  already applied).
- `rotation: int` — the declared rotation, engine-normalized: `{0, 90, 180,
  270}` on the PDF lane (a non-right-angle `/Rotate` reports 0), always 0
  on the office lanes.
- `crop: tuple[float, float, float, float] | None` — the PDF page's
  declared CropBox reduced to the MediaBox (the effective crop: the
  intersection the engine's visible box stands on), normalized corners, the
  unrotated source frame. Provenance for the extent only: never re-applied,
  never re-swapped, `None` unless a CropBox is declared AND it actually
  crops, `None` on every office lane.

## `tors.documents.PageLayout`

One `page_layout` entry: the unit's geometry plus its text spans, lines,
and image boxes in the page's declared render space, and — on PDF pages whose
column structure the detector can determine — the page's column evidence and
visual reading order. The native pyclass is exposed directly (the
`PageGeometry` deviation note applies to all six layout classes); `==` is
structural (the eight fields). Attributes:
`page_index: int` (0-based, mandatory on every entry — the `pages=`
normalization reorders), `format: str` (the resolved format's vocabulary
name — the `to_markdown` spelling, the container-aware `xls`/`xlsx` case
included; every entry of one call carries the same name), `geometry:
PageGeometry | None` (`None` on a PDF page whose resolved extent is
non-positive/non-finite such as `/MediaBox [0 0 0 0]` or on a
no-geometry/undeclared office unit — then the layout lists are empty too;
PDF page-frame errors surfaced by `pdf_oxide` fail closed with `ValueError`),
`spans: list[TextSpan]`, `lines: list[TextLine]` (words nested),
`images: list[ImageBox]`, `columns: ColumnLayout | None` (the page's
structural column evidence — the same verdict `PageClassification.columns`
reports for the same page), and `visual_order: list[int] | None` (a full
permutation of `0..len(spans)` in visual reading order, `None` exactly when
`columns` is `None`; every index appears exactly once, so
`pdf_page_text(layout="visual")` reads page `p` as `spans[i]` for `i` in its
`visual_order`). Classified page furniture keeps its words but reads last, after
the page's body; a run the engine's running header/footer heuristic only
guesses at (`Pagination(Other)`) keeps its geometric place instead, since that
stamp also lands on ordinary body lines that repeat a digit-collapsed shape
near the top or bottom of consecutive pages. `spans` and `lines` stay in the
engine's own order,
untouched: `TextChar.span_index` keeps indexing `spans` exactly as
[`page_text_chars`](#torsdocumentspage_text_chars) reports it, and
`visual_order` is how a consumer re-reads that list in reading order.
Every non-PDF row answers `None` for both (text layout is PDF-only).

Provenance rides on the entry: `format` — not the entry's shape — tells
you why `spans`/`lines`/`images` may be empty. An office row carries
declared geometry with no text surfaces (no office engine exposes
text/image boxes); a blank or scanned PDF page reports the same shape on the
pdf lane (while frame, text, and image-handle errors surfaced by `pdf_oxide`
on PDF pages fail closed with `ValueError`; see
[`page_layout`](#torsdocumentspage_layout)). A consumer holding only an entry
reads `entry.format` and knows which case it is.

## `tors.documents.TextSpan`

One `page_layout` text run (`PageLayout.spans[]`): the engine's span
evidence, `==` structural (the eight fields). Attributes:

- `text: str`, `bbox: tuple[float, float, float, float]` — the run's box in
  the page's render space: points, bottom-left origin; y is the box's
  bottom edge, and for text that edge is the glyph baseline, the box
  extending one font-size upward (em-box; descenders may extend below).
  Boxes are unclipped; the page box is the consumer's clip. Coordinates
  are single-precision f32; expect ~1e-4 pt quantization.
- `font_size: float`, `font_name: str`, `is_bold: bool`, `is_italic: bool`
  — the honest font/style evidence (no `heading_level` heuristic: these
  two fields are the signal).
- `rotation_degrees: float` — the run's own content rotation. **Non-zero
  means the box is the engine's flattened approximation and MUST NOT be
  used as a highlight box** (transposed or mis-anchored at every non-zero
  content rotation, on any page). Verified NOT to cover vertical writing:
  a WMode-1 run (tategaki) carries `rotation_degrees == 0`
  — the angle is the text matrix's, the writing mode plays no part in it
  — while its box is the flattened fiction at its worst (measured:
  `(300, 700, -48, 24)` for a 24pt 2-glyph `/Identity-V` run whose ink is
  a column at `(300, 652, 24, 72)`; the line surface reports the reversed
  text). A highlight box for text that may be vertical writing cannot be
  validated by this flag alone.
- `is_artifact: bool`: the engine's artifact stamp: true for marked content
  the PDF declares with a typed `/Artifact <<…>> BDC` whose `/Type` or
  `/Subtype` the engine recognizes, and for spans its running-artifact
  heuristics mark as pagination chrome (`Pagination(Other)`, where an
  unsubtyped `/Artifact << /Type /Pagination >>` also lands) or as standalone
  page numbers (`Pagination(PageNumber)`). A bare `/Artifact BMC` and
  unrecognized types contribute no declared stamp, but their spans can still
  carry a heuristic stamp. **`is_artifact == false`
  is NOT evidence of body text, and `is_artifact == true` is not proof of
  furniture:** the ordered text layouts keep `Pagination(Other)` in geometric
  order and read every other stamped run last.

## `tors.documents.TextLine`

One `page_layout` text line (`PageLayout.lines[]`): the engine's own line —
its word clustering (gap thresholds) is never re-implemented downstream;
`==` is structural (the three fields, the words included). Attributes:
`text: str`, `bbox: tuple` (the union of its words' boxes), and
`words: list[Word]` in reading order. The join law: `line.text` is its
words' texts joined with exactly one space, and no word's text carries
whitespace — so word offsets inside `line.text` are cumulative word lengths
plus one separator per gap. A rotated run is emitted as its own line; its
line box is subject to the same `rotation_degrees` caveat as the span's.

## `tors.documents.ImageBox`

One `page_layout` image box (`PageLayout.images[]`): an image draw's
placement, from the engine's image HANDLES — no decode, no silent
small-image filter, no swallowed errors (`extract_images` is disqualified
for an evidence surface); `==` is structural (the five fields).
Attributes: `bbox: tuple` (axis-aligned, render space, same clip law as
every box here — and **never visibility-filtered**: an image wholly outside
the visible box is still returned, with out-of-range coordinates; the
consumer clips, and never reads "image present" as "image visible"),
`width_px: int` / `height_px: int` (the XObject's declared pixel dims),
`rotation_degrees: float` (the CTM's rotation angle, `atan2`-normalized to
`[0, 360)` — not restricted to right angles: evidence, never a transform
instruction; the bbox is always the axis-aligned bound of the transformed
unit square), and `paint_order: int` (the image's index among the page's
painted images, in content-stream order — the only stable handle the
engine offers).

## `tors.documents.PageTables`

One `page_tables` entry: the page's geometry plus its detected tables — the
native pyclass exposed directly (the `PageGeometry` deviation note applies to
all four tables classes); `==` is structural (the five fields). Attributes:
`page_index: int` (0-based, mandatory on every entry — the `pages=`
normalization reorders), `format: str` (the resolved format's vocabulary name;
every entry of one call carries the same name), `geometry: PageGeometry | None`
(`None` where the page's box cannot be read or declares no positive extent —
then `tables` is empty too), `tables: list[Table]`, `tables_refused: bool`.

Provenance rides on the entry: `format` — not the entry's shape — tells you
why `tables` may be empty. An office row carries declared geometry with an
empty `tables` (tables are PDF-only in v1 — the office engines' tables carry
no coordinates, and "boxes sometimes" is the worst answer), so there `format`
marks "unsupported here", not "no tables"; a no-tables, scanned, or
content-unparseable PDF page reports the same empty shape on the pdf lane with
`tables_refused: false`. `tables_refused: true` is the deliberate-decline
marker — `geometry.rotation != 0` names the frame-incoherent class, rotation 0
the edge cap (see [page_tables](#torsdocumentspage_tables)).

## `tors.documents.Table`

One detected table (`PageTables.tables[]`): the engine's grid; `==` is
structural (the four fields). Attributes:

- `rows: list[Row]` — the grid's rows, the engine's order (branch-deterministic,
  never re-sorted: a vertical merge emits its merged groups bottom-group-first,
  the cluster path top-first).
- `has_header: bool` — the engine's header-section verdict (boldness/font-size
  heuristics); **always false on the intersection branch** (the ruled-grid
  branch never sets it) — a pinned engine limitation.
- `col_count: int` — the engine's grid column count. Rows may be SHORTER than
  it when a colspan/rowspan merge covers cells: lay cells out by walking
  `colspan`, never by `cells[i]`-as-column-i.
- `bbox: tuple[float, float, float, float] | None` — the table's box in render
  space, the ENGINE's own union (cell boxes on the intersection branch, member
  spans on the other branches, the cluster grid's line-extent × row-extent,
  the two prior boxes after a vertical merge), never re-derived from the cells.
  Some on every table the engine returns. NOT the table's ink extent: it
  includes empty grid cells and can lie outside the page box — the page box is
  the consumer's clip.

## `tors.documents.Row`

One row in a `Table` (`Table.rows[]`); `==` is structural (the two fields).
Attributes: `cells: list[Cell]` in grid order (possibly fewer than the table's
`col_count` under merges), and `is_header: bool` (the engine's row verdict —
always false on the intersection branch).

## `tors.documents.Cell`

One cell in a `Row` (`Row.cells[]`): the cell's text, box, and merge spans;
`==` is structural (the four fields). Attributes:

- `text: str` — the cell's text verbatim (an empty cell is `""`).
- `bbox: tuple[float, float, float, float] | None` — the cell's box in render
  space. Its regime is the engine's, per branch (never re-normalized):
  intersection-branch cells are RULING rectangles (always Some, empty cells
  included); cluster/band/text cells are span unions (None when empty); a
  vertical merge pads merged rows with None cells inside an otherwise
  ruling-rect table. **GEOMETRY, not ownership**: an empty cell's box is
  declared grid geometry, not a claim on the text inside it — do not subtract
  cell boxes from other surfaces' text. Boxes are unclipped — a cell box may
  lie outside the page box (ruling lines are not crop-filtered; the TEXT side
  is, so a grid can lose enough cells to vanish) — the page box is the
  consumer's clip, and "cell box present" is never "cell is visible".
- `colspan: int` / `rowspan: int` — the merge spans (1 unless a merge covers
  this cell).

## `tors.documents.Backend` / `tors.documents.Format`

```python
class Backend(StrEnum):
    AUTO = "auto"  # route by the measured table (the default)
    OXIDE = "oxide"  # force pdf_oxide / office_oxide
    ANYDOC = "anydoc"  # force anydoc


class Format(StrEnum):
    PDF = "pdf"
    HTML = "html"
    DOC = "doc"
    DOCX = "docx"
    XLS = "xls"
    XLSX = "xlsx"
    PPT = "ppt"
    PPTX = "pptx"
    RTF = "rtf"
    ODT = "odt"
    ODS = "ods"
    ODP = "odp"
    EPUB = "epub"
    CSV = "csv"
    TSV = "tsv"  # name-only vocabulary: accepted as format= input, never a resolved or sniffed answer (tsv bytes resolve and sniff as csv)
    MSG = "msg"  # Outlook message: both an accepted format= name and a resolved/sniffed answer
    VTT = "vtt"  # WebVTT transcript: both an accepted format= name (alias "webvtt") and a resolved/sniffed answer
    SRT = "srt"  # SubRip transcript: both an accepted format= name and a resolved/sniffed answer
```

`StrEnum` subclasses: each member is its accepted string (`Backend.AUTO == "auto"` is `True`,
`str(Format.DOCX) == "docx"`, and `f"{Format.DOCX}" == "docx"`),
so every plain-string call keeps working and the enums cost nothing at the boundary;
the Rust validator remains the authority, and vocabulary the enums don't enumerate
yet (container variants like `"docm"`/`"xlsm"`) stays accepted as plain strings. A
resolved format outside the vocabulary is a bug and surfaces as `ValueError`.

`tors.documents.__version__` (and `tors_documents.__version__`, its source) is the
payload wheel's version, baked from the crate's `Cargo.toml` at build time: the
same number release-please bumps in lockstep across both wheels, so the two can
never disagree.

## `tors.documents.aio`

The awaitable spellings of the twenty-five input-scaling functions
(`to_markdown`, `to_text`, `sniff`, `has_macros`, `html_extract`,
`html_title`, `html_links`, `pdf_classify`, `pdf_extract`, `pdf_form_fields`,
`pdf_outlines`, `pdf_page_count`, `pdf_page_labels`, `pdf_page_markdown`,
`pdf_page_text`, `pdf_security`, `pdf_link_uris`, `page_geometry`,
`page_layout`, `page_tables`, `page_images`, `page_text_chars`,
`document_structure`, `document_images`, `detect_page_furniture`), each an unconditional
`asyncio.to_thread` dispatch, signatures identical to the sync spellings
(`sniff` takes `data` positionally and `sniff(path=...)` for files;
`detect_page_furniture` takes `pages` positionally; the other twenty-three take
`path` positionally with `data=` for bytes; pinned by the suite).
The native WebVTT/SRT transcript surface (`Format.VTT`, `Format.SRT`,
`VttStructure`, `VttCue`) is served by the same wrapped `document_structure`,
`to_markdown`, and `to_text` spellings; it adds no separate async function.
The same doctrine as `tors.aio`: every one of these calls is a native
operation whose cost scales with the document (a small one is milliseconds, a large
one hundreds), the exact class a thread hop pays for. `sniff` and `has_macros`
are wrapped like the rest: on `path=` both open a file and seek through
container metadata, while on `data=` both run a bounded in-memory pass wrapped
for surface symmetry (on small in-memory payloads the thread hop can exceed
the native pass, so call the sync spellings directly in tight in-memory loops).
There is no size-based branching inside any wrapper, and the choice between
the sync spelling and `tors.documents.aio` is the caller's, made once at the
call site.

The module also carries the awaitable handle:
[`AsyncPdfDocument`](#torsdocumentspdfdocument) wraps a sync
`PdfDocument` with `await AsyncPdfDocument.open(...)`, synchronous `closed`
and `page_count` properties, an `async security()` that is the cached snapshot
(no thread hop), `await aclose()`, and `asyncio.to_thread` twins of the
fifteen engine-backed reads, including `outlines()` and `form_fields()`.
Its engine-backed methods are `classify`, `extract`, `link_uris`, `outlines`,
`form_fields`, `page_labels`, `page_markdown`, `page_text`, `to_markdown`,
`to_text`, `page_geometry`, `page_layout`, `page_tables`, `page_images`, and
`page_text_chars`, matching the sync handle's fifteen reads.
`open_pdf(path=..., ...)` is its async context
manager (`async with open_pdf(...) as doc:`), closing the document on every
exit path, including when the body raises. `aclose()` is cancellation-safe: it
always awaits the thread hop rather than closing synchronously on the event
loop. The tagged encryption refusal crosses the hop unchanged:
`AsyncPdfDocument.open`, `open_pdf`, and the direct `aio.pdf_*` probes raise the
same plain `ValueError` with `.kind == "encrypted"` as their sync spellings, so
`getattr(exc, "kind", None) == "encrypted"` reads the same on both lanes. A
read refused by the caller's `max_pages=` ceiling carries `.kind ==
"page_limit_exceeded"` across the hop too.

**Cancellation semantics**: `asyncio.to_thread` cannot cancel the native work, and a
caller can be hurt by that. `wait_for`/`timeout()` on one of
these awaitables cancels the future (the `asyncio` wrapper returns control at the
deadline) while the underlying thread runs the conversion to completion, holding
its memory (the amplification lanes' worth: potentially gigabytes), and repeated
timeouts pile up blocked threads on the shared default executor. Treat these
awaitables as uncancellable work: size the input before the call (`max_bytes=` is
the pre-read guard), and only call with a timeout you are also willing to abandon
the thread to.

```python
import tors.documents.aio

fmt, text = await tors.documents.aio.to_text("report.docx")
# same conversion, same (Format, text) return, off the event loop's turn

import tors.documents.aio

async with tors.documents.aio.open_pdf(path="report.pdf") as doc:
    pages = await doc.page_markdown()
    text = await doc.to_text()
# closed on exit, including when the body raises
```
