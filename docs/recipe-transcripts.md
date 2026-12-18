# Recipe: chunking threads and transcripts

Two wheels, two layers. Base `tors` is format-agnostic text tooling: its
chunkers and sentence boundaries see every input as plain text. Subtitle
formats are parsed by `tors.documents`, whose `document_structure` returns a
`VttStructure` of timed cues, distinct `<v>` voice speakers, and WebVTT `NOTE`
blocks. Use each for its job: parse with `tors.documents`, then split oversized
cue text with `tors`.

## 1. A chat thread, one message per line

For a budget-aware split that never severs a message, put the line level
first and splice the default accurate hierarchy in below it with a `None`
entry:

```python
import tors

thread = (
    "Nathan: kicking off the sync.\n"
    "Priya: We briefed the U.S. team on the numbers. "
    "They asked for a follow-up meeting. The budget holds.\n"
    "Nathan: done."
)

chunks = tors.chunk_hierarchical(thread, 60, ["\n", None])
# [(0, 29), (30, 78), (78, 131), (132, 145)]

[thread[s:e] for s, e in chunks]
# ['Nathan: kicking off the sync.',
#  'Priya: We briefed the U.S. team on the numbers. ',
#  'They asked for a follow-up meeting. The budget holds.',
#  'Nathan: done.']
```

Messages that fit stay whole; the oversized Priya message falls back to the
UAX #29 sentence segmenter (the `None` entry's doing), not to literal
guesses, which matters the moment a message contains an abbreviation:

```python
tors.chunk_hierarchical(thread, 40, ["\n", ". ", " "])[1]
# (30, 55)  -> "Priya: We briefed the U.S": the naive ". " list severs the name
tors.chunk_hierarchical(thread, 40, ["\n", None])[1]
# (30, 69)  -> "Priya: We briefed the U.S. team on the ": the splice does not
```

For fixed windows of N messages regardless of budget, `chunk_by_lines` is
the count-based twin: blank lines ride along but never count, so
`chunk_by_lines(thread, 2)` is two messages per window. At multi-MiB scale
reach for `chunk_by_lines_iter` or `await tors.aio.chunk_by_lines(...)`.

```python
tors.chunk_by_lines(thread, 2)
# [(0, 131), (132, 145)]
```

## 2. Parse a WebVTT transcript

`tors.documents.document_structure` parses WebVTT natively into a
`VttStructure`. Each `VttCue` carries exact integer-millisecond `start_ms` and
`end_ms`, an optional verbatim `cue_id`, the cue's semantic `text` with markup
stripped, and its distinct `<v>` voice names in first-appearance order.
`cue.speaker` is the single voice name when exactly one is present and `None`
when there are none or several. `NOTE` bodies stay in `notes`; pre-cue header
text stays in `header`; the wire format is on `report.format`, never duplicated
in the payload.

```python
import tors.documents

vtt = """WEBVTT

NOTE
Weekly sync summary

00:00:01.000 --> 00:00:04.000
<v Nathan>Welcome to the weekly sync.

00:00:04.000 --> 00:00:09.500
<v Priya>Thanks. We briefed the U.S. team on the numbers yesterday, and they asked for a follow-up meeting. The budget holds.

00:00:09.500 --> 00:00:12.000
<v Nathan>Great. Let's aim for Thursday then."""

report = tors.documents.document_structure(data=vtt.encode())
report.format
# 'vtt'
structure = report.payload
type(structure).__name__
# 'VttStructure'
structure.notes
# ['Weekly sync summary']
[(cue.index, cue.start_ms, cue.end_ms, cue.speaker, cue.text) for cue in structure.cues]
# [(0, 1000, 4000, 'Nathan', 'Welcome to the weekly sync.'),
#  (1, 4000, 9500, 'Priya', 'Thanks. We briefed the U.S. team on the numbers yesterday, and they asked for a follow-up meeting. The budget holds.'),
#  (2, 9500, 12000, 'Nathan', "Great. Let's aim for Thursday then.")]
```

`to_markdown` and `to_text` render the parsed cues directly. A cue with one
speaker is labelled (`**Name:** text` in Markdown, `Name: text` in plain
text); a cue with no speaker or several speakers renders `text` unlabelled.
Headers, `NOTE` blocks, timestamps, and cue settings stay out of converted
output:

```python
fmt, markdown = tors.documents.to_markdown(data=vtt.encode())
fmt is tors.documents.Format.VTT
# True
markdown
# "**Nathan:** Welcome to the weekly sync.\n\n**Priya:** Thanks. We briefed the U.S. team on the numbers yesterday, and they asked for a follow-up meeting. The budget holds.\n\n**Nathan:** Great. Let's aim for Thursday then."
```

## 3. Parse an SRT transcript

SubRip shares the same `VttStructure` payload and the same conversion pair.
Comma-millisecond timestamps parse natively, numeric counters ride in `cue_id`
with leading zeroes preserved, and SRT never carries a header or `NOTE` blocks
(`header` is `None`, `notes` is `[]`, `speakers` is always empty). Allowlisted
formatting tags (`b`, `i`, `u`, `s`, `font`) and `<br>` strip; unknown
angle-bracket text and HTML entities stay literal.

```python
import tors.documents

srt = """1
00:00:01,000 --> 00:00:04,000
Welcome to the weekly sync.

2
00:00:04,000 --> 00:00:09,500
Thanks. We briefed the U.S. team on the numbers yesterday, and they asked for a follow-up meeting. The budget holds."""

report = tors.documents.document_structure(data=srt.encode())
report.format
# 'srt'
structure = report.payload
structure.header, structure.notes
# (None, [])
[(cue.cue_id, cue.start_ms, cue.end_ms, cue.speaker, cue.text) for cue in structure.cues]
# [('1', 1000, 4000, None, 'Welcome to the weekly sync.'),
#  ('2', 4000, 9500, None, 'Thanks. We briefed the U.S. team on the numbers yesterday, and they asked for a follow-up meeting. The budget holds.')]
fmt, text = tors.documents.to_text(data=srt.encode())
fmt is tors.documents.Format.SRT
# True
text
# 'Welcome to the weekly sync.\n\nThanks. We briefed the U.S. team on the numbers yesterday, and they asked for a follow-up meeting. The budget holds.'
```

## 4. Compose with base `tors` for an oversized cue

Base `tors` takes plain strings, so hand it `cue.text` from the parsed
structure. The Priya cue above is 116 characters: split it at UAX #29 sentence
boundaries or pack it to a character budget:

```python
import tors

cue = structure.cues[1].text
tors.sentence_bounds(cue)
# [(0, 8), (8, 99), (99, 116)]
[cue[start:end] for start, end in tors.sentence_bounds(cue)]
# ['Thanks. ', 'We briefed the U.S. team on the numbers yesterday, and they asked for a follow-up meeting. ', 'The budget holds.']

tors.chunk_hierarchical(cue, 60)
# [(0, 8), (8, 68), (68, 116)]
[cue[start:end] for start, end in tors.chunk_hierarchical(cue, 60)]
# ['Thanks. ', 'We briefed the U.S. team on the numbers yesterday, and they ', 'asked for a follow-up meeting. The budget holds.']
```

The offsets index the cue text only; re-attach the cue's timestamp, speaker,
and id from the `VttCue` in your application.

## What lives where

- Base `tors`: format-agnostic text utilities. `chunk_hierarchical`,
  `chunk_by_lines`, `sentence_bounds`, and their siblings split any string by
  characters, lines, sentences, or paragraphs. They do not parse subtitles,
  timestamps, or `<v>` markup, and a malformed transcript is ordinary text to
  them.
- `tors.documents`: native WebVTT and SRT parsing. `document_structure` returns
  `VttStructure` and `VttCue` (exact millisecond timestamps, cue ids, distinct
  speakers, semantic text, `NOTE` blocks, and bounded recovery diagnostics),
  and `to_markdown` / `to_text` render the parsed cues. No third-party
  subtitle library is needed.
