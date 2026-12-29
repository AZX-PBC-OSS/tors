/**
 * The documents and coordinate shapes this package answers with.
 *
 * Every offset here is a **UTF-16 code-unit** offset — the unit a JavaScript string
 * indexes with — so `text.slice(span.start, span.end)` selects exactly the text the
 * span names, for ASCII, BMP multibyte and astral text alike.
 */

/** One redaction: what fired, and the UTF-16 span it replaced in the input. */
export interface RedactorSpan {
  /** The rule or kind that fired, such as `aws_access_key` or `api_keys:aws`. */
  readonly type: string;
  /** The first UTF-16 code unit of the redacted text. */
  readonly start: number;
  /** One past the last UTF-16 code unit of the redacted text. */
  readonly end: number;
}

/** A span as a pair of UTF-16 offsets, the spelling `unfoldSpans` accepts. */
export type SpanCoordinates = readonly [start: number, end: number];

/**
 * An object span `unfoldSpans` reads. Other properties, such as a compiled
 * redactor's `rule` and `label`, are preserved in the mapped answer.
 */
export interface SpanObject {
  readonly start: number;
  readonly end: number;
}

/** A span `unfoldSpans` reads: a report span, an object span, or a coordinate pair. */
export type SpanInput = RedactorSpan | SpanObject | SpanCoordinates;

/** What a scan past a limit does: refuse, or answer fail-closed. */
export type LimitExceededAction = "throw" | "redact";

/**
 * What a compiled key matcher answers for a key past its input cap: refuse, or fail
 * closed. `"match"` fails closed for `isSensitive` only; `matchingKey` still refuses,
 * because a matched key name cannot be fabricated from a key nobody scanned.
 */
export type KeyMatcherLimitExceededAction = "throw" | "match";

/** `scrubSecretsReport`'s answer: the scrubbed text, what fired, and where. */
export interface SecretReport {
  /** The input with every matched secret replaced by its correlation token. */
  readonly text: string;
  /** How many replacements each rule made, keyed by rule name; absent rules made none. */
  readonly redacted: Readonly<Record<string, number>>;
  /** The replaced spans, in the input's UTF-16 coordinates, in input order. */
  readonly spans: readonly RedactorSpan[];
}

/** `scrubPiiReport`'s answer: the scrubbed text, what fired, what was skipped, and where. */
export interface PiiReport {
  /** The input with every matched identifier replaced by its correlation token. */
  readonly text: string;
  /**
   * Replacements by rule and key family; `api_keys` carries the key total, and absent
   * rules and families made none.
   */
  readonly redacted: Readonly<Record<string, number>>;
  /**
   * How many matches each key family the selection left out would have made.
   *
   * Non-empty only when the caller narrowed `families`, and the diagnostic for a
   * selection that is too narrow to redact what the caller expected.
   */
  readonly skipped: Readonly<Record<string, number>>;
  /** The replaced spans, in the input's UTF-16 coordinates, in input order. */
  readonly spans: readonly RedactorSpan[];
}

/** One redaction a compiled redactor made: the rule, its label, and the UTF-16 span. */
export interface CompiledSpan {
  /** The rule that fired, as it was named in the spec. */
  readonly rule: string;
  /** The rule's label: its human-readable name, or its `name` when the spec set none. */
  readonly label: string;
  /** The first UTF-16 code unit of the redacted text. */
  readonly start: number;
  /** One past the last UTF-16 code unit of the redacted text. */
  readonly end: number;
}

/** A compiled redactor's report: the redacted text, what fired, and where. */
export interface RedactorReport {
  /** The input with every match replaced by its rule's replacement. */
  readonly text: string;
  /** How many replacements each rule made, keyed by rule name; absent rules made none. */
  readonly counts: Readonly<Record<string, number>>;
  /** The replaced spans, in the input's UTF-16 coordinates, in input order. */
  readonly spans: readonly CompiledSpan[];
}

/**
 * `foldWithOffsets`'s answer: the folded text and how to map a span back.
 *
 * Pass the whole object to {@link unfoldSpans}; it is the fold/unfold contract the
 * module produced, backed by the module's typed origin maps so mapping costs only the
 * spans passed. A hand-built or copied object is validated against the same contract
 * before it is mapped.
 */
export interface FoldedText {
  /** The folded text. */
  readonly text: string;
  /** The folded text's length in UTF-16 code units. */
  readonly utf16Length: number;
  /**
   * One source UTF-16 offset per folded UTF-16 code unit, or `null` for an identity
   * fold, where the folded coordinates are the source's.
   *
   * Every code unit of a folded scalar carries the start offset of the source scalar it
   * came from, so a fold that re-shaped a scalar (`ﬁ` -> `fi`, astral `𝐀` -> `A`) never
   * maps a span onto a fragment of it. When inspected it is a plain `number[]`.
   */
  readonly origins: readonly number[] | null;
  /**
   * One past the last source UTF-16 code unit each folded code unit covers, or `null`
   * (or absent) when `origins[k] + 1` is already exact for every entry; when present and
   * inspected it is a plain `number[]`.
   *
   * Present when a kept astral source scalar spans two code units, or when a collapsed
   * whitespace run covers several source scalars. Both cases need the end map to unfold
   * onto the whole source range rather than a fragment of it.
   */
  readonly originEnds?: readonly number[] | null;
}
