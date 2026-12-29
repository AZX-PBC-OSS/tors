/**
 * Evasion-resistant folding and the span mapping back to the source text.
 *
 * `foldWithOffsets` receives the folded text and its UTF-16 origin maps from the
 * module as typed arrays and backs the returned {@link FoldedText} with them
 * directly. `unfoldSpans` reads those trusted maps in O(spans); a caller-built or
 * copied `FoldedText` is validated first, so tampering still fails closed.
 */

import {
  assertBoolean,
  assertKnownOptionKeys,
  assertObject,
  assertString,
  assertValidOptionalUtf16,
  assertValidUtf16,
  kindOf,
  reason,
  rejection,
  TorsError,
} from "./errors.js";
import { loneSurrogateScalarIndices } from "./surrogates.js";
import type { FoldedText, SpanInput } from "./types.js";
import { translated, wasmModule } from "./wasm.js";

/**
 * A mode `foldWithOffsets` folds under.
 *
 * `nfkc_invisible`, `nfkc_default_ignorable`, and `nfkc_renderless` normalize each scalar
 * to NFKC: `nfkc_invisible` drops the `minimal` set, `nfkc_default_ignorable` drops the
 * Unicode `Default_Ignorable_Code_Point` ranges while preserving ASCII whitespace and
 * controls, and `nfkc_renderless` drops everything that renders nothing plus literal
 * `U+FFFD` and folds the Turkish dotted/dotless I to `i`. The four table modes only delete
 * scalars.
 */
export type FoldMode =
  | "nfkc_invisible"
  | "nfkc_default_ignorable"
  | "nfkc_renderless"
  | "ascii_printable"
  | "default_ignorable"
  | "minimal"
  | "renderless";

/**
 * The modes {@link foldWithOffsets} accepts: {@link FoldMode} plus `compact_alnum`.
 *
 * `compact_alnum` is a separate non-normalizing search mode that keeps only Unicode
 * letters and decimal digits, dropping punctuation, whitespace, marks, and other numbers.
 * It performs no NFKC normalization (fullwidth `ＡＢＣ` stays fullwidth and `Nl` Roman
 * numerals like `Ⅰ` are dropped rather than normalized). Because deleting punctuation has
 * no meaning for the redactor's folded lanes, it is not part of {@link FoldMode}. Every
 * `FoldMode` value is a valid `FoldWithOffsetsMode`.
 */
export type FoldWithOffsetsMode = FoldMode | "compact_alnum";

/**
 * The options form of {@link foldWithOffsets}.
 *
 * `maxChars` and `foldFullstop` mean what they mean in the positional form. On the seven
 * base {@link FoldMode}s, the three optional stage flags run after the mode's own
 * filtering and (for the NFKC modes) normalization, in this fixed order:
 * `foldTypographic` maps the 15 unambiguous typographic dashes and quotes to ASCII;
 * `casefold` applies Unicode default full case folding (`ß` to `ss`, `İ` to `i` plus a
 * combining dot); and `collapseWhitespace` collapses each maximal run of whitespace to
 * one ASCII space without trimming leading or trailing whitespace.
 *
 * `compact_alnum` is a separate non-normalizing search mode rather than a composable
 * stage: it performs no NFKC normalization (fullwidth `ＡＢＣ` stays fullwidth and Roman
 * numerals like `Ⅰ` are dropped), allows `casefold` (running its letter/digit filter
 * after `casefold` so `İ`'s combining dot is dropped), and refuses `foldFullstop`,
 * `foldTypographic`, and `collapseWhitespace`. An option the mode cannot carry is
 * `invalid_argument`.
 */
export interface FoldWithOffsetsOptions {
  readonly mode?: FoldWithOffsetsMode;
  readonly maxChars?: number;
  readonly foldFullstop?: boolean;
  readonly casefold?: boolean;
  readonly collapseWhitespace?: boolean;
  readonly foldTypographic?: boolean;
}

/** Closed set of option keys accepted by the {@link FoldWithOffsetsOptions} overload. */
const FOLD_WITH_OFFSETS_OPTION_KEYS: Readonly<Record<keyof FoldWithOffsetsOptions, true>> = {
  mode: true,
  maxChars: true,
  foldFullstop: true,
  casefold: true,
  collapseWhitespace: true,
  foldTypographic: true,
};

/** The largest UTF-16 offset the module's `u32` origin grid can carry. */
const MAX_WIRE_OFFSET = 0xffffffff;

/** The origin maps behind one module-produced `FoldedText`, in either form. */
interface TrustedMap {
  readonly typed: Uint32Array | null;
  getter: (() => readonly number[] | null) | undefined;
  materialized: readonly number[] | null | undefined;
}

/** One module-produced `FoldedText` and the lazy public arrays it installs. */
interface TrustedFold {
  readonly text: string;
  readonly utf16Length: number;
  readonly origins: TrustedMap;
  readonly originEnds: TrustedMap;
}

/** The trusted mapping state for every `foldWithOffsets` result this module built. */
const TRUSTED_FOLDS = new WeakMap<FoldedText, TrustedFold>();

/** The folded text and the origin maps `unfoldSpans` indexes. */
interface FoldMaps {
  readonly text: string;
  readonly utf16Length: number;
  readonly origins: ArrayLike<number> | null;
  readonly originEnds: ArrayLike<number> | null;
}

/** The raw fields of a caller-built `FoldedText`, read once before validation. */
interface FoldSnapshot {
  readonly utf16Length: unknown;
  readonly origins: unknown;
  readonly originEnds: unknown;
}

/**
 * Install an enumerable lazy getter that materializes one typed map as a plain
 * `number[]` on first inspection and caches the same array as a data property.
 */
function installMapProperty(
  target: FoldedText,
  key: "origins" | "originEnds",
  map: TrustedMap,
): void {
  const getter = (): readonly number[] | null => {
    const value =
      map.materialized !== undefined
        ? map.materialized
        : map.typed === null
          ? null
          : Object.freeze(Array.from(map.typed));
    map.materialized = value;
    // Sealing or freezing the result must not make its first map read throw.
    // When the accessor can no longer be replaced, the trusted record still
    // caches the array and this getter keeps returning it.
    if (Object.getOwnPropertyDescriptor(target, key)?.configurable === true) {
      Object.defineProperty(target, key, {
        value,
        enumerable: true,
        configurable: true,
        writable: false,
      });
    }
    return value;
  };
  map.getter = getter;
  Object.defineProperty(target, key, {
    get: getter,
    enumerable: true,
    configurable: true,
  });
}

/** Whether `target` still carries the lazy map property `map` installed. */
function mapPropertyIntact(target: FoldedText, key: "origins" | "originEnds", map: TrustedMap): boolean {
  const descriptor = Object.getOwnPropertyDescriptor(target, key);
  if (descriptor === undefined) {
    return false;
  }
  if (descriptor.get !== undefined) {
    return descriptor.get === map.getter;
  }
  return map.materialized !== undefined && descriptor.value === map.materialized;
}

/**
 * The trusted record for `folded`, or `undefined` when it was copied, built by a
 * caller, or had any field replaced.
 */
function trustedFoldOf(folded: FoldedText): TrustedFold | undefined {
  const trusted = TRUSTED_FOLDS.get(folded);
  if (trusted === undefined) {
    return undefined;
  }
  const text = folded.text;
  const utf16Length = withJsonErrorBoundary(
    "the folded result",
    () => folded.utf16Length,
  );
  if (text !== trusted.text || utf16Length !== trusted.utf16Length) {
    return undefined;
  }
  if (!mapPropertyIntact(folded, "origins", trusted.origins)) {
    return undefined;
  }
  if (!mapPropertyIntact(folded, "originEnds", trusted.originEnds)) {
    return undefined;
  }
  return trusted;
}

/** Refuse a value that has no JSON spelling with the legacy `invalid_json` cause. */
function refuseUnspellable(
  argument: string,
  message = "Do not know how to serialize a BigInt",
): never {
  const cause = new TypeError(message);
  throw rejection("invalid_json", `${argument} has no JSON spelling: ${reason(cause)}`, cause);
}

/** Read a caller-built folded object's fields once, refusing a BigInt field. */
function snapshotFolded(folded: FoldedText): FoldSnapshot {
  const utf16Length: unknown = folded.utf16Length;
  if (typeof utf16Length === "bigint") {
    refuseUnspellable("the folded result");
  }
  const origins: unknown = folded.origins;
  if (typeof origins === "bigint") {
    refuseUnspellable("the folded result");
  }
  const originEnds: unknown = folded.originEnds;
  if (typeof originEnds === "bigint") {
    refuseUnspellable("the folded result");
  }
  return { utf16Length, origins, originEnds };
}

/** Run a caller-data read with the legacy JSON boundary's error normalization. */
function withJsonErrorBoundary<T>(argument: string, read: () => T): T {
  try {
    return read();
  } catch (cause) {
    if (cause instanceof TorsError) {
      throw cause;
    }
    throw rejection("invalid_json", `${argument} has no JSON spelling: ${reason(cause)}`, cause);
  }
}

/** Snapshot spans with the legacy JSON boundary's error normalization. */
function snapshotSpans(spans: unknown): readonly unknown[] {
  return withJsonErrorBoundary("the spans", () => snapshotSpansUnchecked(spans));
}

/** Snapshot each span once and refuse metadata that has no JSON spelling. */
function snapshotSpansUnchecked(spans: unknown): readonly unknown[] {
  if (typeof spans === "bigint") {
    refuseUnspellable("the spans");
  }
  if (!Array.isArray(spans)) {
    throw rejection("invalid_json", `spans must be an array, not ${kindOf(spans)}`);
  }
  const snapshots: unknown[] = [];
  for (const span of spans) {
    // Reading an accessor twice can validate one coordinate and map another.
    // One shallow snapshot per span gives validation and mapping the same values.
    const snapshot =
      Array.isArray(span)
        ? [...span]
        : typeof span === "object" && span !== null
          ? { ...span }
          : span;
    snapshots.push(snapshot);
  }
  assertJsonSpellings(snapshots, "the spans");
  return snapshots;
}

/** Refuse BigInts and cycles anywhere in caller data the old JSON boundary read. */
function assertJsonSpellings(values: readonly unknown[], argument: string): void {
  const pending = values.map((value) => ({ value, exiting: false }));
  const visiting = new Set<object>();
  const visited = new Set<object>();
  while (pending.length > 0) {
    const next = pending.pop();
    if (next === undefined) {
      break;
    }
    const { value, exiting } = next;
    if (typeof value === "bigint") {
      refuseUnspellable(argument);
    }
    if (typeof value !== "object" || value === null) {
      continue;
    }
    if (exiting) {
      visiting.delete(value);
      visited.add(value);
      continue;
    }
    if (visiting.has(value)) {
      refuseUnspellable(argument, "Converting circular structure to JSON");
    }
    if (visited.has(value)) {
      continue;
    }
    visiting.add(value);
    pending.push({ value, exiting: true });
    if (Array.isArray(value)) {
      for (const item of value) {
        pending.push({ value: item, exiting: false });
      }
    } else {
      for (const item of Object.values(value)) {
        pending.push({ value: item, exiting: false });
      }
    }
  }
}

/** One map entry as a valid non-negative 32-bit offset. */
function mapEntryOf(value: unknown, field: string): number {
  if (typeof value === "object" && value !== null) {
    assertJsonSpellings([value], "the folded result");
  }
  if (typeof value === "bigint") {
    refuseUnspellable("the folded result");
  }
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > MAX_WIRE_OFFSET
  ) {
    throw rejection(
      "invalid_argument",
      `the folded result: ${field} must hold non-negative integers up to ${MAX_WIRE_OFFSET}`,
    );
  }
  // JSON normalized negative zero to positive zero; keep mapped offsets canonical.
  return value === 0 ? 0 : value;
}

/** Validate a caller-built `FoldedText` and return its maps for mapping. */
function validatedFoldMaps(text: string, snapshot: FoldSnapshot): FoldMaps {
  const { utf16Length, origins, originEnds } = snapshot;
  if (typeof utf16Length === "object" && utf16Length !== null) {
    assertJsonSpellings([utf16Length], "the folded result");
  }
  if (
    typeof utf16Length !== "number" ||
    !Number.isSafeInteger(utf16Length) ||
    utf16Length < 0 ||
    utf16Length > MAX_WIRE_OFFSET
  ) {
    throw rejection(
      "invalid_argument",
      "the folded result: utf16Length must be a non-negative integer",
    );
  }
  if (text.length !== utf16Length) {
    throw rejection(
      "invalid_argument",
      `the folded result: utf16Length is ${utf16Length} but text is ${text.length} UTF-16 code units`,
    );
  }
  if (origins === undefined) {
    if (originEnds !== undefined && originEnds !== null) {
      throw rejection("invalid_argument", "the folded result: originEnds needs an origins map");
    }
    throw rejection("invalid_argument", "the folded result: origins must be null or an array");
  }
  if (origins === null) {
    if (originEnds !== undefined && originEnds !== null) {
      throw rejection("invalid_argument", "the folded result: originEnds needs an origins map");
    }
    return { text, utf16Length, origins: null, originEnds: null };
  }
  if (!Array.isArray(origins)) {
    if (typeof origins === "object" && origins !== null) {
      assertJsonSpellings([origins], "the folded result");
    }
    throw rejection("invalid_argument", "the folded result: origins must be null or an array");
  }
  if (origins.length !== utf16Length) {
    throw rejection(
      "invalid_argument",
      `the folded result: origins has ${origins.length} entries for ${utf16Length} UTF-16 code units`,
    );
  }
  const starts: number[] = [];
  let previousStart = -1;
  for (const entry of origins) {
    const value = mapEntryOf(entry, "origins");
    if (value < previousStart) {
      throw rejection("invalid_argument", "the folded result: origins must be non-decreasing");
    }
    previousStart = value;
    starts.push(value);
  }
  if (originEnds === undefined || originEnds === null) {
    return { text, utf16Length, origins: starts, originEnds: null };
  }
  if (!Array.isArray(originEnds)) {
    if (typeof originEnds === "object" && originEnds !== null) {
      assertJsonSpellings([originEnds], "the folded result");
    }
    throw rejection(
      "invalid_argument",
      "the folded result: originEnds must be null or an array",
    );
  }
  if (originEnds.length !== utf16Length) {
    throw rejection(
      "invalid_argument",
      `the folded result: originEnds has ${originEnds.length} entries for ${utf16Length} UTF-16 code units`,
    );
  }
  const ends: number[] = [];
  let previousEnd = -1;
  for (const [index, entry] of originEnds.entries()) {
    const value = mapEntryOf(entry, "originEnds");
    if (value < previousEnd) {
      throw rejection(
        "invalid_argument",
        "the folded result: originEnds must be non-decreasing",
      );
    }
    const start = starts[index];
    if (start === undefined || value <= start) {
      throw rejection(
        "invalid_argument",
        "the folded result: originEnds must end after the matching origins entry",
      );
    }
    previousEnd = value;
    ends.push(value);
  }
  return { text, utf16Length, origins: starts, originEnds: ends };
}

/** Read a span coordinate as a non-negative 32-bit integer. */
function coordinateOf(value: unknown, field: string): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > MAX_WIRE_OFFSET
  ) {
    throw rejection("invalid_argument", `unfoldSpans: ${field} must be a non-negative integer`);
  }
  // JSON normalized negative zero to positive zero; keep mapped offsets canonical.
  return value === 0 ? 0 : value;
}

/** A trailing surrogate code unit. */
function isLowSurrogate(codeUnit: number): boolean {
  return codeUnit >= 0xdc00 && codeUnit <= 0xdfff;
}

/**
 * Map one in-bounds folded span back to source coordinates, widening only the
 * two endpoints of an identity fold when either splits an astral scalar.
 */
function mapCoordinates(folded: FoldMaps, start: number, end: number): [number, number] {
  if (start >= end) {
    throw rejection(
      "invalid_argument",
      `unfoldSpans: a span must be non-empty (start < end), got (${start}, ${end})`,
    );
  }
  if (end > folded.utf16Length) {
    throw rejection(
      "invalid_argument",
      `unfoldSpans: span (${start}, ${end}) is out of bounds for folded text of ${folded.utf16Length} UTF-16 code units`,
    );
  }
  if (folded.origins === null) {
    let mappedStart = start;
    let mappedEnd = end;
    if (isLowSurrogate(folded.text.charCodeAt(mappedStart))) {
      mappedStart -= 1;
    }
    if (isLowSurrogate(folded.text.charCodeAt(mappedEnd))) {
      mappedEnd += 1;
    }
    return [mappedStart, mappedEnd];
  }
  const sourceStart = folded.origins[start];
  const lastIndex = end - 1;
  const sourceLast = folded.origins[lastIndex];
  if (sourceStart === undefined || sourceLast === undefined) {
    throw rejection("invalid_argument", "unfoldSpans: the fold's origin map is missing an entry");
  }
  let sourceEnd: number;
  if (folded.originEnds === null) {
    if (sourceLast >= MAX_WIRE_OFFSET) {
      throw rejection(
        "invalid_argument",
        "unfoldSpans: the fold's origin maps hold an unrepresentable source offset",
      );
    }
    sourceEnd = sourceLast + 1;
  } else {
    const endValue = folded.originEnds[lastIndex];
    if (endValue === undefined) {
      throw rejection(
        "invalid_argument",
        "unfoldSpans: the fold's origin-end map is missing an entry",
      );
    }
    sourceEnd = endValue;
  }
  if (sourceEnd <= sourceStart) {
    throw rejection(
      "invalid_argument",
      "unfoldSpans: the fold's origin maps do not span the requested output",
    );
  }
  return [sourceStart, sourceEnd];
}

/** Map every span, preserving pair/object shape and extra object fields. */
function mapSpans(folded: FoldMaps, spans: readonly unknown[]): SpanInput[] {
  const mapped: SpanInput[] = [];
  for (const span of spans as readonly unknown[]) {
    if (Array.isArray(span)) {
      if (span.length !== 2) {
        throw rejection("invalid_argument", "unfoldSpans: a span array must be exactly [start, end]");
      }
      const start = coordinateOf(span[0], "start");
      const end = coordinateOf(span[1], "end");
      const [mappedStart, mappedEnd] = mapCoordinates(folded, start, end);
      mapped.push([mappedStart, mappedEnd]);
      continue;
    }
    if (typeof span === "object" && span !== null) {
      const source = span as Record<string, unknown>;
      const start = coordinateOf(source["start"], "start");
      const end = coordinateOf(source["end"], "end");
      const [mappedStart, mappedEnd] = mapCoordinates(folded, start, end);
      mapped.push(Object.assign(source, { start: mappedStart, end: mappedEnd }));
      continue;
    }
    throw rejection(
      "invalid_argument",
      `unfoldSpans: each span must be an object or a [start, end] pair, found ${kindOf(span)}`,
    );
  }
  return mapped;
}

/**
 * Fold the text under a mode — absent means `"ascii_printable"` — and report how to
 * map a span back to the source.
 *
 * Folding is what defeats an attacker's evasion via invisible characters: detection
 * runs over the folded text, and {@link unfoldSpans} maps what fired back onto the
 * original. `maxChars` bounds the folded output; a limit that is negative, fractional,
 * non-finite or above `u32::MAX` is `invalid_argument`, while exceeding a *valid* limit
 * is `char_limit_exceeded`. `foldFullstop` turns the ideographic full stop `U+3002` into
 * `.`; absent means `true` for the NFKC modes and `false` for the table modes, and
 * `true` with a table mode is `invalid_argument` rather than a silently ignored argument.
 *
 * Two disjoint forms, never mixed: the positional form takes `(text, mode?, maxChars?,
 * foldFullstop?)`, and the options form takes a {@link FoldWithOffsetsOptions} object as
 * the second argument, whose closed key set adds `casefold`, `collapseWhitespace`, and
 * `foldTypographic`. An unknown key is `invalid_argument` rather than a silently applied
 * default.
 *
 * The origin map keeps exact source UTF-16 offsets even when the text holds a lone
 * surrogate: `renderless`, `nfkc_renderless`, and `ascii_printable` drop it like any other
 * non-printable, while `minimal`, `default_ignorable`, `nfkc_invisible`, and
 * `nfkc_default_ignorable` keep the `U+FFFD` the boundary substituted; either way a fold
 * that reshapes a scalar still unfolds onto that scalar's whole range. A whitespace run
 * collapsed across several source scalars reports its whole range through `originEnds`.
 */
export function foldWithOffsets(
  text: string,
  mode?: FoldWithOffsetsMode,
  maxChars?: number,
  foldFullstop?: boolean,
): FoldedText;
export function foldWithOffsets(text: string, options?: FoldWithOffsetsOptions | null): FoldedText;
export function foldWithOffsets(
  text: string,
  modeOrOptions?: FoldWithOffsetsMode | FoldWithOffsetsOptions | null,
  maxChars?: number,
  foldFullstop?: boolean,
): FoldedText {
  assertString(text, "text");
  const optionsForm = typeof modeOrOptions === "object" && modeOrOptions !== null;
  if (optionsForm && (maxChars !== undefined || foldFullstop !== undefined)) {
    throw rejection(
      "invalid_argument",
      "foldWithOffsets options cannot be combined with positional maxChars or foldFullstop",
    );
  }
  const options = optionsForm
    ? resolveFoldWithOffsetsOptions(modeOrOptions)
    : {
          mode: modeOrOptions ?? undefined,
          maxChars,
          foldFullstop,
          casefold: false,
          collapseWhitespace: false,
          foldTypographic: false,
        };
  assertValidOptionalUtf16(options.mode, "mode");
  const mask = loneSurrogateScalarIndices(text);
  const parts = translated(() => {
    const answer = wasmModule().fold_with_offsets(
      text,
      options.mode ?? null,
      options.maxChars ?? null,
      options.foldFullstop,
      options.casefold,
      options.collapseWhitespace,
      options.foldTypographic,
      mask,
    );
    try {
      return {
        text: answer.take_text(),
        utf16Length: answer.utf16_length(),
        origins: answer.take_origins() ?? null,
        originEnds: answer.take_origin_ends() ?? null,
      };
    } finally {
      answer.free();
    }
  });
  const folded = { text: parts.text, utf16Length: parts.utf16Length } as FoldedText;
  const trusted: TrustedFold = {
    text: parts.text,
    utf16Length: parts.utf16Length,
    origins: { typed: parts.origins, getter: undefined, materialized: undefined },
    originEnds: { typed: parts.originEnds, getter: undefined, materialized: undefined },
  };
  installMapProperty(folded, "origins", trusted.origins);
  installMapProperty(folded, "originEnds", trusted.originEnds);
  TRUSTED_FOLDS.set(folded, trusted);
  return folded;
}

/** The options overload's normalised, validated argument set. */
function resolveFoldWithOffsetsOptions(options: FoldWithOffsetsOptions): {
  mode: FoldWithOffsetsMode | undefined;
  maxChars: number | undefined;
  foldFullstop: boolean | undefined;
  casefold: boolean;
  collapseWhitespace: boolean;
  foldTypographic: boolean;
} {
  assertObject(options, "options");
  assertKnownOptionKeys(options, FOLD_WITH_OFFSETS_OPTION_KEYS, "foldWithOffsets", "invalid_argument");
  if (options.mode !== undefined && typeof options.mode !== "string") {
    throw rejection("invalid_argument", `mode must be a string, not ${kindOf(options.mode)}`);
  }
  for (const [field, value] of [
    ["foldFullstop", options.foldFullstop],
    ["casefold", options.casefold],
    ["collapseWhitespace", options.collapseWhitespace],
    ["foldTypographic", options.foldTypographic],
  ] as const) {
    if (value !== undefined) {
      assertBoolean(value, field);
    }
  }
  return {
    mode: options.mode,
    maxChars: options.maxChars,
    foldFullstop: options.foldFullstop,
    casefold: options.casefold ?? false,
    collapseWhitespace: options.collapseWhitespace ?? false,
    foldTypographic: options.foldTypographic ?? false,
  };
}

/**
 * Map spans found in a {@link foldWithOffsets} result back to the source text.
 *
 * Pass the object `foldWithOffsets` returned, unmodified: it carries the folded
 * length an identity fold has no origin map to derive. Every span must be non-empty
 * and inside the folded text, or the call is `invalid_argument`. A hand-built or
 * copied object is validated against the same contract before it is mapped.
 */
export function unfoldSpans<T extends SpanInput>(
  folded: FoldedText,
  spans: readonly T[],
): T[] {
  assertObject(folded, "folded");
  const trusted = trustedFoldOf(folded);
  let maps: FoldMaps;
  let spanSnapshots: readonly unknown[];
  if (trusted !== undefined) {
    // The module only emits well-formed UTF-16, and `trustedFoldOf` has just
    // confirmed the object still carries its exact text and origin maps.
    spanSnapshots = snapshotSpans(spans);
    maps = {
      text: trusted.text,
      utf16Length: trusted.utf16Length,
      origins: trusted.origins.typed,
      originEnds: trusted.originEnds.typed,
    };
  } else {
    assertValidUtf16(folded.text, "folded.text");
    const snapshot = withJsonErrorBoundary("the folded result", () => snapshotFolded(folded));
    spanSnapshots = snapshotSpans(spans);
    maps = withJsonErrorBoundary("the folded result", () =>
      validatedFoldMaps(folded.text, snapshot),
    );
  }
  // Mapping preserves the input element shape; the validation above restored
  // the concrete span type the runtime widening erased.
  return mapSpans(maps, spanSnapshots) as T[];
}
