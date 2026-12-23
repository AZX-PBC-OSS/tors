/**
 * Compiled redaction rule sets and sensitive-key matchers backed by explicit-lifetime
 * WASM handles.
 *
 * ```ts
 * import { CompiledRedactor, CompiledKeyMatcher } from "@azx-pbc/tors";
 * import { Rule } from "@azx-pbc/tors/builders";
 *
 * const redactor = CompiledRedactor.fromRules([
 *   Rule.prefix("sk", ["sk-"], { minTail: 4 }),
 * ]);
 * try {
 *   redactor.scrub("account=sk-abc12345"); // "account=***"
 * } finally {
 *   redactor.free();
 * }
 *
 * const matcher = CompiledKeyMatcher.fromKeys(["token"], { matchMode: "segment" });
 * try {
 *   matcher.isSensitive("http.request.header.token"); // true
 * } finally {
 *   matcher.free();
 * }
 * ```
 *
 * Each handle owns WASM heap memory that JS GC cannot reclaim: release it via `free()`
 * (or `[Symbol.dispose]()` in runtimes that support `using`). Double `free()` is a
 * no-op, and calls on a released handle fail immediately with `handle_disposed`.
 */

import type { KeyCaseFold, KeyMatchName, ReplaceSpec, RuleSpec } from "./builders.js";
import {
  assertBoolean,
  assertKnownOptionKeys,
  assertString,
  assertValidOptionalUtf16,
  assertValidUtf16,
  kindOf,
  optionalOptions,
  rejection,
} from "./errors.js";
import type { FoldMode } from "./functions.js";
import { exceedsScalarCap, loneSurrogateScalarIndices } from "./surrogates.js";
import {
  compiledSpanListOf,
  compiledSpansOf,
  countsOf,
  documentOf,
  jsonText,
  matchedLabelsOf,
  textOf,
} from "./json.js";
import type {
  CompiledSpan,
  KeyMatcherLimitExceededAction,
  LimitExceededAction,
  RedactorReport,
} from "./types.js";
import {
  translated,
  wasmModule,
  type WasmKeyMatcherHandle,
  type WasmRedactorHandle,
} from "./wasm.js";

// The action vocabulary is shared with the scrub functions, so it lives in `types.ts`
// and is re-exported here to keep this module's surface whole.
export type { LimitExceededAction } from "./types.js";

/** Internal lifetime guard for a WASM handle with idempotent disposal. */
class ManagedHandle<H extends { free(): void }> {
  readonly #handle: H;
  readonly #owner: string;
  readonly #disposedDetail: string;
  #closed = false;

  constructor(handle: H, owner: string, disposedDetail: string) {
    this.#handle = handle;
    this.#owner = owner;
    this.#disposedDetail = disposedDetail;
  }

  live(operation: string): H {
    if (this.#closed) {
      throw rejection(
        "handle_disposed",
        `${this.#owner}.${operation} was called after ${this.#disposedDetail}`,
      );
    }
    return this.#handle;
  }

  free(): void {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    translated(() => this.#handle.free());
  }
}

/** What a compiled redactor's spec sets besides its rules. */
export interface RedactorOptions {
  /**
   * The replacement a rule without its own `replace` uses. Absent means `"***"`.
   */
  readonly defaultReplace?: ReplaceSpec;
  /**
   * The digest's domain-separation tag, for `token` replacements. Absent means
   * `tors/compiled_redactor/v1`, the same tag Python's `CompiledRedactor` uses.
   */
  readonly salt?: string | null;
  /**
   * The most redactions one scan may make; a scan that needs more follows
   * `onLimitExceeded` (throwing `span_limit_exceeded` under `"throw"` rather than
   * returning a truncated answer). Absent means unbounded.
   */
  readonly maxSpans?: number;
  /**
   * The most Unicode scalar values one scan may accept, counted as the module counts
   * them: a valid surrogate pair is one scalar, a lone surrogate is one. A scan past it
   * follows `onLimitExceeded`. Absent means unbounded.
   */
  readonly maxInputChars?: number;
  /**
   * How many value-changing rounds one scan may run, `1` to `32`.
   *
   * One round is a single staged pass, the behavior every release before bounded
   * convergence had. Two or more rounds repeat the staged pipeline until a round
   * changes no bytes, so a rule can work on what an earlier stage revealed. A scan
   * still changing after the last round follows `onLimitExceeded`, as does a later
   * round that would expand past the engine's growth ceiling. Absent means `1`; an
   * explicit `null` or a non-finite number is refused rather than read as that default.
   */
  readonly maxRounds?: number;
  /**
   * What a scan past a compiled limit answers. `"throw"` (the default) refuses with a
   * `TorsError`; `"redact"` answers fail-closed — the replacement for `scrub`, `true`
   * for `contains`, and a refusal for every span report and matched-label
   * classification, which can never be fabricated from a text the engine did not scan.
   */
  readonly onLimitExceeded?: LimitExceededAction;
  /**
   * The text a `"redact"` overflow answers with. Absent means `"***"`; because `"***"`
   * is also the default rule replacement, configure a distinct marker (such as
   * `"[too long]"`) if callers need to distinguish overflow from a normal redaction.
   * Setting it under `"throw"` is refused, because that policy has no use for it.
   */
  readonly overflowReplacement?: string | null;
}

/** A folded scan's mode, output cap, and full-stop flag. */
export interface FoldOptions {
  /** A fold mode; absent means `"ascii_printable"`. */
  readonly mode?: FoldMode;
  /** Caps the folded text; a valid cap that folding exceeds is `char_limit_exceeded`. */
  readonly maxChars?: number;
  /**
   * Turns `U+3002` into `.`; absent means the mode's default, and `true` with a table
   * mode is `invalid_argument` rather than a silently ignored argument.
   */
  readonly foldFullstop?: boolean;
}

/** What {@link CompiledRedactor.findSpansFolded} folds and reports. */
export interface FoldedFindSpansOptions extends FoldOptions {
  /**
   * Resolve overlapping candidates per stage across the staged splice (the default;
   * cross-stage spans can still overlap in input coordinates), or set `false` for an
   * input-only, no-splice diagnostic scan reporting raw and folded lane candidates
   * separately (not necessarily a superset of resolved mode).
   */
  readonly resolveOverlaps?: boolean;
}

/** Keep JSON serialization from dropping or misclassifying a non-boolean JS option. */
function keyMatcherFlag(value: unknown, name: string): boolean | undefined {
  if (value === undefined || typeof value === "boolean") {
    return value;
  }
  throw rejection("invalid_spec", `${name} must be a boolean or undefined, not ${kindOf(value)}`);
}

/**
 * Keep JSON serialization from dropping or misclassifying a non-string JS option.
 *
 * `undefined` omits the field so the engine's own default applies. Every other
 * non-string is refused here: `JSON.stringify` omits function- and symbol-valued
 * properties (a silently applied default), writes nothing for `undefined`, and
 * throws on a BigInt, so none of them can be read as the string the caller meant.
 */
function keyMatcherString(value: unknown, name: string): string | undefined {
  if (value === undefined || typeof value === "string") {
    return value;
  }
  throw rejection("invalid_spec", `${name} must be a string or undefined, not ${kindOf(value)}`);
}

/**
 * Keep JSON serialization from dropping or misclassifying a non-number JS option.
 *
 * `undefined` omits the field so the engine's own default applies, and a finite number
 * is written as-is for the engine to accept or refuse in its own unit (an integer in
 * `0..=u32::MAX`). `jsonText` refuses non-finite numbers; every non-number is refused
 * here because `null` would silently mean "unbounded".
 */
function keyMatcherNumber(value: unknown, name: string): number | undefined {
  if (value === undefined || typeof value === "number") {
    return value;
  }
  throw rejection("invalid_spec", `${name} must be a number or undefined, not ${kindOf(value)}`);
}

/** How a compiled key matcher folds case. */
export type { KeyCaseFold } from "./builders.js";

/** What a compiled key matcher's spec sets besides its keys. */
export interface KeyMatcherOptions {
  /**
   * How a key relates to a configured entry: the whole key, one separator-delimited
   * segment of it, or any substring. Absent means `"segment"`.
   */
  readonly matchMode?: KeyMatchName;
  /** The characters that separate one key segment from the next. Absent means `"._-"`. */
  readonly separators?: string;
  /** Keys matched exactly, whatever `matchMode` says. */
  readonly exactKeys?: readonly string[];
  /** Whether case is ignored. Absent means `true`. */
  readonly caseInsensitive?: boolean;
  /**
   * Which case-folding alphabet `caseInsensitive` uses. `"ascii"` folds `A-Z` only;
   * `"unicode"` folds by Unicode 17.0.0 simple case folding (`ſ`/`s`, `K`/`k`,
   * `İ`/`i`, `ı`/`i`, and every Cyrillic, Greek, and Latin Extended pair), never full
   * folding (`ß` does not match `ss`, `ﬁ` does not match `fi`). Absent means `"ascii"`;
   * `"unicode"` with `caseInsensitive: false` is `invalid_spec`.
   */
  readonly caseFold?: KeyCaseFold;
  /**
   * Whether an ASCII camelCase boundary splits a key into segments, so `"api"` matches
   * the middle of `userApiKey`. Boundaries are read from the key as written, before
   * case folding. Absent means `false`; `"segment"` mode only, and it is what lets a
   * segment matcher compile with `separators: ""`.
   */
  readonly splitCamelCase?: boolean;
  /**
   * Whether every `separators` byte matches as the same separator: in `"segment"`
   * mode `"api_key"` matches `x-api-key` and `x.api.key`, while in `"exact"` mode
   * the whole key must still equal a registration (`api-key` and `api.key` match,
   * `x-api-key` does not). A positional 1-to-1 fold, never a collapse: `apikey`
   * and `api__key` still miss. Absent means `false`; `"exact"` and `"segment"`
   * mode, with non-empty `separators`.
   */
  readonly separatorEquivalence?: boolean;
  /**
   * The most Unicode scalar values one query may hold, counted as the module counts
   * them: a valid surrogate pair is one scalar, a lone surrogate is one. A query past
   * it follows `onLimitExceeded`. Absent means unbounded.
   */
  readonly maxInputChars?: number;
  /**
   * What a query past the compiled input cap answers. `"throw"` (the default) refuses
   * with `input_limit_exceeded`; `"match"` fails closed for `isSensitive` (returns
   * `true` without scanning the key) while `matchingKey` still throws, because a
   * matched key name cannot be fabricated from a key nobody scanned.
   */
  readonly onLimitExceeded?: KeyMatcherLimitExceededAction;
}

/** Closed set of option keys accepted by {@link CompiledRedactor.fromRules}. */
const REDACTOR_OPTION_KEYS: Readonly<Record<keyof RedactorOptions, true>> = {
  defaultReplace: true,
  salt: true,
  maxSpans: true,
  maxInputChars: true,
  maxRounds: true,
  onLimitExceeded: true,
  overflowReplacement: true,
};

/** Closed set of option keys accepted by {@link CompiledKeyMatcher.fromKeys}. */
const KEY_MATCHER_OPTION_KEYS: Readonly<Record<keyof KeyMatcherOptions, true>> = {
  matchMode: true,
  separators: true,
  exactKeys: true,
  caseInsensitive: true,
  caseFold: true,
  splitCamelCase: true,
  separatorEquivalence: true,
  maxInputChars: true,
  onLimitExceeded: true,
};

/** Closed set of option keys accepted by {@link CompiledRedactor.matchedLabelsFolded}. */
const FOLD_OPTION_KEYS: Readonly<Record<keyof FoldOptions, true>> = {
  mode: true,
  maxChars: true,
  foldFullstop: true,
};

/** Closed set of option keys accepted by {@link CompiledRedactor.findSpansFolded}. */
const FOLDED_FIND_SPANS_OPTION_KEYS: Readonly<Record<keyof FoldedFindSpansOptions, true>> = {
  ...FOLD_OPTION_KEYS,
  resolveOverlaps: true,
};

/**
 * The spec spelling of `maxRounds`, or `undefined` when the caller omitted it.
 *
 * `maxRounds` is the one redactor limit whose absence is a real budget rather than
 * "unbounded", and the one option whose `null` is refused instead of read as "absent":
 * every other limit already answers a runtime `null` with "no limit", which is the
 * answer its absence gives, while reading `null` here would turn a failed config
 * lookup into a one-round policy. `undefined` omits the field and takes the module's
 * default of one round; a `null` or a non-finite number (which `JSON.stringify` writes
 * as `null`) is refused instead. Every other out-of-range number is left for the engine
 * to judge in its own unit, an integer in `1..=32`.
 */
function maxRoundsOf(value: unknown): number | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "number") {
    throw rejection("invalid_spec", `maxRounds must be a number, not ${kindOf(value)}`);
  }
  if (!Number.isFinite(value)) {
    throw rejection("invalid_spec", "maxRounds must be a finite number");
  }
  return value;
}

/** A compiled redaction rule set, parsed once from the portable JSON spec. */
export class CompiledRedactor implements Disposable {
  readonly #managed: ManagedHandle<WasmRedactorHandle>;
  readonly #maxInputChars: number | undefined;
  readonly #overflowReplacement: string | undefined;

  private constructor(handle: WasmRedactorHandle) {
    let maxInputChars: number | undefined;
    let overflowReplacement: string | undefined;
    try {
      [maxInputChars, overflowReplacement] = translated(() => [
        handle.max_input_chars(),
        handle.overflow_replacement(),
      ] as const);
    } catch (err) {
      // The handle is already owned here, so a metadata read that fails must
      // release it: a construction failure never leaks WASM memory.
      try {
        handle.free();
      } catch {
        // Best effort only: the failure that aborted the construction is the
        // one the caller needs to see, not a disposal failure stacked on it.
      }
      throw err;
    }
    this.#maxInputChars = maxInputChars;
    this.#overflowReplacement = overflowReplacement;
    this.#managed = new ManagedHandle(
      handle,
      "CompiledRedactor",
      "the compiled redactor was disposed: a released handle holds no compiled rules, so compile a new one",
    );
  }

  /**
   * Compile `rules` — built with `Rule` or written as the portable mapping — into a
   * redactor.
   *
   * The engine validates the spec here: an unknown field, a value it cannot accept,
   * or a mistyped enum is a `TorsError` before any text is scanned.
   */
  static fromRules(
    rules: readonly RuleSpec[],
    options?: RedactorOptions | null,
  ): CompiledRedactor {
    const resolved = optionalOptions(options);
    assertKnownOptionKeys(resolved, REDACTOR_OPTION_KEYS, "CompiledRedactor.fromRules", "invalid_spec");
    assertValidOptionalUtf16(resolved.salt ?? undefined, "salt");
    assertValidOptionalUtf16(resolved.onLimitExceeded, "onLimitExceeded");
    assertValidOptionalUtf16(resolved.overflowReplacement ?? undefined, "overflowReplacement");
    for (const [field, value] of [
      ["maxInputChars", resolved.maxInputChars],
      ["maxSpans", resolved.maxSpans],
    ] as const) {
      if (value !== undefined && value !== null && typeof value !== "number") {
        // Validate before serialization: JSON has no spelling for some JavaScript
        // values, and an omitted limit would silently become an unbounded scan.
        throw rejection("invalid_spec", `${field} must be a number`);
      }
    }
    const spec = jsonText(
      {
        rules,
        default_replace: resolved.defaultReplace ?? null,
        salt: resolved.salt ?? null,
        max_spans: resolved.maxSpans ?? null,
        max_input_chars: resolved.maxInputChars ?? null,
        max_rounds: maxRoundsOf(resolved.maxRounds),
        on_limit_exceeded: resolved.onLimitExceeded ?? null,
        overflow_replacement: resolved.overflowReplacement ?? null,
      },
      "the redactor spec",
      "invalid_spec",
    );
    return CompiledRedactor.fromJson(spec);
  }

  /**
   * Compile a portable spec document — the JSON a Python service stores or emits —
   * into a redactor.
   */
  static fromJson(specJson: string): CompiledRedactor {
    assertValidUtf16(specJson, "specJson");
    return new CompiledRedactor(
      translated(() => wasmModule().WasmRedactor.from_json(specJson)),
    );
  }

  /** Replace every match with its rule's replacement, and return the new text. */
  scrub(text: string): string {
    const handle = this.#managed.live("scrub");
    assertString(text, "text");
    const max = this.#overInputCap(text);
    if (max !== undefined) {
      return this.#overflowText(max);
    }
    return translated(() => handle.scrub(text));
  }

  /** {@link scrub}, plus what fired and the UTF-16 spans it replaced. */
  scrubReport(text: string): RedactorReport {
    const handle = this.#managed.live("scrubReport");
    assertString(text, "text");
    const max = this.#overInputCap(text);
    if (max !== undefined) {
      this.#refuseInputLimit(max);
    }
    const operation = "CompiledRedactor.scrubReport";
    const report = documentOf(translated(() => handle.scrub_report_json(text)), operation);
    return {
      text: textOf(report, "text", operation),
      counts: countsOf(report, "counts", operation),
      spans: compiledSpansOf(report, "spans", operation),
    };
  }

  /**
   * The spans the rules would redact, in UTF-16 coordinates.
   *
   * With `resolveOverlaps` (the default) each stage's resolved spans are replayed.
   * Overlapping candidates merge into one fail-closed union except same-value
   * `context` alternatives (`redactTarget: "value"` with non-empty values sharing
   * a value start), or exact-value capture-targeting `kv` alternatives sharing
   * the same non-empty capture and closing boundary, where the ranked winner
   * emits its own geometry. Any incompatible candidate joining the cluster
   * reverts it to the whole union. A frame-preserving winner also falls back to
   * the whole union when the union expands past it or a non-empty losing
   * candidate's redaction window lies outside its capture, except an exact
   * same-span full-match override against a non-empty capture. A nested
   * log-builtin candidate that starts at its anchor frame's value boundary is
   * dropped when an outranking surviving log-builtin candidate fully covers
   * that anchor frame and either covers the nested candidate whole or ends at a
   * `&` query separator before its fail-closed tail, matching the canonical
   * ordered chain erasing the nested anchor. Without overlap resolution every
   * rule's surviving candidates are reported separately, which is the
   * diagnostic for seeing what overlapped.
   */
  findSpans(text: string, resolveOverlaps = true): readonly CompiledSpan[] {
    const handle = this.#managed.live("findSpans");
    assertString(text, "text");
    assertBoolean(resolveOverlaps, "resolveOverlaps");
    const max = this.#overInputCap(text);
    if (max !== undefined) {
      this.#refuseInputLimit(max);
    }
    return compiledSpanListOf(
      translated(() => handle.find_spans_json(text, resolveOverlaps)),
      "CompiledRedactor.findSpans",
    );
  }

  /** Does at least one rule fire on the text? */
  contains(text: string): boolean {
    const handle = this.#managed.live("contains");
    assertString(text, "text");
    const max = this.#overInputCap(text);
    if (max !== undefined) {
      return this.#overflowContains(max);
    }
    return translated(() => handle.contains(text));
  }

  /**
   * The labels of the rules that fire on the text, sorted and deduplicated.
   *
   * A label is the rule's `label`, or its `name` when the spec set none, so this is
   * the classification of what the text holds rather than a rule list: two rules can
   * share one label. When the compared calls complete within their configured budgets,
   * it is non-empty exactly when {@link contains} is `true`, and equal to the labels
   * {@link findSpans} reports without overlap resolution.
   *
   * A classification can never be fabricated from a text the engine did not scan, so
   * every limit overflow throws, whatever the compiled `onLimitExceeded` policy (even
   * where {@link contains} returns `true` under `"redact"`). Classification does not
   * consult `maxSpans`.
   */
  matchedLabels(text: string): string[] {
    const handle = this.#managed.live("matchedLabels");
    assertString(text, "text");
    const max = this.#overInputCap(text);
    if (max !== undefined) {
      this.#refuseInputLimit(max);
    }
    return matchedLabelsOf(
      translated(() => handle.matched_labels_json(text)),
      "CompiledRedactor.matchedLabels",
    );
  }

  /**
   * {@link matchedLabels} extended by the fold: the labels of the rules that fire over
   * the raw text or the folded text, sorted and deduplicated.
   *
   * `options` means what {@link scrubFolded} means by its arguments. When the compared
   * calls complete within their configured budgets, the answer is non-empty exactly
   * when {@link containsFolded} is `true`, and equal to the labels
   * {@link findSpansFolded} reports with `resolveOverlaps: false`. As with every other
   * report, the compiled `onLimitExceeded` policy does not apply: a fold or input
   * limit overflow throws even where {@link containsFolded} returns `true` under
   * `"redact"`, and `maxSpans` is not consulted.
   */
  matchedLabelsFolded(text: string, options?: FoldOptions | null): string[] {
    const handle = this.#managed.live("matchedLabelsFolded");
    assertString(text, "text");
    const resolved = optionalOptions(options, "options");
    assertKnownOptionKeys(
      resolved,
      FOLD_OPTION_KEYS,
      "CompiledRedactor.matchedLabelsFolded",
      "invalid_argument",
    );
    assertValidOptionalUtf16(resolved.mode, "mode");
    const max = this.#overInputCap(text);
    if (max !== undefined) {
      this.#validateFoldOptions(resolved.mode, resolved.maxChars, resolved.foldFullstop);
      this.#refuseInputLimit(max);
    }
    const mask = loneSurrogateScalarIndices(text);
    return matchedLabelsOf(
      translated(() =>
        handle.matched_labels_folded(
          text,
          resolved.mode ?? null,
          resolved.maxChars ?? null,
          resolved.foldFullstop,
          mask,
        ),
      ),
      "CompiledRedactor.matchedLabelsFolded",
    );
  }

  /**
   * Fold the text, detect over the folded AND the raw text, and splice the ORIGINAL
   * text, so the fold can only reveal a match, never rewrite unrelated bytes or hide
   * one: anything {@link contains} flags this flags too.
   *
   * Monotonicity over {@link scrub} holds across every stage and round, not only within
   * one stage: when an earlier folded edit consumes a later rule's anchor, boundary, or
   * replacement-created trigger (including a control-dropped separator), the raw lane's
   * obligation is projected fail closed over the surviving window and the overlap
   * collapses to the replacement. The collapsed output keeps only frames an earlier
   * stage left verbatim, so it can be more compact than {@link scrub}'s staged output.
   * Because `"ascii_printable"` (the default) and the renderless modes delete `\t`,
   * `\n`, and `\r`, prefer `"nfkc_default_ignorable"` when multiline boundaries must
   * stay intact.
   *
   * `mode` is a fold mode; absent means `"ascii_printable"`. `maxChars` caps the folded
   * text: a limit that is negative, fractional, non-finite or above `u32::MAX` is
   * `invalid_argument`, while a valid cap that folding exceeds follows the compiled
   * `onLimitExceeded` policy — `char_limit_exceeded` under `"throw"`, the
   * `overflowReplacement` under `"redact"` (fail-closed: never the unscanned text).
   * `foldFullstop` turns `U+3002` into `.`; absent means the mode's default, and `true`
   * with a table mode is `invalid_argument` rather than a silently ignored argument.
   *
   * A lone surrogate is non-printable here exactly as it is in `foldWithOffsets`:
   * `renderless`, `nfkc_renderless`, and `ascii_printable` drop it, so a secret it was
   * splitting becomes visible to the rules.
   */
  scrubFolded(text: string, mode?: FoldMode, maxChars?: number, foldFullstop?: boolean): string {
    const handle = this.#managed.live("scrubFolded");
    assertString(text, "text");
    assertValidOptionalUtf16(mode, "mode");
    const max = this.#overInputCap(text);
    if (max !== undefined) {
      this.#validateFoldOptions(mode, maxChars, foldFullstop);
      return this.#overflowText(max);
    }
    const mask = loneSurrogateScalarIndices(text);
    return translated(() =>
      handle.scrub_folded(text, mode ?? null, maxChars ?? null, foldFullstop, mask),
    );
  }

  /**
   * Does at least one rule fire over the folded text or the raw text?
   *
   * {@link scrubFolded}'s detection without the splice, taking `mode`, `maxChars` and
   * `foldFullstop` exactly as it does: a rule that fires answers `true` even when its
   * replacement reproduces the match. A validator reads the capture its lane scanned,
   * so a folded candidate whose rejoined capture passes its validator fires here
   * exactly as it splices there, while an allowlist still reads the original span.
   * `maxChars` is handled the same way — a limit that is negative,
   * fractional, non-finite or above `u32::MAX` is `invalid_argument`, while a valid cap
   * folding exceeds is `char_limit_exceeded` under `"throw"` and `true` under `"redact"`
   * (fail-closed: an unscanned text never answers `false`).
   */
  containsFolded(
    text: string,
    mode?: FoldMode,
    maxChars?: number,
    foldFullstop?: boolean,
  ): boolean {
    const handle = this.#managed.live("containsFolded");
    assertString(text, "text");
    assertValidOptionalUtf16(mode, "mode");
    const max = this.#overInputCap(text);
    if (max !== undefined) {
      this.#validateFoldOptions(mode, maxChars, foldFullstop);
      return this.#overflowContains(max);
    }
    const mask = loneSurrogateScalarIndices(text);
    return translated(() =>
      handle.contains_folded(text, mode ?? null, maxChars ?? null, foldFullstop, mask),
    );
  }

  /**
   * The spans a folded {@link scrubFolded} scan redacts, in UTF-16 coordinates.
   *
   * `options.mode` is a fold mode (absent means `"ascii_printable"`, which drops `\t`,
   * `\n`, and `\r`; prefer `"nfkc_default_ignorable"` when multiline boundaries must
   * stay intact). With the default `options.resolveOverlaps = true`, overlap resolution
   * is per stage across the staged splice, so cross-stage spans can overlap in input
   * coordinates, and the report includes fail-closed obligations projected from an
   * earlier stage's raw lane when its anchor was consumed; `false` runs an input-only,
   * no-splice diagnostic scan over the raw and folded lanes separately and does not add
   * those projected obligations (not necessarily a superset of resolved mode).
   * Deletion gaps immediately before or after a match widen the reported span through
   * the gap, and a lone surrogate is non-printable exactly as it is in
   * {@link scrubFolded}. A nested log-builtin candidate that starts at its
   * anchor frame's value boundary is dropped when an outranking surviving
   * log-builtin candidate fully covers that anchor frame and either covers the
   * nested candidate whole or ends at a `&` query separator before its
   * fail-closed tail, matching the canonical ordered chain erasing the nested
   * anchor.
   *
   * The compiled `onLimitExceeded` policy does not apply: a span report can never be
   * fabricated from a text the engine did not scan, so every limit overflow throws.
   */
  findSpansFolded(
    text: string,
    options?: FoldedFindSpansOptions | null,
  ): readonly CompiledSpan[] {
    const handle = this.#managed.live("findSpansFolded");
    assertString(text, "text");
    const resolved = optionalOptions(options, "options");
    assertKnownOptionKeys(
      resolved,
      FOLDED_FIND_SPANS_OPTION_KEYS,
      "CompiledRedactor.findSpansFolded",
      "invalid_argument",
    );
    assertValidOptionalUtf16(resolved.mode, "mode");
    const resolveOverlaps =
      resolved.resolveOverlaps === undefined ? true : resolved.resolveOverlaps;
    assertBoolean(resolveOverlaps, "resolveOverlaps");
    const max = this.#overInputCap(text);
    if (max !== undefined) {
      this.#validateFoldOptions(resolved.mode, resolved.maxChars, resolved.foldFullstop);
      this.#refuseInputLimit(max);
    }
    const mask = loneSurrogateScalarIndices(text);
    return compiledSpanListOf(
      translated(() =>
        handle.find_spans_folded(
          text,
          resolved.mode ?? null,
          resolved.maxChars ?? null,
          resolved.foldFullstop,
          resolveOverlaps,
          mask,
        ),
      ),
      "CompiledRedactor.findSpansFolded",
    );
  }

  /**
   * The compiled input cap when `text` holds more Unicode scalars than it allows.
   *
   * The count is measured on the caller's own string, before it is copied into the
   * module's linear memory; `undefined` means the scan may proceed.
   */
  #overInputCap(text: string): number | undefined {
    const max = this.#maxInputChars;
    return max !== undefined && exceedsScalarCap(text, max) ? max : undefined;
  }

  /** The refusal a scan past the compiled input cap raises under `"throw"`. */
  #refuseInputLimit(max: number): never {
    throw rejection(
      "input_limit_exceeded",
      `text is longer than the compiled maxInputChars (${max})`,
    );
  }

  /** The answer a scrubbed scan gives an input past `maxInputChars`. */
  #overflowText(max: number): string {
    return this.#overflowReplacement ?? this.#refuseInputLimit(max);
  }

  /** The answer the fire predicate gives an input past `maxInputChars`. */
  #overflowContains(max: number): boolean {
    if (this.#overflowReplacement !== undefined) {
      return true;
    }
    return this.#refuseInputLimit(max);
  }

  /**
   * Report an incoherent fold option before an input that was refused for its length.
   *
   * The scan would have rejected the option first, so the pre-WASM guard owes the
   * caller that answer instead of hiding it behind the limit.
   */
  #validateFoldOptions(
    mode: FoldMode | undefined,
    maxChars: number | undefined,
    foldFullstop: boolean | undefined,
  ): void {
    translated(() => {
      wasmModule().validate_fold_options(mode ?? null, maxChars ?? null, foldFullstop);
    });
  }

  /**
   * Release the compiled handle. Idempotent: a second call does nothing.
   *
   * A `using` block calls this through `[Symbol.dispose]()`; a caller managing the
   * lifetime by hand calls it in a `finally`.
   */
  free(): void {
    this.#managed.free();
  }

  /** Release the handle when the enclosing `using` block exits. */
  [Symbol.dispose](): void {
    this.free();
  }
}

/** A compiled sensitive-key matcher, parsed once from the portable JSON spec. */
export class CompiledKeyMatcher implements Disposable {
  readonly #managed: ManagedHandle<WasmKeyMatcherHandle>;
  readonly #maxInputChars: number | undefined;
  readonly #limitPolicy: KeyMatcherLimitExceededAction;

  private constructor(handle: WasmKeyMatcherHandle) {
    let maxInputChars: number | undefined;
    let limitPolicy: KeyMatcherLimitExceededAction;
    try {
      [maxInputChars, limitPolicy] = translated(() =>
        [handle.max_input_chars(), handle.on_limit_exceeded()] as const,
      );
      if (
        maxInputChars !== undefined &&
        (!Number.isSafeInteger(maxInputChars) ||
          maxInputChars < 0 ||
          maxInputChars > 0xffff_ffff)
      ) {
        throw rejection(
          "wasm_error",
          "the WASM module returned invalid max_input_chars metadata for CompiledKeyMatcher",
        );
      }
      if (limitPolicy !== "throw" && limitPolicy !== "match") {
        throw rejection(
          "wasm_error",
          "the WASM module returned invalid on_limit_exceeded metadata for CompiledKeyMatcher",
        );
      }
    } catch (err) {
      // The handle is already owned here, so a metadata read that fails must
      // release it: a construction failure never leaks WASM memory.
      try {
        handle.free();
      } catch {
        // Best effort only: the failure that aborted the construction is the
        // one the caller needs to see, not a disposal failure stacked on it.
      }
      throw err;
    }
    this.#maxInputChars = maxInputChars;
    this.#limitPolicy = limitPolicy;
    this.#managed = new ManagedHandle(
      handle,
      "CompiledKeyMatcher",
      "the compiled matcher was disposed: a released handle holds no compiled keys, so compile a new one",
    );
  }

  /** Compile `keys` into a key matcher. */
  static fromKeys(
    keys: readonly string[],
    options?: KeyMatcherOptions | null,
  ): CompiledKeyMatcher {
    const resolved = optionalOptions(options);
    assertKnownOptionKeys(resolved, KEY_MATCHER_OPTION_KEYS, "CompiledKeyMatcher.fromKeys", "invalid_spec");
    const caseInsensitive = keyMatcherFlag(resolved.caseInsensitive, "caseInsensitive");
    const caseFold = keyMatcherString(resolved.caseFold, "caseFold");
    const splitCamelCase = keyMatcherFlag(resolved.splitCamelCase, "splitCamelCase");
    const separatorEquivalence = keyMatcherFlag(
      resolved.separatorEquivalence,
      "separatorEquivalence",
    );
    const onLimitExceeded = keyMatcherString(resolved.onLimitExceeded, "onLimitExceeded");
    assertValidOptionalUtf16(onLimitExceeded, "onLimitExceeded");
    const spec = jsonText(
      {
        keys,
        // Every optional field is omitted when unset so the engine's own default
        // applies; uniform omission is the one spelling that is right for every
        // optional field.
        exact_keys: resolved.exactKeys,
        match_mode: keyMatcherString(resolved.matchMode, "matchMode"),
        separators: keyMatcherString(resolved.separators, "separators"),
        case_insensitive: caseInsensitive,
        case_fold: caseFold,
        split_camel_case: splitCamelCase,
        separator_equivalence: separatorEquivalence,
        max_input_chars: keyMatcherNumber(resolved.maxInputChars, "maxInputChars"),
        on_limit_exceeded: onLimitExceeded,
      },
      "the key matcher spec",
      "invalid_spec",
    );
    return CompiledKeyMatcher.fromJson(spec);
  }

  /** Compile a portable key matcher spec document. */
  static fromJson(specJson: string): CompiledKeyMatcher {
    assertValidUtf16(specJson, "specJson");
    return new CompiledKeyMatcher(
      translated(() => wasmModule().WasmKeyMatcher.from_json(specJson)),
    );
  }

  /**
   * Does the key path name a sensitive key?
   *
   * Past the compiled `maxInputChars`, `onLimitExceeded: "throw"` throws
   * `input_limit_exceeded` and `"match"` returns `true` without scanning the key.
   */
  isSensitive(key: string): boolean {
    const handle = this.#managed.live("isSensitive");
    assertString(key, "key");
    const max = this.#overInputCap(key);
    if (max !== undefined) {
      if (this.#limitPolicy === "match") {
        return true;
      }
      this.#refuseInputLimit(max);
    }
    return translated(() => handle.is_sensitive(key));
  }

  /**
   * The configured entry the key path matched, in its registration spelling, or
   * `undefined` when the key is not sensitive.
   *
   * Past the compiled `maxInputChars` this always throws, whatever
   * `onLimitExceeded`: a matched key name can never be fabricated from a key that
   * was not scanned.
   */
  matchingKey(key: string): string | undefined {
    const handle = this.#managed.live("matchingKey");
    assertString(key, "key");
    const max = this.#overInputCap(key);
    if (max !== undefined) {
      this.#refuseInputLimit(max);
    }
    return translated(() => handle.matching_key(key));
  }

  /**
   * The compiled input cap when `key` holds more Unicode scalars than it allows.
   *
   * Measured on the caller's own string, before it is copied into the module's
   * linear memory; `undefined` means the query may proceed.
   */
  #overInputCap(key: string): number | undefined {
    const max = this.#maxInputChars;
    return max !== undefined && exceedsScalarCap(key, max) ? max : undefined;
  }

  /** The input-limit refusal for a query past the compiled cap, under either policy. */
  #refuseInputLimit(max: number): never {
    throw rejection(
      "input_limit_exceeded",
      `key is longer than the compiled maxInputChars (${max})`,
    );
  }

  /**
   * Release the compiled handle. Idempotent: a second call does nothing.
   */
  free(): void {
    this.#managed.free();
  }

  /** Release the handle when the enclosing `using` block exits. */
  [Symbol.dispose](): void {
    this.free();
  }
}
