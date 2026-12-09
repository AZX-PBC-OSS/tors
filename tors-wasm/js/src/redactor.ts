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

import type { KeyMatchName, ReplaceSpec, RuleSpec } from "./builders.js";
import {
  assertString,
  assertValidOptionalUtf16,
  assertValidUtf16,
  optionalOptions,
  rejection,
} from "./errors.js";
import type { FoldMode } from "./functions.js";
import { loneSurrogateScalarIndices } from "./surrogates.js";
import {
  compiledSpanListOf,
  compiledSpansOf,
  countsOf,
  documentOf,
  jsonText,
  textOf,
} from "./json.js";
import type { CompiledSpan, RedactorReport } from "./types.js";
import {
  translated,
  wasmModule,
  type WasmKeyMatcherHandle,
  type WasmRedactorHandle,
} from "./wasm.js";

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
   * The most redactions one scan may make; a scan that needs more is
   * `span_limit_exceeded` rather than a truncated answer. Absent means unbounded.
   */
  readonly maxSpans?: number;
}

/** Keep JSON serialization from dropping or misclassifying a non-boolean JS option. */
function keyMatcherFlag(value: unknown, name: string): boolean | undefined {
  if (value === undefined || typeof value === "boolean") {
    return value;
  }
  throw rejection("invalid_spec", `${name} must be a boolean or undefined`);
}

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
   * Whether an ASCII camelCase boundary splits a key into segments, so `"api"` matches
   * the middle of `userApiKey`. Boundaries are read from the key as written, before
   * case folding. Absent means `false`; `"segment"` mode only, and it is what lets a
   * segment matcher compile with `separators: ""`.
   */
  readonly splitCamelCase?: boolean;
  /**
   * Whether every `separators` byte matches as the same separator, so `"api_key"`
   * matches `x-api-key` and `x.api.key`. A positional 1-to-1 fold, never a collapse:
   * `apikey` and `api__key` still miss. Absent means `false`; `"segment"` mode only,
   * with non-empty `separators`.
   */
  readonly separatorEquivalence?: boolean;
}

/** A compiled redaction rule set, parsed once from the portable JSON spec. */
export class CompiledRedactor implements Disposable {
  readonly #managed: ManagedHandle<WasmRedactorHandle>;

  private constructor(handle: WasmRedactorHandle) {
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
    assertValidOptionalUtf16(resolved.salt ?? undefined, "salt");
    const spec = jsonText(
      {
        rules,
        default_replace: resolved.defaultReplace ?? null,
        salt: resolved.salt ?? null,
        max_spans: resolved.maxSpans ?? null,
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
    return translated(() => handle.scrub(text));
  }

  /** {@link scrub}, plus what fired and the UTF-16 spans it replaced. */
  scrubReport(text: string): RedactorReport {
    const handle = this.#managed.live("scrubReport");
    assertString(text, "text");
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
   * With `resolveOverlaps` (the default) a partial overlap merges into one fail-closed
   * union, so no fragment of either match is left in clear; without it every rule's
   * surviving candidates are reported separately, which is the diagnostic for seeing
   * what overlapped.
   */
  findSpans(text: string, resolveOverlaps = true): readonly CompiledSpan[] {
    const handle = this.#managed.live("findSpans");
    assertString(text, "text");
    return compiledSpanListOf(
      translated(() => handle.find_spans_json(text, resolveOverlaps)),
      "CompiledRedactor.findSpans",
    );
  }

  /** Does at least one rule fire on the text? */
  contains(text: string): boolean {
    const handle = this.#managed.live("contains");
    assertString(text, "text");
    return translated(() => handle.contains(text));
  }

  /**
   * Fold the text, detect over the folded AND the raw text, and splice the ORIGINAL
   * text, so the fold can only reveal a match, never rewrite unrelated bytes or hide
   * one: anything {@link contains} flags this flags too.
   *
   * `mode` is a fold mode; absent means `"ascii_printable"`. `maxChars` caps the folded
   * text: a valid cap that folding exceeds is `char_limit_exceeded`, while a limit that
   * is negative, fractional, non-finite or above `u32::MAX` is `invalid_argument`.
   * `foldFullstop` turns `U+3002` into `.`; absent means the mode's default, and `true`
   * with a table mode is `invalid_argument` rather than a silently ignored argument.
   *
   * A lone surrogate is non-printable here exactly as it is in `foldWithOffsets`: the
   * `renderless` modes drop it, so a secret it was splitting becomes visible to the rules.
   */
  scrubFolded(text: string, mode?: FoldMode, maxChars?: number, foldFullstop?: boolean): string {
    const handle = this.#managed.live("scrubFolded");
    assertString(text, "text");
    assertValidOptionalUtf16(mode, "mode");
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
   * replacement reproduces the match, while a candidate a validator rejects on the
   * original text does not fire. `maxChars` refuses the same way — a valid cap folding
   * exceeds is `char_limit_exceeded`, a limit that is negative, fractional, non-finite or
   * above `u32::MAX` is `invalid_argument`.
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
    const mask = loneSurrogateScalarIndices(text);
    return translated(() =>
      handle.contains_folded(text, mode ?? null, maxChars ?? null, foldFullstop, mask),
    );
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

  private constructor(handle: WasmKeyMatcherHandle) {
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
    const caseInsensitive = keyMatcherFlag(resolved.caseInsensitive, "caseInsensitive");
    const splitCamelCase = keyMatcherFlag(resolved.splitCamelCase, "splitCamelCase");
    const separatorEquivalence = keyMatcherFlag(
      resolved.separatorEquivalence,
      "separatorEquivalence",
    );
    const spec = jsonText(
      {
        keys,
        // Every optional field is omitted when unset so the engine's own default
        // applies; the engine accepts `null` for `exact_keys` alone, so a uniform
        // omission is the one spelling that is right for all six.
        exact_keys: resolved.exactKeys,
        match_mode: resolved.matchMode,
        separators: resolved.separators,
        case_insensitive: caseInsensitive,
        split_camel_case: splitCamelCase,
        separator_equivalence: separatorEquivalence,
      },
      "the key matcher spec",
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

  /** Does the key path name a sensitive key? */
  isSensitive(key: string): boolean {
    const handle = this.#managed.live("isSensitive");
    assertString(key, "key");
    return translated(() => handle.is_sensitive(key));
  }

  /**
   * The configured entry the key path matched, in its registration spelling, or
   * `undefined` when the key is not sensitive.
   */
  matchingKey(key: string): string | undefined {
    const handle = this.#managed.live("matchingKey");
    assertString(key, "key");
    return translated(() => handle.matching_key(key));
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
