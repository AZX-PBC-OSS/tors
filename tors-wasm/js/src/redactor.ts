/**
 * The compiled redaction rule set and sensitive-key matcher: compile a portable spec
 * once, scan many texts, release the compiled WASM handle explicitly.
 *
 * ```ts
 * import { CompiledRedactor, CompiledKeyMatcher } from "@azx-pbc/tors";
 * import { Rule } from "@azx-pbc/tors/builders";
 *
 * using redactor = CompiledRedactor.fromRules([
 *   Rule.prefix("sk", ["sk-"], { minTail: 4 }),
 * ]);
 * redactor.scrub("account=sk-abc12345"); // "account=***"
 *
 * using matcher = CompiledKeyMatcher.fromKeys(["token"], { matchMode: "segment" });
 * matcher.isSensitive("http.request.header.token"); // true
 * ```
 *
 * A compiled handle holds memory on the WebAssembly heap that JavaScript's garbage
 * collector cannot reclaim, so each one has to be released: `free()`, or
 * `[Symbol.dispose]()` for a `using` block, which releases it however the block
 * exits. Releasing twice is harmless — a double `free()` is a no-op, not a fault —
 * and every call on a released handle fails immediately with a `TorsError` carrying
 * `handle_disposed`, before anything reaches the freed memory.
 */

import type { KeyMatchName, ReplaceSpec, RuleSpec } from "./builders.js";
import { assertValidUtf16, rejection } from "./errors.js";
import type { FoldMode } from "./functions.js";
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
  readonly salt?: string;
  /**
   * The most redactions one scan may make; a scan that needs more is
   * `span_limit_exceeded` rather than a truncated answer. Absent means unbounded.
   */
  readonly maxSpans?: number;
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
}

/** A compiled redaction rule set, parsed once from the portable JSON spec. */
export class CompiledRedactor implements Disposable {
  readonly #handle: WasmRedactorHandle;
  #closed = false;

  private constructor(handle: WasmRedactorHandle) {
    this.#handle = handle;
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
    options: RedactorOptions = {},
  ): CompiledRedactor {
    const spec = jsonText(
      {
        rules,
        default_replace: options.defaultReplace ?? null,
        salt: options.salt ?? null,
        max_spans: options.maxSpans ?? null,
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
    const handle = this.#live("scrub");
    assertValidUtf16(text, "text");
    return translated(() => handle.scrub(text));
  }

  /** {@link scrub}, plus what fired and the UTF-16 spans it replaced. */
  scrubReport(text: string): RedactorReport {
    const handle = this.#live("scrubReport");
    assertValidUtf16(text, "text");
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
    const handle = this.#live("findSpans");
    assertValidUtf16(text, "text");
    return compiledSpanListOf(
      translated(() => handle.find_spans_json(text, resolveOverlaps)),
      "CompiledRedactor.findSpans",
    );
  }

  /** Does at least one rule fire on the text? */
  contains(text: string): boolean {
    const handle = this.#live("contains");
    assertValidUtf16(text, "text");
    return translated(() => handle.contains(text));
  }

  /**
   * Fold the text, detect over the folded text, and splice the ORIGINAL text, so the
   * fold can only reveal a match, never rewrite unrelated bytes.
   *
   * `mode` is a table fold mode; absent means `"ascii_printable"`. `maxChars` caps the
   * folded text: a valid cap that folding exceeds is `char_limit_exceeded`, while a
   * limit that is negative, fractional, non-finite or above `u32::MAX` is
   * `invalid_argument`.
   */
  scrubFolded(text: string, mode?: FoldMode, maxChars?: number): string {
    const handle = this.#live("scrubFolded");
    assertValidUtf16(text, "text");
    if (mode !== undefined) {
      assertValidUtf16(mode, "mode");
    }
    return translated(() => handle.scrub_folded(text, mode ?? null, maxChars ?? null));
  }

  /**
   * Release the compiled handle. Idempotent: a second call does nothing.
   *
   * A `using` block calls this through `[Symbol.dispose]()`; a caller managing the
   * lifetime by hand calls it in a `finally`.
   */
  free(): void {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    translated(() => this.#handle.free());
  }

  /** Release the handle when the enclosing `using` block exits. */
  [Symbol.dispose](): void {
    this.free();
  }

  /** The handle `operation` runs on, or the refusal for a released one. */
  #live(operation: string): WasmRedactorHandle {
    if (this.#closed) {
      throw rejection(
        "handle_disposed",
        `CompiledRedactor.${operation} was called after the compiled redactor was ` +
          "disposed: a released handle holds no compiled rules, so compile a new one",
      );
    }
    return this.#handle;
  }
}

/** A compiled sensitive-key matcher, parsed once from the portable JSON spec. */
export class CompiledKeyMatcher implements Disposable {
  readonly #handle: WasmKeyMatcherHandle;
  #closed = false;

  private constructor(handle: WasmKeyMatcherHandle) {
    this.#handle = handle;
  }

  /** Compile `keys` into a key matcher. */
  static fromKeys(
    keys: readonly string[],
    options: KeyMatcherOptions = {},
  ): CompiledKeyMatcher {
    const spec = jsonText(
      {
        keys,
        // Every optional field is omitted when unset so the engine's own default
        // applies; the engine accepts `null` for `exact_keys` alone, so a uniform
        // omission is the one spelling that is right for all four.
        exact_keys: options.exactKeys,
        match_mode: options.matchMode,
        separators: options.separators,
        case_insensitive: options.caseInsensitive,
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
    const handle = this.#live("isSensitive");
    assertValidUtf16(key, "key");
    return translated(() => handle.is_sensitive(key));
  }

  /**
   * The configured entry the key path matched, in its registration spelling, or
   * `undefined` when the key is not sensitive.
   */
  matchingKey(key: string): string | undefined {
    const handle = this.#live("matchingKey");
    assertValidUtf16(key, "key");
    return translated(() => handle.matching_key(key));
  }

  /**
   * Release the compiled handle. Idempotent: a second call does nothing.
   */
  free(): void {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    translated(() => this.#handle.free());
  }

  /** Release the handle when the enclosing `using` block exits. */
  [Symbol.dispose](): void {
    this.free();
  }

  /** The handle `operation` runs on, or the refusal for a released one. */
  #live(operation: string): WasmKeyMatcherHandle {
    if (this.#closed) {
      throw rejection(
        "handle_disposed",
        `CompiledKeyMatcher.${operation} was called after the compiled matcher was ` +
          "disposed: a released handle holds no compiled keys, so compile a new one",
      );
    }
    return this.#handle;
  }
}
