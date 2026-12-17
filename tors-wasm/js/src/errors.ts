/**
 * The single error class callers catch from `@azx-pbc/tors`, plus the boundary argument
 * guards: the runtime type check every string argument passes, and the UTF-16
 * well-formedness check the strict config arguments keep.
 *
 * Every crate rejection and JS-boundary failure is normalized into {@link TorsError} with
 * a stable {@link TorsErrorCode} so callers never see raw strings or `WebAssembly` faults.
 */

/**
 * A stable, machine-readable failure code.
 *
 * The current release emits the closed set of codes below; `string & {}` keeps the union
 * open so future codes still arrive as a {@link TorsError}.
 */
export type TorsErrorCode =
  | "argument_not_utf8"
  | "char_limit_exceeded"
  | "handle_disposed"
  | "input_limit_exceeded"
  | "internal_error"
  | "invalid_argument"
  | "invalid_json"
  | "invalid_mode"
  | "invalid_rule"
  | "invalid_spec"
  | "round_limit_exceeded"
  | "span_limit_exceeded"
  | "unsupported_runtime"
  | "wasm_error"
  | "wasm_unavailable"
  | (string & {});

/** A refused call: one stable code, a message naming what was refused, and the cause. */
export class TorsError extends Error {
  /** The stable, machine-readable code, such as `invalid_argument`. */
  readonly code: TorsErrorCode;

  /** A sentence naming the value that was refused. */
  override readonly message: string;

  constructor(code: TorsErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "TorsError";
    this.code = code;
    this.message = message;
  }
}

/** The {@link TorsError} for a rejection this layer made itself. */
export function rejection(code: TorsErrorCode, message: string, cause?: unknown): TorsError {
  return new TorsError(code, message, cause === undefined ? undefined : { cause });
}

/** `cause` as a sentence, for a message that names what failed under it. */
export function reason(cause: unknown): string {
  if (cause instanceof Error) {
    return cause.message;
  }
  try {
    return String(cause);
  } catch {
    // `String` runs a caller's `toString`, which may throw or return nothing
    // useful; naming the kind of value is enough for a diagnostic that is only
    // ever read.
    return Object.prototype.toString.call(cause);
  }
}

/**
 * Refuses an `argument` that is not a string.
 *
 * TypeScript types do not constrain JavaScript callers. Refuse a wrong-typed value here
 * rather than letting wasm-bindgen coerce it (an array can otherwise become an empty
 * string) or fail with a raw property-access / WASM error.
 */
export function assertString(value: string, argument: string): void {
  if (typeof value !== "string") {
    throw rejection(
      "invalid_argument",
      `${argument} must be a string, not ${value === null ? "null" : typeof value}`,
    );
  }
}

/**
 * Refuses an `argument` that is not a string, or a string with an unpaired UTF-16
 * surrogate: `invalid_argument` for the wrong type, `argument_not_utf8` for the lone
 * surrogate.
 *
 * This is the strict guard for config arguments (a spec document, `mode`, `salt`,
 * `rules`, `families`, `folded.text`): a typo or corruption there is a missing
 * redaction, so it fails closed rather than being scanned as different text. Text
 * inputs are total instead — see `surrogates.ts`.
 *
 * `wasm-bindgen` encodes a JavaScript string as UTF-8, and a lone surrogate has no
 * UTF-8 spelling: the boundary replaces it with U+FFFD, so the module would scrub
 * and fold text that differs from what the caller passed. Refusing here is what
 * makes the failure the caller's argument rather than a silent substitution, and it
 * happens before anything crosses the boundary.
 */
export function assertValidUtf16(value: string, argument: string): void {
  assertString(value, argument);
  // Fast path: V8/JSC implement ES2024 `isWellFormed()` natively, avoiding a JS
  // per-code-unit scan on the common valid-string path while keeping the exact
  // offending index diagnostic below when a lone surrogate is present.
  if (typeof value.isWellFormed === "function" && value.isWellFormed()) {
    return;
  }
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        index += 1;
        continue;
      }
      throw rejection(
        "argument_not_utf8",
        `${argument} has an unpaired high surrogate at index ${index}: ` +
          "the string is not well-formed UTF-16, and crossing the WASM boundary " +
          "would replace it with U+FFFD",
      );
    }
    if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw rejection(
        "argument_not_utf8",
        `${argument} has an unpaired low surrogate at index ${index}: ` +
          "the string is not well-formed UTF-16, and crossing the WASM boundary " +
          "would replace it with U+FFFD",
      );
    }
  }
}

/** Refuse a present optional argument that is not a string, or carries a lone surrogate. */
export function assertValidOptionalUtf16(value: string | undefined, argument: string): void {
  if (value !== undefined) {
    assertValidUtf16(value, argument);
  }
}

/**
 * Refuses an `argument` that is not a boolean.
 *
 * TypeScript types do not constrain JavaScript callers, and `wasm-bindgen`'s own
 * coercion is not the package's error contract: a flag the caller mistyped is an
 * `invalid_argument`, not a raw module failure.
 */
export function assertBoolean(value: unknown, argument: string): void {
  if (typeof value !== "boolean") {
    throw rejection("invalid_argument", `${argument} must be a boolean, not ${kindOf(value)}`);
  }
}

/**
 * Refuse any own enumerable key outside a closed option set.
 *
 * A misspelled option (such as `maxInputChar` instead of `maxInputChars`) must fail
 * closed instead of silently disabling a limit or applying a default. `code` is the
 * caller's refusal code: a spec builder reports `invalid_spec`, a call whose argument is
 * the option object reports `invalid_argument`.
 */
export function assertKnownOptionKeys<T extends object>(
  options: Partial<T>,
  allowed: Readonly<Record<keyof T, true>>,
  operation: string,
  code: TorsErrorCode,
): void {
  for (const key of Object.keys(options)) {
    if (!Object.hasOwn(allowed, key)) {
      throw rejection(
        code,
        `${operation} options must hold only ${Object.keys(allowed).join(", ")}, not ${key}`,
      );
    }
  }
}

/** Human-readable runtime kind for refusal diagnostics. */
export function kindOf(value: unknown): string {
  if (value === null) {
    return "null";
  }
  if (Array.isArray(value)) {
    return "an array";
  }
  return typeof value;
}

/** Refuses a required object argument that is missing, `null`, an array, or a primitive. */
export function assertObject(value: unknown, argument: string): void {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw rejection("invalid_argument", `${argument} must be an object, not ${kindOf(value)}`);
  }
}

/**
 * Normalizes an optional options object: `undefined` and `null` become an empty object,
 * while a non-object value is refused as `invalid_argument`.
 */
export function optionalOptions<T extends object>(
  value: T | null | undefined,
  argument = "options",
): Partial<T> {
  if (value === undefined || value === null) {
    return {};
  }
  assertObject(value, argument);
  return value;
}
