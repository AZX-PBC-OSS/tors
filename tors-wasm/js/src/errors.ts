/**
 * The one error a JavaScript caller catches.
 *
 * Every failure this package reports is a {@link TorsError}: a rejection the WASM
 * module documented, read from the structured payload it throws, or one this layer
 * makes before a call crosses the boundary — a string with no UTF-8 spelling, or a
 * runtime that cannot load the module at all. A caller's handler therefore never
 * sees a bare string from the module, a `TypeError` from `JSON.parse`, or a
 * `WebAssembly.RuntimeError`.
 *
 * The codes are the crate's closed set (`invalid_json`, `invalid_rule`,
 * `invalid_mode`, `invalid_argument`, `invalid_spec`, `span_limit_exceeded`,
 * `char_limit_exceeded`, `internal_error`) plus the failures this layer owns:
 * `argument_not_utf8`, `handle_disposed`, `wasm_unavailable`, `wasm_error` and
 * `unsupported_runtime`.
 * The union is open (`string & {}`) so a code a later release adds still arrives as
 * a `TorsError`; match on the codes you handle and treat the rest as a rejection.
 */

/**
 * A stable, machine-readable failure code.
 *
 * The messages are prose and may be reworded, so match on the code.
 */
export type TorsErrorCode =
  | "argument_not_utf8"
  | "char_limit_exceeded"
  | "handle_disposed"
  | "internal_error"
  | "invalid_argument"
  | "invalid_json"
  | "invalid_mode"
  | "invalid_rule"
  | "invalid_spec"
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

  constructor(code: TorsErrorCode, message: string, options: { cause?: unknown } = {}) {
    super(message, { cause: options.cause });
    this.name = "TorsError";
    this.code = code;
    this.message = message;
  }
}

/** The {@link TorsError} for a rejection this layer made itself. */
export function rejection(code: TorsErrorCode, message: string, cause?: unknown): TorsError {
  return new TorsError(code, message, { cause });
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
 * Refuses a string with an unpaired UTF-16 surrogate in `argument`.
 *
 * `wasm-bindgen` encodes a JavaScript string as UTF-8, and a lone surrogate has no
 * UTF-8 spelling: the boundary replaces it with U+FFFD, so the module would scrub
 * and fold text that differs from what the caller passed. Refusing here is what
 * makes the failure the caller's argument rather than a silent substitution, and it
 * happens before anything crosses the boundary.
 */
export function assertValidUtf16(value: string, argument: string): void {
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
