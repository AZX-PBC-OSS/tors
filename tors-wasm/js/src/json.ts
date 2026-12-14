/**
 * Reading the JSON documents the module answers with.
 *
 * `JSON.parse` returns `any`, and this package cannot work in `any`: every field it
 * reads is checked here once, so a module built from a different surface fails with a
 * `wasm_error` naming the operation and the field rather than with `undefined` a few
 * frames into a caller's code. The module is the only writer of these documents, so a
 * mismatch means the package and the compiled module shipped out of step.
 */

import { rejection, reason, TorsError, type TorsErrorCode } from "./errors.js";
import type { CompiledSpan, RedactorSpan, SpanInput } from "./types.js";

/** A parsed JSON object: the shape every document this package reads has. */
type JsonObject = Readonly<Record<string, unknown>>;

/** The failure for an answer that is not the document `operation` reads. */
function malformed(operation: string, detail: string): TorsError {
  return rejection(
    "wasm_error",
    `the WASM module answered ${operation} with ${detail}: this package and its compiled ` +
      "module are out of step, so reinstall or rebuild the package",
  );
}

/** `value` as a parsed JSON object, or the failure naming the operation. */
export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Whether `value` is a safe integer. */
function isSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

/** `source` parsed as JSON, or the failure naming the operation that answered with it. */
function parse(source: string, operation: string): unknown {
  try {
    return JSON.parse(source);
  } catch (cause) {
    throw rejection(
      "wasm_error",
      `the WASM module answered ${operation} with text that is not JSON: ${reason(cause)}`,
      cause,
    );
  }
}

/**
 * `value` as the JSON text the module reads, or the failure naming what has no JSON
 * spelling.
 *
 * Spec callers supply `invalidValueCode`: JSON otherwise writes NaN and infinities as
 * `null` and omits symbol- and function-valued properties, which the schema could read
 * as absent fields and silently replace with defaults.
 */
export function jsonText(
  value: unknown,
  argument: string,
  invalidValueCode?: TorsErrorCode,
): string {
  let text: string | undefined;
  try {
    text =
      invalidValueCode === undefined
        ? JSON.stringify(value)
        : JSON.stringify(value, (key, item: unknown): unknown => {
            if (typeof item === "number" && !Number.isFinite(item)) {
              const field = key === "" ? "the root value" : `field ${JSON.stringify(key)}`;
              throw new TorsError(
                invalidValueCode,
                `${argument} has a non-finite number at ${field}; numeric spec fields must be finite`,
              );
            }
            if (typeof item === "symbol" || typeof item === "function") {
              const field = key === "" ? "the root value" : `field ${JSON.stringify(key)}`;
              throw new TorsError(
                invalidValueCode,
                `${argument} has a ${typeof item} at ${field}; spec values must have a JSON spelling`,
              );
            }
            return item;
          });
  } catch (cause) {
    if (cause instanceof TorsError) {
      throw cause;
    }
    throw rejection("invalid_json", `${argument} has no JSON spelling: ${reason(cause)}`, cause);
  }
  if (text === undefined) {
    throw rejection(
      "invalid_json",
      `${argument} has no JSON spelling: JSON writes no value for it`,
    );
  }
  return text;
}

/** `source` parsed as the document `operation` answers with. */
export function documentOf(source: string, operation: string): JsonObject {
  const parsed = parse(source, operation);
  if (!isObject(parsed)) {
    throw malformed(operation, "a document that is not an object");
  }
  return parsed;
}

/** The string `document` holds at `field`. */
export function textOf(document: JsonObject, field: string, operation: string): string {
  const value = document[field];
  if (typeof value !== "string") {
    throw malformed(operation, `no string \`${field}\``);
  }
  return value;
}

/** The non-negative integer `document` holds at `field`. */
export function integerOf(document: JsonObject, field: string, operation: string): number {
  const value = document[field];
  if (!isSafeInt(value) || value < 0) {
    throw malformed(operation, `no non-negative integer \`${field}\``);
  }
  return value;
}

/** The per-name counts `document` holds at `field`. */
export function countsOf(
  document: JsonObject,
  field: string,
  operation: string,
): Readonly<Record<string, number>> {
  const value = document[field];
  if (!isObject(value)) {
    throw malformed(operation, `no count object \`${field}\``);
  }
  const counts: Record<string, number> = {};
  for (const [name, count] of Object.entries(value)) {
    if (!isSafeInt(count) || count < 0) {
      throw malformed(operation, `a \`${field}\` entry that is not a count: ${name}`);
    }
    // Compiled rule names are caller-controlled; define a data property so a rule
    // named "__proto__" is counted rather than invoking Object.prototype's setter.
    Object.defineProperty(counts, name, {
      value: count,
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  return counts;
}

/** Decode an expected JSON array with `decode`, or fail with `expected`. */
function arrayOf<T>(
  value: unknown,
  operation: string,
  expected: string,
  decode: (item: unknown, operation: string) => T,
): T[] {
  if (!Array.isArray(value)) {
    throw malformed(operation, expected);
  }
  return value.map((item: unknown) => decode(item, operation));
}

/** One report span, or the failure naming the operation. */
function spanOf(value: unknown, operation: string): RedactorSpan {
  if (isObject(value)) {
    const { type, start, end } = value;
    if (typeof type === "string" && isSafeInt(start) && isSafeInt(end)) {
      return { type, start, end };
    }
  }
  throw malformed(operation, "a span that is not `{ type, start, end }`");
}

/** The report spans `document` holds at `field`. */
export function spansOf(
  document: JsonObject,
  field: string,
  operation: string,
): readonly RedactorSpan[] {
  return arrayOf(document[field], operation, `no span list \`${field}\``, spanOf);
}

/** One compiled-redactor span, or the failure naming the operation. */
function compiledSpanOf(value: unknown, operation: string): CompiledSpan {
  if (isObject(value)) {
    const { rule, label, start, end } = value;
    if (
      typeof rule === "string" &&
      typeof label === "string" &&
      isSafeInt(start) &&
      isSafeInt(end)
    ) {
      return { rule, label, start, end };
    }
  }
  throw malformed(operation, "a span that is not `{ rule, label, start, end }`");
}

/** The compiled-redactor spans `document` holds at `field`. */
export function compiledSpansOf(
  document: JsonObject,
  field: string,
  operation: string,
): readonly CompiledSpan[] {
  return arrayOf(document[field], operation, `no span list \`${field}\``, compiledSpanOf);
}

/** The compiled-redactor spans a bare span-list document holds. */
export function compiledSpanListOf(source: string, operation: string): readonly CompiledSpan[] {
  return arrayOf(
    parse(source, operation),
    operation,
    "a document that is not a span list",
    compiledSpanOf,
  );
}

/** One matched-label entry, or the failure naming the operation. */
function matchedLabelOf(value: unknown, operation: string): string {
  if (typeof value !== "string") {
    throw malformed(operation, "a label list holding a value that is not a string");
  }
  return value;
}

/** The matched labels a bare label-list document holds, in the module's order. */
export function matchedLabelsOf(source: string, operation: string): string[] {
  return arrayOf(
    parse(source, operation),
    operation,
    "a document that is not a label list",
    matchedLabelOf,
  );
}

/** The fold-origin map `document` holds at `origins`: one source offset per folded unit. */
export function originsOf(document: JsonObject, operation: string): readonly number[] | null {
  const value = document["origins"];
  if (value === null) {
    return null;
  }
  if (!Array.isArray(value) || !value.every(isSafeInt)) {
    throw malformed(operation, "an `origins` that is neither null nor a list of offsets");
  }
  return value;
}

/**
 * The fold-end map `document` holds at `origin_ends`, or `null` when the module omitted
 * it because `origins[k] + 1` is exact for every entry. Astral source scalars and
 * collapsed multi-scalar whitespace runs are the two cases that need the end map.
 */
export function originEndsOf(document: JsonObject, operation: string): readonly number[] | null {
  const value = document["origin_ends"];
  if (value === undefined || value === null) {
    return null;
  }
  if (!Array.isArray(value) || !value.every(isSafeInt)) {
    throw malformed(operation, "an `origin_ends` that is neither null nor a list of offsets");
  }
  return value;
}

/** One unfolded span, preserving either `[start, end]` pair or object shape. */
function spanInputOf(span: unknown, operation: string): SpanInput {
  if (Array.isArray(span) && span.length === 2 && isSafeInt(span[0]) && isSafeInt(span[1])) {
    return [span[0], span[1]];
  }
  if (isObject(span)) {
    const { start, end } = span;
    if (isSafeInt(start) && isSafeInt(end)) {
      return { ...span, start, end };
    }
  }
  throw malformed(operation, "a span that is neither an object nor a `[start, end]` pair");
}

/** The spans `unfoldSpans` mapped, in the order they were passed: objects, or pairs. */
export function spanListOf(source: string, operation: string): SpanInput[] {
  return arrayOf(
    parse(source, operation),
    operation,
    "a document that is not a span list",
    spanInputOf,
  );
}
