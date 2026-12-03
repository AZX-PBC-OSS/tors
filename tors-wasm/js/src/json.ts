/**
 * Reading the JSON documents the module answers with.
 *
 * `JSON.parse` returns `any`, and this package cannot work in `any`: every field it
 * reads is checked here once, so a module built from a different surface fails with a
 * `wasm_error` naming the operation and the field rather than with `undefined` a few
 * frames into a caller's code. The module is the only writer of these documents, so a
 * mismatch means the package and the compiled module shipped out of step.
 */

import { rejection, reason, type TorsError, type TorsErrorCode } from "./errors.js";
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

/** Internal signal that keeps a spec's non-finite-number refusal out of error wrapping. */
const NON_FINITE_NUMBER = Symbol("non-finite JSON number");

/**
 * `value` as the JSON text the module reads, or the failure naming what has no JSON
 * spelling.
 *
 * `JSON.stringify` throws on a circular structure and returns `undefined` for a
 * function or a symbol, so both are a caller's argument rather than a module failure.
 * Spec callers supply `nonFiniteCode`: JSON otherwise writes NaN and infinities as
 * `null`, which the schema reads as an absent field and silently replaces with a default.
 */
export function jsonText(
  value: unknown,
  argument: string,
  nonFiniteCode?: TorsErrorCode,
): string {
  let text: string | undefined;
  let nonFiniteKey = "";
  try {
    text = JSON.stringify(value, (key, item: unknown): unknown => {
      if (nonFiniteCode !== undefined && typeof item === "number" && !Number.isFinite(item)) {
        nonFiniteKey = key;
        throw NON_FINITE_NUMBER;
      }
      return item;
    });
  } catch (cause) {
    if (cause === NON_FINITE_NUMBER && nonFiniteCode !== undefined) {
      const field = nonFiniteKey === "" ? "the root value" : `field ${JSON.stringify(nonFiniteKey)}`;
      throw rejection(
        nonFiniteCode,
        `${argument} has a non-finite number at ${field}; numeric spec fields must be finite`,
      );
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
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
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
    if (typeof count !== "number" || !Number.isSafeInteger(count) || count < 0) {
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

/** One report span, or the failure naming the operation. */
function spanOf(value: unknown, operation: string): RedactorSpan {
  if (isObject(value)) {
    const { type, start, end } = value;
    if (
      typeof type === "string" &&
      typeof start === "number" &&
      Number.isSafeInteger(start) &&
      typeof end === "number" &&
      Number.isSafeInteger(end)
    ) {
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
  const value = document[field];
  if (!Array.isArray(value)) {
    throw malformed(operation, `no span list \`${field}\``);
  }
  return value.map((span: unknown) => spanOf(span, operation));
}

/** One compiled-redactor span, or the failure naming the operation. */
function compiledSpanOf(value: unknown, operation: string): CompiledSpan {
  if (isObject(value)) {
    const { rule, label, start, end } = value;
    if (
      typeof rule === "string" &&
      typeof label === "string" &&
      typeof start === "number" &&
      Number.isSafeInteger(start) &&
      typeof end === "number" &&
      Number.isSafeInteger(end)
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
  const value = document[field];
  if (!Array.isArray(value)) {
    throw malformed(operation, `no span list \`${field}\``);
  }
  return value.map((span: unknown) => compiledSpanOf(span, operation));
}

/** The compiled-redactor spans a bare span-list document holds. */
export function compiledSpanListOf(source: string, operation: string): readonly CompiledSpan[] {
  const parsed = parse(source, operation);
  if (!Array.isArray(parsed)) {
    throw malformed(operation, "a document that is not a span list");
  }
  return parsed.map((span: unknown) => compiledSpanOf(span, operation));
}

/** The fold-origin map `document` holds at `origins`: one source offset per folded unit. */
export function originsOf(document: JsonObject, operation: string): readonly number[] | null {
  const value = document["origins"];
  if (value === null) {
    return null;
  }
  if (
    !Array.isArray(value) ||
    !value.every((offset: unknown) => typeof offset === "number" && Number.isSafeInteger(offset))
  ) {
    throw malformed(operation, "an `origins` that is neither null nor a list of offsets");
  }
  return value;
}

/** The spans `unfoldSpans` mapped, in the order they were passed: objects, or pairs. */
export function spanListOf(source: string, operation: string): SpanInput[] {
  const parsed = parse(source, operation);
  if (!Array.isArray(parsed)) {
    throw malformed(operation, "a document that is not a span list");
  }
  return parsed.map((span: unknown): SpanInput => {
    if (Array.isArray(span) && span.length === 2) {
      const start: unknown = span[0];
      const end: unknown = span[1];
      if (typeof start === "number" && typeof end === "number") {
        return [start, end];
      }
    }
    if (isObject(span)) {
      const { start, end } = span;
      if (
        typeof start === "number" &&
        Number.isSafeInteger(start) &&
        typeof end === "number" &&
        Number.isSafeInteger(end)
      ) {
        return { ...span, start, end };
      }
    }
    throw malformed(operation, "a span that is neither an object nor a `[start, end]` pair");
  });
}
