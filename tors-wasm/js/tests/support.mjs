/**
 * The assertions the test files share.
 *
 * Not a test file: the `test` script runs `tests/*.test.mjs`, so the runner never
 * collects this shared helper directly.
 */

import assert from "node:assert/strict";

import { TorsError } from "@azx-pbc/tors";

// Bun 1.2's node:test shim throws when called. Select the built-in runner
// without importing node:test into Bun's module graph.
export const { test } = await import(process.versions.bun === undefined ? "node:test" : "bun:test");

/**
 * Runs `call`, asserting it raised an `ErrorClass` carrying `code`, and returns it.
 *
 * `assert.throws` cannot express the code assertion without repeating the predicate
 * at every call site, and the code — not the message — is the contract callers match
 * on.
 */
export function refused(code, call, ErrorClass = TorsError) {
  try {
    call();
  } catch (error) {
    assert.ok(error instanceof ErrorClass, `expected a ${ErrorClass.name}, got ${String(error)}`);
    assert.equal(error.code, code, error.message);
    return error;
  }
  return assert.fail(`the call was accepted; expected a ${code} refusal`);
}

/** Runs `fn` with a compiled WASM handle and releases it unconditionally. */
export function withHandle(handle, fn) {
  try {
    return fn(handle);
  } finally {
    handle.free();
  }
}
