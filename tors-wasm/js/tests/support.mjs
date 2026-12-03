/**
 * The assertions the test files share.
 *
 * Not a test file: the `test` script runs `tests/*.test.mjs`, so the runner never
 * collects this shared helper directly.
 */

import assert from "node:assert/strict";

import { TorsError } from "@azx-pbc/tors";

/**
 * Runs `call`, asserting it raised a `TorsError` carrying `code`, and returns it.
 *
 * `assert.throws` cannot express the code assertion without repeating the predicate
 * at every call site, and the code — not the message — is the contract callers match
 * on.
 */
export function refused(code, call) {
  try {
    call();
  } catch (error) {
    assert.ok(error instanceof TorsError, `expected a TorsError, got ${String(error)}`);
    assert.equal(error.code, code, error.message);
    return error;
  }
  return assert.fail(`the call was accepted; expected a ${code} refusal`);
}
