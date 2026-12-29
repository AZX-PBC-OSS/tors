/**
 * Lazy CommonJS bridge to the bundled `wasm-pack --target nodejs` module in `dist/pkg/`.
 *
 * Uses `createRequire` so importing constants/types loads no WebAssembly and keeps the
 * generated CJS bundle outside `src/`. Translates every module throw into {@link TorsError}.
 */

import { createRequire } from "node:module";

import { reason, rejection, TorsError } from "./errors.js";
import { isObject } from "./json.js";
import type { KeyMatcherLimitExceededAction } from "./types.js";

/**
 * The compiled redactor handle exported by the crate.
 *
 * `maxChars` stays `number` (raw JS value) so invalid limits fail in the module with
 * `invalid_argument` rather than being pre-coerced to an integer, and `foldFullstop`
 * stays a raw boolean for the same reason. `mask` is the neutralized lone-surrogate
 * positions (`undefined` for well-formed text); see `surrogates.ts`.
 */
export interface WasmRedactorHandle {
  scrub(text: string): string;
  scrub_report_json(text: string): string;
  find_spans_json(text: string, resolveOverlaps: boolean): string;
  contains(text: string): boolean;
  matched_labels_json(text: string): string;
  matched_labels_folded(
    text: string,
    mode?: string | null,
    maxChars?: number | null,
    foldFullstop?: boolean,
    mask?: Uint32Array,
  ): string;
  /** The compiled Unicode-scalar input cap, or `undefined` when unbounded. */
  max_input_chars(): number | undefined;
  /** The `"redact"` overflow answer, or `undefined` under `"throw"`. */
  overflow_replacement(): string | undefined;
  scrub_folded(
    text: string,
    mode?: string | null,
    maxChars?: number | null,
    foldFullstop?: boolean,
    mask?: Uint32Array,
  ): string;
  contains_folded(
    text: string,
    mode?: string | null,
    maxChars?: number | null,
    foldFullstop?: boolean,
    mask?: Uint32Array,
  ): boolean;
  find_spans_folded(
    text: string,
    mode: string | null,
    maxChars: number | null,
    foldFullstop: boolean | undefined,
    resolveOverlaps: boolean,
    mask?: Uint32Array,
  ): string;
  free(): void;
}

/** The compiled sensitive-key matcher handle exported by the crate. */
export interface WasmKeyMatcherHandle {
  is_sensitive(key: string): boolean;
  matching_key(key: string): string | undefined;
  /** The compiled Unicode-scalar input cap, or `undefined` when unbounded. */
  max_input_chars(): number | undefined;
  /** The compiled overflow policy: the closed `"throw"`/`"match"` set. */
  on_limit_exceeded(): KeyMatcherLimitExceededAction;
  free(): void;
}

/**
 * The module's folded result handle: the folded text and its UTF-16 origin
 * maps as typed arrays, released with `free()` once the wrapper has taken them.
 */
export interface WasmFoldedTextHandle {
  take_text(): string;
  utf16_length(): number;
  take_origins(): Uint32Array | undefined;
  take_origin_ends(): Uint32Array | undefined;
  free(): void;
}

/** The crate exports this package calls. */
interface WasmModule {
  // The two handles: a `wasm-bindgen` class is a constructor plus a `from_json`
  // factory, and the wrapper owns the disposal protocol over `free`.
  readonly WasmRedactor: { from_json(specJson: string): WasmRedactorHandle };
  readonly WasmKeyMatcher: { from_json(specJson: string): WasmKeyMatcherHandle };
  version(): string;
  scrub_log_text(text: string, rulesJson?: string | null): string;
  scrub_log_text_with_limit(
    text: string,
    rulesJson: string | null,
    maxInputChars: number | null,
    onLimitExceeded: string | null,
    overflowReplacement: string | null,
  ): string;
  scrub_secrets(text: string, rulesJson?: string | null, salt?: string | null): string;
  scrub_secrets_with_limit(
    text: string,
    rulesJson: string | null,
    salt: string | null,
    maxInputChars: number | null,
    onLimitExceeded: string | null,
    overflowReplacement: string | null,
  ): string;
  scrub_secrets_report_json(text: string, rulesJson?: string | null, salt?: string | null): string;
  scrub_secrets_report_with_limit(
    text: string,
    rulesJson: string | null,
    salt: string | null,
    maxInputChars: number | null,
  ): string;
  scrub_pii(
    text: string,
    rulesJson?: string | null,
    salt?: string | null,
    familiesJson?: string | null,
  ): string;
  scrub_pii_with_limit(
    text: string,
    rulesJson: string | null,
    salt: string | null,
    familiesJson: string | null,
    maxInputChars: number | null,
    onLimitExceeded: string | null,
    overflowReplacement: string | null,
  ): string;
  scrub_pii_report_json(
    text: string,
    rulesJson?: string | null,
    salt?: string | null,
    familiesJson?: string | null,
  ): string;
  scrub_pii_report_with_limit(
    text: string,
    rulesJson: string | null,
    salt: string | null,
    familiesJson: string | null,
    maxInputChars: number | null,
  ): string;
  has_visible_ink(text: string, mask?: Uint32Array): boolean;
  strip_invisible(text: string, mode?: string | null, mask?: Uint32Array): string;
  strip_controls(text: string, mode?: string | null, stripAnsi?: boolean, replacement?: string | null, mask?: Uint32Array): string;
  strip_unstorable(text: string, mask?: Uint32Array): string;
  fold_with_offsets(
    text: string,
    mode: string | null | undefined,
    maxChars: number | null | undefined,
    foldFullstop: boolean | undefined,
    casefold: boolean,
    collapseWhitespace: boolean,
    foldTypographic: boolean,
    mask?: Uint32Array,
  ): WasmFoldedTextHandle;
  validate_fold_options(
    mode: string | null,
    maxChars: number | null,
    foldFullstop: boolean | undefined,
  ): void;
}

/** The exports this package calls, checked by name when the module loads. */
const EXPORTS = [
  "WasmRedactor",
  "WasmKeyMatcher",
  "version",
  "scrub_log_text",
  "scrub_log_text_with_limit",
  "scrub_secrets",
  "scrub_secrets_with_limit",
  "scrub_secrets_report_json",
  "scrub_secrets_report_with_limit",
  "scrub_pii",
  "scrub_pii_with_limit",
  "scrub_pii_report_json",
  "scrub_pii_report_with_limit",
  "has_visible_ink",
  "strip_invisible",
  "strip_controls",
  "strip_unstorable",
  "fold_with_offsets",
  "validate_fold_options",
] as const satisfies readonly (keyof WasmModule)[];

const require = createRequire(import.meta.url);

/** Where the build puts the compiled module, seen from this file in `dist/`. */
const MODULE_PATH = "./pkg/tors_wasm.cjs";

/**
 * What a caller does about a module that did not load.
 *
 * A consumer of the published package reinstalls it; someone working from a checkout
 * builds the module there.
 */
const REPAIR =
  "Reinstall the package (`npm install @azx-pbc/tors`) to restore it, or rebuild a " +
  "source checkout with `wasm-pack build tors-wasm --target nodejs --out-dir js/pkg " +
  "--release && npm --prefix tors-wasm/js run build`.";

/**
 * What a caller does when the module could not be *resolved*, rather than loaded.
 *
 * A bundler that inlines this package moves `dist/index.js` away from the `dist/pkg/`
 * pair beside it, so `require` resolves next to the bundle and finds nothing:
 * reinstalling and rebuilding both change nothing, and this is the case a serverless
 * deployment meets first.
 */
const BUNDLED =
  "If a bundler produced this build, keep `@azx-pbc/tors` external so its `dist/pkg/` " +
  'directory travels beside the module: `serverExternalPackages: ["@azx-pbc/tors"]` in ' +
  "next.config.*, `external: [\"@azx-pbc/tors\"]` in esbuild and Bun, or " +
  "`ssr: { external: [\"@azx-pbc/tors\"] }` in Vite.";

/** Whether `cause` is the runtime saying it could not resolve the module at all. */
function resolutionFailure(cause: unknown): boolean {
  const code = typeof cause === "object" && cause !== null ? Reflect.get(cause, "code") : undefined;
  if (code === "MODULE_NOT_FOUND" || code === "ERR_MODULE_NOT_FOUND") {
    return true;
  }
  return /\bCannot find (?:module|package)\b/.test(reason(cause));
}

/**
 * The compiled module, loaded once on first use.
 *
 * @throws TorsError with code `wasm_unavailable` when the package was not built, its
 *   module cannot be loaded, or it was built from a Rust surface this package does not
 *   know — the message names what failed and what a caller does about it.
 */
function load(): WasmModule {
  let loaded: unknown;
  try {
    loaded = require(MODULE_PATH);
  } catch (cause) {
    const repair = resolutionFailure(cause) ? `${REPAIR} ${BUNDLED}` : REPAIR;
    // Only the first line: a Node module error carries a require stack below it, and
    // the whole failure is kept as the cause.
    throw rejection(
      "wasm_unavailable",
      `the tors WASM module at ${MODULE_PATH} beside this package did not load: ` +
        `${reason(cause).replace(/\n.*/s, "")}. ${repair}`,
      cause,
    );
  }
  const members = isObject(loaded) ? loaded : undefined;
  if (members === undefined) {
    throw rejection(
      "wasm_unavailable",
      `the tors WASM module at ${MODULE_PATH} did not load as a module object. ${REPAIR}`,
    );
  }
  const missing = EXPORTS.filter((name) => typeof members[name] !== "function");
  if (missing.length > 0) {
    throw rejection(
      "wasm_unavailable",
      `the tors WASM module at ${MODULE_PATH} does not export ${missing.join(", ")}: it ` +
        `was built from an older surface. ${REPAIR}`,
    );
  }
  // Every export this package calls is present and callable, which is what the
  // declared signatures describe: the module is compiled from this repository's own
  // Rust crate, so its types cannot drift from the declarations without the build
  // changing.
  return loaded as WasmModule;
}

/** The compiled module, loading it on the first call. */
let module: WasmModule | undefined;

/**
 * The compiled module, loading it if this is the first call.
 *
 * @throws TorsError with code `wasm_unavailable`; see {@link load}.
 */
export function wasmModule(): WasmModule {
  module ??= load();
  return module;
}

/**
 * Runs one call into the module, raising whatever it throws as a {@link TorsError}.
 *
 * A load failure is already a `TorsError` and passes through unchanged.
 */
export function translated<T>(call: () => T): T {
  try {
    return call();
  } catch (thrown) {
    throw failure(thrown);
  }
}

/** The {@link TorsError} for a value a call into the module threw. */
function failure(thrown: unknown): TorsError {
  if (thrown instanceof TorsError) {
    return thrown;
  }
  if (typeof thrown === "string") {
    const translated = fromPayload(thrown);
    if (translated !== undefined) {
      return translated;
    }
  }
  return rejection("wasm_error", `the tors WASM module failed: ${reason(thrown)}`, thrown);
}

/**
 * The error the module's thrown payload describes, or `undefined` when the string is
 * not that payload (`{"code","message"}` from `CoreError::to_json`).
 */
function fromPayload(text: string): TorsError | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    // Non-JSON throws did not come from the module's rejection path.
    return undefined;
  }
  if (!isObject(parsed)) {
    return undefined;
  }
  const { code, message } = parsed;
  if (typeof code !== "string" || typeof message !== "string") {
    return undefined;
  }
  return rejection(code, message, text);
}
