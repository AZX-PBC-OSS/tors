/**
 * The bridge to the `wasm-pack` Node build in `pkg/`.
 *
 * The module wasm-pack writes is CommonJS, so it is loaded with `createRequire`
 * rather than a static `import`: a static import would pull a file outside the
 * compiler's `rootDir` into the program, with nothing to type it against but
 * wasm-bindgen's generated declarations. `npm run build` copies the module into
 * `dist/pkg/` under a `.cjs` name (see `bin/bundle-module.mjs`), so what this file
 * loads is part of the published tree.
 *
 * The module loads on first use, not on import: importing the package for its version
 * or a preset constant must not instantiate a WebAssembly module, and a package whose
 * module was never built must still import. The first call that needs the module loads
 * it once and keeps it.
 *
 * Everything a call can throw is translated here, once: a rejection the module
 * documented arrives as its structured `{"code","message"}` payload and is rebuilt as
 * a {@link TorsError} carrying the same code, while a throw that is not that payload is
 * reported as `wasm_error` rather than escaping as whatever type the runtime chose.
 */

import { createRequire } from "node:module";

import { reason, rejection, TorsError } from "./errors.js";
import { isObject } from "./json.js";

/**
 * The compiled redactor handle, as the crate exports it.
 *
 * `max_chars` is declared `number` because that is what this package passes: the
 * module reads the raw JavaScript value, so an invalid limit is the module's
 * `invalid_argument` rather than a pre-coerced integer.
 */
export interface WasmRedactorHandle {
  scrub(text: string): string;
  scrub_report_json(text: string): string;
  find_spans_json(text: string, resolveOverlaps: boolean): string;
  contains(text: string): boolean;
  scrub_folded(text: string, mode?: string | null, maxChars?: number | null): string;
  free(): void;
}

/** The compiled sensitive-key matcher handle, as the crate exports it. */
export interface WasmKeyMatcherHandle {
  is_sensitive(key: string): boolean;
  matching_key(key: string): string | undefined;
  free(): void;
}

/**
 * The exports this package calls, as the crate exports them.
 *
 * `max_chars` is declared `number` because that is what this package passes: the
 * module reads the raw JavaScript value, so an invalid limit is the module's
 * `invalid_argument` rather than a pre-coerced integer.
 */
interface WasmModule {
  // The two handles: a `wasm-bindgen` class is a constructor plus a `from_json`
  // factory, and the wrapper owns the disposal protocol over `free`.
  readonly WasmRedactor: { from_json(specJson: string): WasmRedactorHandle };
  readonly WasmKeyMatcher: { from_json(specJson: string): WasmKeyMatcherHandle };
  version(): string;
  scrub_log_text(text: string, rulesJson?: string | null): string;
  scrub_secrets(text: string, rulesJson?: string | null, salt?: string | null): string;
  scrub_secrets_report_json(text: string, rulesJson?: string | null, salt?: string | null): string;
  scrub_pii(
    text: string,
    rulesJson?: string | null,
    salt?: string | null,
    familiesJson?: string | null,
  ): string;
  scrub_pii_report_json(
    text: string,
    rulesJson?: string | null,
    salt?: string | null,
    familiesJson?: string | null,
  ): string;
  has_visible_ink(text: string): boolean;
  strip_invisible(text: string, mode?: string | null): string;
  fold_with_offsets_json(text: string, mode?: string | null, maxChars?: number | null): string;
  unfold_spans_json(foldedJson: string, spansJson: string): string;
}

/** The exports this package calls, checked by name when the module loads. */
const EXPORTS = [
  "WasmRedactor",
  "WasmKeyMatcher",
  "version",
  "scrub_log_text",
  "scrub_secrets",
  "scrub_secrets_report_json",
  "scrub_pii",
  "scrub_pii_report_json",
  "has_visible_ink",
  "strip_invisible",
  "fold_with_offsets_json",
  "unfold_spans_json",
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
  return new TorsError("wasm_error", `the tors WASM module failed: ${reason(thrown)}`, {
    cause: thrown,
  });
}

/**
 * The error the module's thrown payload describes, or `undefined` when the string is
 * not that payload.
 *
 * The payload is always `{"code","message"}` — the crate's `CoreError::to_json`. Text
 * that parses to anything else did not come from the module's rejection path.
 */
function fromPayload(text: string): TorsError | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    // A thrown string that is not JSON did not come from the module's rejection path,
    // so it is reported as a module failure rather than as a rejection.
    return undefined;
  }
  if (!isObject(parsed)) {
    return undefined;
  }
  const { code, message } = parsed;
  if (typeof code !== "string" || typeof message !== "string") {
    return undefined;
  }
  return new TorsError(code, message, { cause: text });
}
