/**
 * What a browser, an Edge runtime or a browser-targeting bundler gets for
 * `@azx-pbc/tors`.
 *
 * The module is a `wasm-pack --target nodejs` build: its loader instantiates the
 * module through `node:module` and reads the `.wasm` beside it from the filesystem.
 * Neither exists in a browser, so resolving this package for one would otherwise fail
 * later, at the first call, with a bare module-resolution error several frames away
 * from the import that caused it.
 *
 * This module is that failure, moved to the import and made legible: the `browser`
 * condition of the manifest resolves here instead, and importing it raises one
 * structured `TorsError` naming the runtimes the package supports. A build that
 * resolves this module fails at build or import time, unmistakably, rather than
 * shipping a bundle that throws for its users.
 *
 * The bindings are declared so a bundler can resolve every named import this package
 * publishes: a module record built from a bare `throw` alone carries no bindings, and
 * the bundle would fail with "export not found" — a resolution error naming a symbol,
 * which says nothing about the runtime.
 */

import { rejection } from "./errors.js";

/** The rejection every import of this package in a runtime it cannot run on raises. */
function unsupported(): never {
  throw rejection(
    "unsupported_runtime",
    "the tors engine runs on Node or Bun, not in a browser, a service worker or an Edge " +
      "runtime: the compiled module loads through `node:module` and reads the `.wasm` " +
      "beside it from the filesystem. Call it from a Node or Bun route handler, and keep " +
      "`@azx-pbc/tors` external in the bundler that builds that handler.",
  );
}

export {
  unsupported as CompiledKeyMatcher,
  unsupported as CompiledRedactor,
  unsupported as LOG_RULES_ALL,
  unsupported as LOG_RULES_DEFAULT,
  unsupported as PII_DEFAULT_SALT,
  unsupported as PII_RULES_ALL,
  unsupported as PII_RULES_DEFAULT,
  unsupported as PII_RULES_STRUCTURED,
  unsupported as REDACTOR_DEFAULT_SALT,
  unsupported as Replace,
  unsupported as Rule,
  unsupported as SECRETS_DEFAULT_SALT,
  unsupported as SECRET_RULES_ALL,
  unsupported as SECRET_RULES_DEFAULT,
  unsupported as Seg,
  unsupported as TorsError,
  unsupported as VERSION,
  unsupported as foldWithOffsets,
  unsupported as hasVisibleInk,
  unsupported as scrubLogText,
  unsupported as scrubPii,
  unsupported as scrubPiiReport,
  unsupported as scrubSecrets,
  unsupported as scrubSecretsReport,
  unsupported as stripInvisible,
  unsupported as unfoldSpans,
  unsupported as version,
};

// The module's whole purpose: an import resolved for a browser fails here, before a
// caller can reach a loader that cannot work.
unsupported();
