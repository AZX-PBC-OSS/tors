/**
 * Unsupported-runtime stub resolved by the `browser`, `edge-light`, and `worker` export
 * conditions, throwing `TorsError("unsupported_runtime")` immediately at import time.
 *
 * Re-exports every public symbol so bundlers link the module and surface the runtime
 * error instead of an opaque "export not found" resolution failure.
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
  unsupported as AUTH_HEADER_SCHEMES,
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
  unsupported as stripControls,
  unsupported as stripInvisible,
  unsupported as stripUnstorable,
  unsupported as unfoldSpans,
  unsupported as version,
};

// The module's whole purpose: an import resolved for a browser fails here, before a
// caller can reach a loader that cannot work.
unsupported();
