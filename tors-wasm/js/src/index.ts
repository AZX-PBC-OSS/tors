/**
 * The public surface of `@azx-pbc/tors`, for Node and Bun.
 *
 * ```ts
 * import { scrubLogText, scrubSecrets } from "@azx-pbc/tors";
 *
 * scrubLogText("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature");
 * // "Authorization: Bearer ***"
 * scrubSecrets("AKIAIOSFODNN7EXAMPLE"); // "AKIA~d46f248e6407"
 * ```
 *
 * `scrubLogText` is the log-line grammar (auth headers, URLs, connection strings);
 * `scrubSecrets` is the vendor-secret grammar (AWS keys, provider tokens, PEM keys).
 *
 * Importing this module loads no WebAssembly: the version and the preset constants are
 * stated in `constants.ts`, which imports nothing, and the module itself is instantiated
 * by the first call that needs it. Bigger input is scrubbed by folding it first —
 * `foldWithOffsets` then `unfoldSpans` — so detection sees through the invisible
 * characters an attacker uses to evade a pattern match.
 *
 * A consumer that wants its own rules compiles them: `Rule`/`Seg`/`Replace` build the
 * portable spec, `CompiledRedactor` compiles and scans it, and `CompiledKeyMatcher`
 * decides whether a metadata key names something sensitive. Those builders also have
 * their own `@azx-pbc/tors/builders` entry point, which loads no WebAssembly at all.
 *
 * Every failure is a {@link TorsError} carrying a stable {@link TorsErrorCode}.
 */

export { TorsError, type TorsErrorCode } from "./errors.js";
export {
  LOG_RULES_ALL,
  LOG_RULES_DEFAULT,
  PII_DEFAULT_SALT,
  PII_RULES_ALL,
  PII_RULES_DEFAULT,
  PII_RULES_STRUCTURED,
  REDACTOR_DEFAULT_SALT,
  SECRETS_DEFAULT_SALT,
  SECRET_RULES_ALL,
  SECRET_RULES_DEFAULT,
  VERSION,
  type LogRuleName,
  type PiiRuleName,
  type SecretRuleName,
} from "./constants.js";
export {
  foldWithOffsets,
  hasVisibleInk,
  scrubLogText,
  scrubPii,
  scrubPiiReport,
  scrubSecrets,
  scrubSecretsReport,
  stripInvisible,
  unfoldSpans,
  version,
  type FoldMode,
  type LogRules,
  type SecretRules,
  type StripMode,
} from "./functions.js";
export { Replace, Rule, Seg } from "./builders.js";
export type {
  AnchorName,
  BoundaryName,
  BoundarySpec,
  BuiltinRuleSpec,
  BuiltinSpec,
  CharsetName,
  CharsetSpec,
  ContextRuleSpec,
  CustomCharset,
  DelimitedSegment,
  ExcludeBoundary,
  KeyMatchName,
  KvRuleSpec,
  LiteralSegment,
  PrefixRuleSpec,
  QuoteModeName,
  RedactTargetName,
  RepeatSegment,
  ReplaceSpec,
  RuleSpec,
  RunSegment,
  SegmentRuleSpec,
  SegmentSpec,
  ValidatorName,
} from "./builders.js";
export {
  CompiledKeyMatcher,
  CompiledRedactor,
  type KeyMatcherOptions,
  type RedactorOptions,
} from "./redactor.js";
export type {
  CompiledSpan,
  FoldedText,
  PiiReport,
  RedactorReport,
  RedactorSpan,
  SecretReport,
  SpanCoordinates,
  SpanInput,
  SpanObject,
} from "./types.js";
