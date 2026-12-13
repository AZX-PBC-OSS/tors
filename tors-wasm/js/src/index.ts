/**
 * Public entry point of `@azx-pbc/tors` for Node and Bun.
 *
 * Constants and builders load without WebAssembly; the WASM module instantiates lazily
 * on the first engine call, and every failure raises a {@link TorsError}.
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
  stripControls,
  stripInvisible,
  stripUnstorable,
  unfoldSpans,
  version,
  type ControlMode,
  type FoldMode,
  type LogRules,
  type ScrubLimitOptions,
  type ScrubReportLimitOptions,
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
  KeyCaseFold,
  KeyMatchName,
  KvRuleSpec,
  LiteralSegment,
  LiteralsRuleSpec,
  LogRulePreset,
  PiiRulePreset,
  PrefixRuleSpec,
  QuoteModeName,
  RedactTargetName,
  RepeatSegment,
  ReplaceSpec,
  RuleAllowlistOptions,
  RuleBaseOptions,
  RulePolicyOptions,
  RuleSpec,
  RunSegment,
  SecretRulePreset,
  SegmentRuleSpec,
  SegmentSpec,
  ValidatorName,
} from "./builders.js";
export {
  CompiledKeyMatcher,
  CompiledRedactor,
  type FoldedFindSpansOptions,
  type KeyMatcherOptions,
  type RedactorOptions,
} from "./redactor.js";
export type {
  CompiledSpan,
  FoldedText,
  LimitExceededAction,
  PiiReport,
  RedactorReport,
  RedactorSpan,
  SecretReport,
  SpanCoordinates,
  SpanInput,
  SpanObject,
} from "./types.js";
