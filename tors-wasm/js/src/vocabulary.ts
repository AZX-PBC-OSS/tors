/**
 * The closed-vocabulary tables the package's TypeScript literal unions derive from.
 *
 * Internal module: its runtime tables are not re-exported from the package entry
 * points, while the public types are re-exported through the modules that own
 * them. The JavaScript suite compares every table here against the compiled
 * module's `parity_tables_json` hook, so the public type unions cannot drift from
 * the crate's authoritative tables, and importing this module loads no WebAssembly.
 */

/** The named character classes, in the crate's documentation order. */
export const CHARSET_NAMES = [
  "alnum",
  "alpha",
  "digits",
  "hex",
  "upper_alnum",
  "token",
  "token_dot",
  "base64",
  "path_seg",
  "non_ws_delim",
] as const;

/** The named text boundaries, in the crate's documentation order. */
export const BOUNDARY_NAMES = ["none", "word", "token"] as const;

/** The validators, in the crate's documentation order. */
export const VALIDATOR_NAMES = [
  "luhn",
  "iban_mod97",
  "ipv4",
  "us_ssn",
  "us_aba_routing",
  "us_npi_luhn",
  "has_digit",
  "geo_coordinates",
  "calendar_date",
] as const;

/** The key-match modes, in the crate's documentation order. */
export const KEY_MATCH_NAMES = ["exact", "segment", "substring"] as const;

/** The key anchors, in the crate's documentation order. */
export const ANCHOR_NAMES = ["query", "conninfo", "json", "header"] as const;

/** The quote modes, in the crate's documentation order. */
export const QUOTE_MODE_NAMES = [
  "single",
  "double",
  "json_escaped",
  "libpq_single",
  "unquoted",
] as const;

/** The redaction targets, in the crate's documentation order. */
export const REDACT_TARGET_NAMES = ["value", "full"] as const;

/** The key case-folding alphabets, in the crate's documentation order. */
export const KEY_CASE_FOLD_NAMES = ["ascii", "unicode"] as const;

/** The log rule preset names, in the crate's documentation order. */
export const LOG_RULE_PRESET_NAMES = ["default", "all"] as const;

/** The secret rule preset names, in the crate's documentation order. */
export const SECRET_RULE_PRESET_NAMES = ["default", "all"] as const;

/** The PII rule preset names, in the crate's documentation order. */
export const PII_RULE_PRESET_NAMES = ["default", "structured", "all"] as const;

/** The rule schema's `kind` discriminants, in the crate's documentation order. */
export const RULE_KIND_NAMES = [
  "builtin",
  "prefix",
  "segment",
  "context",
  "kv",
  "literals",
  "url",
] as const;

/** The segment schema's `kind` discriminants, in the crate's documentation order. */
export const SEGMENT_KIND_NAMES = ["literal", "run", "delimited", "repeat"] as const;

/** The replacement descriptor's `mode` discriminants, in the crate's documentation order. */
export const REPLACE_MODE_NAMES = ["literal", "template", "token", "drop", "mask_capture"] as const;

/** The limit-overflow actions, in the crate's documentation order. */
export const LIMIT_POLICY_NAMES = ["throw", "redact"] as const;

/** The key-matcher limit-overflow actions, in the crate's documentation order. */
export const KEY_MATCHER_LIMIT_POLICY_NAMES = ["throw", "match"] as const;

/** The storage-safe strip modes, in the crate's documentation order. */
export const STRIP_MODE_NAMES = ["renderless", "default_ignorable", "minimal"] as const;

/** The control-scrub modes, in the crate's documentation order. */
export const CONTROL_MODE_NAMES = ["c0", "nonprintable"] as const;

/** The control-scrub replacements, in the crate's documentation order. */
export const CONTROL_REPLACEMENT_NAMES = [" ", ""] as const;

/** The redactor fold modes, in the crate's documentation order. */
export const FOLD_MODE_NAMES = [
  "nfkc_invisible",
  "nfkc_default_ignorable",
  "nfkc_renderless",
  "renderless",
  "default_ignorable",
  "minimal",
  "ascii_printable",
] as const;

/** The search-capable fold modes, in the crate's documentation order. */
export const FOLD_WITH_OFFSETS_MODE_NAMES = [
  ...FOLD_MODE_NAMES,
  "compact_alnum",
] as const;

/** A named character class. */
export type CharsetName = (typeof CHARSET_NAMES)[number];

/** A named text boundary. */
export type BoundaryName = (typeof BOUNDARY_NAMES)[number];

/** A check a match's captured text must pass. */
export type ValidatorName = (typeof VALIDATOR_NAMES)[number];

/** How a `kv` rule's configured key relates to the key path before the delimiter. */
export type KeyMatchName = (typeof KEY_MATCH_NAMES)[number];

/** Where a `kv` rule's key may start. */
export type AnchorName = (typeof ANCHOR_NAMES)[number];

/** How a `kv` rule's value is quoted. */
export type QuoteModeName = (typeof QUOTE_MODE_NAMES)[number];

/** What a `context` rule redacts: the value alone, or the phrase and value. */
export type RedactTargetName = (typeof REDACT_TARGET_NAMES)[number];

/**
 * How a `kv` rule's key lookup, and a compiled key matcher, fold case.
 *
 * It lives beside the rule vocabulary so both the builders module and the compiled
 * key matcher spell one definition and `@azx-pbc/tors/builders` stays free of the
 * WASM loader.
 */
export type KeyCaseFold = (typeof KEY_CASE_FOLD_NAMES)[number];

/**
 * A log rule preset name: the whole `LOG_RULES_DEFAULT` or `LOG_RULES_ALL`
 * family selected as ONE built-in rule.
 */
export type LogRulePreset = (typeof LOG_RULE_PRESET_NAMES)[number];

/** A secret rule preset name: `SECRET_RULES_DEFAULT` or `SECRET_RULES_ALL`. */
export type SecretRulePreset = (typeof SECRET_RULE_PRESET_NAMES)[number];

/** A PII rule preset name: `PII_RULES_DEFAULT`, `PII_RULES_STRUCTURED`, or `PII_RULES_ALL`. */
export type PiiRulePreset = (typeof PII_RULE_PRESET_NAMES)[number];

/** A rule schema `kind` discriminant. */
export type RuleKind = (typeof RULE_KIND_NAMES)[number];

/** A segment schema `kind` discriminant. */
export type SegmentKind = (typeof SEGMENT_KIND_NAMES)[number];

/** A replacement-descriptor `mode` discriminant. */
export type ReplaceMode = (typeof REPLACE_MODE_NAMES)[number];

/** What a scan past a limit does: refuse, or answer fail-closed. */
export type LimitExceededAction = (typeof LIMIT_POLICY_NAMES)[number];

/**
 * What a compiled key matcher answers for a key past its input cap: refuse, or fail
 * closed. `"match"` fails closed for `isSensitive` only; `matchingKey` still refuses,
 * because a matched key name cannot be fabricated from a key nobody scanned.
 */
export type KeyMatcherLimitExceededAction =
  (typeof KEY_MATCHER_LIMIT_POLICY_NAMES)[number];

/** A table mode `stripInvisible` deletes under. */
export type StripMode = (typeof STRIP_MODE_NAMES)[number];

/** A mode `stripControls` scrubs under. */
export type ControlMode = (typeof CONTROL_MODE_NAMES)[number];

/** What a scrubbed control run becomes: one ASCII space (the default) or nothing. */
export type ControlReplacement = (typeof CONTROL_REPLACEMENT_NAMES)[number];

/**
 * A mode `foldWithOffsets` folds under.
 *
 * `nfkc_invisible`, `nfkc_default_ignorable`, and `nfkc_renderless` normalize each scalar
 * to NFKC: `nfkc_invisible` drops the `minimal` set, `nfkc_default_ignorable` drops the
 * Unicode `Default_Ignorable_Code_Point` ranges while preserving ASCII whitespace and
 * controls, and `nfkc_renderless` drops everything that renders nothing plus literal
 * `U+FFFD` and folds the Turkish dotted/dotless I to `i`. The four table modes only delete
 * scalars.
 */
export type FoldMode = (typeof FOLD_MODE_NAMES)[number];

/**
 * The modes `foldWithOffsets` accepts: {@link FoldMode} plus `compact_alnum`.
 *
 * `compact_alnum` is a separate non-normalizing search mode that keeps only Unicode
 * letters and decimal digits, dropping punctuation, whitespace, marks, and other numbers.
 * It performs no NFKC normalization (fullwidth `ＡＢＣ` stays fullwidth and `Nl` Roman
 * numerals like `Ⅰ` are dropped rather than normalized). Because deleting punctuation has
 * no meaning for the redactor's folded lanes, it is not part of {@link FoldMode}. Every
 * `FoldMode` value is a valid `FoldWithOffsetsMode`.
 */
export type FoldWithOffsetsMode = (typeof FOLD_WITH_OFFSETS_MODE_NAMES)[number];
