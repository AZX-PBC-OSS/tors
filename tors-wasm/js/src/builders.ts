/**
 * Typed builders for the portable rule spec `CompiledRedactor` compiles.
 *
 * The spec is the JSON document `tors.CompiledRedactor` takes as a Python mapping,
 * so a rule built here and the identical literal mapping are interchangeable: the
 * builders assemble that document with builder-layer guards on argument shapes and
 * closed option bags (throwing `TorsError("invalid_spec")` on unknown keys), while
 * the engine validates grammar and semantic rules at compile time. Every key keeps
 * the schema's snake_case spelling, which is what makes a spec portable between
 * Python and TypeScript unchanged.
 *
 * ```ts
 * import { CompiledRedactor } from "@azx-pbc/tors";
 * import { Rule, Seg, Replace } from "@azx-pbc/tors/builders";
 *
 * using redactor = CompiledRedactor.fromRules([
 *   Rule.prefix("hold_token", ["sk-", "pk-"], {
 *     minTail: 7,
 *     tailCharset: "token_dot",
 *     replace: Replace.maskCapture(),
 *   }),
 *   Rule.context(
 *     "dob",
 *     ["dob"],
 *     [Seg.digits(2), Seg.literal("/"), Seg.digits(2), Seg.literal("/"), Seg.digits(4)],
 *     { validator: "calendar_date" },
 *   ),
 * ]);
 * ```
 *
 * This module imports nothing that loads the compiled module: a caller can build
 * specs, and serialize them for a Python service, without instantiating WebAssembly.
 * The builders are pure data constructors with builder-layer guards: sequence
 * arguments must be arrays (never a bare string, which would otherwise become a
 * list of single-character entries), option bags must be plain objects, and every
 * option bag is closed so unknown keys throw `TorsError("invalid_spec")` right
 * away while grammar and semantic validation runs in the engine at compile time.
 */

import { assertKnownOptionKeys, assertObject, optionalOptions, rejection } from "./errors.js";
import type { LogRuleName, PiiRuleName, SecretRuleName } from "./constants.js";

// --- the spec vocabulary --------------------------------------------------

/** A named character class. */
export type CharsetName =
  | "alnum"
  | "alpha"
  | "base64"
  | "digits"
  | "hex"
  | "non_ws_delim"
  | "path_seg"
  | "token"
  | "token_dot"
  | "upper_alnum";

/** A caller-defined ASCII character class. */
export interface CustomCharset {
  /** The class's members: non-empty ASCII. */
  readonly chars: string;
}

/** A character class: a name, or a set of ASCII characters. */
export type CharsetSpec = CharsetName | CustomCharset;

/** A named text boundary. */
export type BoundaryName = "none" | "token" | "word";

/** A boundary that excludes a character class. */
export interface ExcludeBoundary {
  readonly exclude: CharsetSpec;
}

/** A boundary: a name, or a class the anchor must not be in. */
export type BoundarySpec = BoundaryName | ExcludeBoundary;

/** A check a match's captured text must pass. */
export type ValidatorName =
  | "calendar_date"
  | "geo_coordinates"
  | "has_digit"
  | "iban_mod97"
  | "ipv4"
  | "luhn"
  | "us_aba_routing"
  | "us_npi_luhn"
  | "us_ssn";

/** How a `kv` rule's configured key relates to the key path before the delimiter. */
export type KeyMatchName = "exact" | "segment" | "substring";

/** Where a `kv` rule's key may start. */
export type AnchorName = "conninfo" | "header" | "json" | "query";

/** How a `kv` rule's value is quoted. */
export type QuoteModeName = "double" | "json_escaped" | "libpq_single" | "single" | "unquoted";

/** What a `context` rule redacts: the value alone, or the phrase and value. */
export type RedactTargetName = "full" | "value";

/**
 * How a `kv` rule's key lookup, and a compiled key matcher, fold case.
 *
 * It lives here, beside the rule vocabulary, so both the builders module and the
 * compiled key matcher spell one definition and `@azx-pbc/tors/builders` stays free of
 * the WASM loader.
 */
export type KeyCaseFold = "ascii" | "unicode";

/**
 * A log rule preset name: the whole `LOG_RULES_DEFAULT` or `LOG_RULES_ALL`
 * family selected as ONE built-in rule.
 */
export type LogRulePreset = "default" | "all";

/** A secret rule preset name: `SECRET_RULES_DEFAULT` or `SECRET_RULES_ALL`. */
export type SecretRulePreset = "default" | "all";

/** A PII rule preset name: `PII_RULES_DEFAULT`, `PII_RULES_STRUCTURED`, or `PII_RULES_ALL`. */
export type PiiRulePreset = "default" | "structured" | "all";

/**
 * A built-in rule the engine already knows: one named rule, or a namespace
 * preset that selects a whole rule family as one built-in rule.
 */
export type BuiltinSpec =
  | `log:${LogRuleName | LogRulePreset}`
  | `secret:${SecretRuleName | SecretRulePreset}`
  | `pii:${PiiRuleName | PiiRulePreset}`;

/** A rule's replacement: a literal string, or a descriptor. */
export type ReplaceSpec =
  | string
  | { readonly mode: "literal"; readonly value: string }
  | { readonly mode: "template"; readonly template: string }
  | { readonly mode: "token"; readonly prefix?: string | null }
  | { readonly mode: "drop" }
  | { readonly mode: "mask_capture"; readonly mask?: string };

/** A fixed string, optionally matched case-insensitively. */
export interface LiteralSegment {
  readonly kind: "literal";
  readonly value: string;
  readonly case_insensitive?: boolean;
  readonly capture?: boolean;
}

/** A run of characters from `charset`. */
export interface RunSegment {
  readonly kind: "run";
  readonly charset: CharsetSpec;
  readonly min?: number;
  readonly max?: number | null;
  /**
   * Whether the run consumes as much as `max` allows. A non-maximal run consumes
   * exactly `min`, which is what makes a fixed-width field deterministic.
   */
  readonly maximal?: boolean;
  readonly capture?: boolean;
}

/** `part (delim part)*`, with an optional trailing delimiter. */
export interface DelimitedSegment {
  readonly kind: "delimited";
  readonly delim: string;
  readonly charset: CharsetSpec;
  readonly min_parts?: number;
  readonly max_parts?: number | null;
  readonly min_part_len?: number;
  readonly max_part_len?: number | null;
  readonly trailing_delim?: boolean;
  readonly capture?: boolean;
}

/** A bounded repetition of `item`, separated by `sep`. */
export interface RepeatSegment {
  readonly kind: "repeat";
  readonly item: SegmentSpec;
  readonly min?: number;
  readonly max: number;
  readonly sep?: string | null;
  readonly capture?: boolean;
}

/** One value segment of a `segment` or `context` rule. */
export type SegmentSpec = LiteralSegment | RunSegment | DelimitedSegment | RepeatSegment;

/** The fields every rule kind carries: its name, its place in the pipeline, and how it replaces. */
interface RuleBase {
  readonly name: string;
  readonly label?: string | null;
  readonly priority?: number;
  /** The staging slot: `0`..`3`, scanned in order. */
  readonly stage?: number;
  readonly replace?: ReplaceSpec | null;
}

/** The fields a rule the engine compiles itself adds to {@link RuleBase}. */
interface RuleCommon extends RuleBase {
  /** A check the match's captured text must pass to be redacted. */
  readonly validator?: ValidatorName | null;
  /**
   * Values a match may start with without being redacted. On
   * `log:api_key_headers` and `log:auth_headers_strict`, a prefix matching the
   * whole candidate splits bare comma-OWS list elements so non-exempt elements
   * are still redacted, while quoted values, frame-led bare values, and
   * leading `#auth-param` lists stay atomic. On every `log:*` builtin lane,
   * allowlists judge each emitted candidate span of a serialized multi-value
   * header array (credential-only for known-scheme auth lanes, element content
   * for whole-element lanes; a prose element or bare-led comma list can emit
   * more than one span).
   */
  readonly allow_prefixes?: readonly string[];
  /** Whole values that are not redacted. */
  readonly allow_exact?: readonly string[];
  /** Whether the allowlists compare under ASCII case folding. */
  readonly allow_case_insensitive?: boolean;
}

/**
 * A rule's exemption lists: values whose matches are not redacted.
 *
 * Every rule kind carries them, built-in rules included, because they filter that
 * rule's own matches. `allowCaseInsensitive` folds the comparison by ASCII case only,
 * the RFC 9110 auth-scheme vocabulary's rule (`Bearer`, `bAsIc`, `Token`).
 */
export interface RuleAllowlistOptions extends RuleBaseOptions {
  /**
   * Values a match may start with without being redacted. On
   * `log:api_key_headers` and `log:auth_headers_strict`, a prefix matching the
   * whole candidate splits bare comma-OWS list elements so non-exempt elements
   * are still redacted, while quoted values, frame-led bare values, and
   * leading `#auth-param` lists stay atomic. On every `log:*` builtin lane,
   * allowlists judge each emitted candidate span of a serialized multi-value
   * header array (credential-only for known-scheme auth lanes, element content
   * for whole-element lanes; a prose element or bare-led comma list can emit
   * more than one span).
   */
  readonly allowPrefixes?: readonly string[];
  /** Whole values that are not redacted. */
  readonly allowExact?: readonly string[];
  /** Compare the allowlists under ASCII case folding. Absent means `false`. */
  readonly allowCaseInsensitive?: boolean;
}

/**
 * One built-in rule, compiled atomically as `log:<rule>`, `secret:<rule>` or
 * `pii:<rule>`, or as a namespace preset (`log:default`, `log:all`,
 * `secret:default`, `secret:all`, `pii:default`, `pii:structured`,
 * `pii:all`).
 *
 * A preset selects a whole rule family as ONE rule: it counts once against the
 * rule budget, names every match with this rule's `name`/`label`, and applies
 * this rule's allowlists and replacement to each match. An invented alias is
 * an `invalid_rule` refusal.
 *
 * A built-in rule carries no `validator`: the engine compiles the built-in rule set and
 * refuses a spec that sets one, so the type does not offer it. Its allowlists still
 * apply, because they filter the built-in rule's own matches. On every `log:*` builtin
 * lane, allowlists judge each emitted candidate span of a serialized multi-value
 * header array (credential-only for known-scheme auth lanes, element content for
 * whole-element lanes; a prose element or bare-led comma list can emit more than one
 * span).
 */
export interface BuiltinRuleSpec extends Omit<RuleCommon, "validator"> {
  readonly kind: "builtin";
  readonly builtin: BuiltinSpec;
}

/** A marker prefix plus a charset-bounded tail. */
export interface PrefixRuleSpec extends RuleCommon {
  readonly kind: "prefix";
  readonly prefixes: readonly string[];
  readonly min_tail?: number;
  readonly max_tail?: number | null;
  readonly maximal?: boolean;
  readonly tail_charset?: CharsetSpec;
  readonly case_insensitive?: boolean;
  readonly left_boundary?: BoundarySpec;
  readonly right_boundary?: BoundarySpec;
  readonly escape_carveouts?: boolean;
}

/** A bounded sequence of value segments. */
export interface SegmentRuleSpec extends RuleCommon {
  readonly kind: "segment";
  readonly segments: readonly SegmentSpec[];
  readonly case_insensitive?: boolean;
  readonly left_boundary?: BoundarySpec;
  readonly right_boundary?: BoundarySpec;
}

/** A runtime set of literal strings, matched by one automaton. */
export interface LiteralsRuleSpec extends RuleCommon {
  readonly kind: "literals";
  readonly literals: readonly string[];
  /** Fold ASCII letters only while matching. Absent means `false`. */
  readonly case_insensitive?: boolean;
  readonly left_boundary?: BoundarySpec;
  readonly right_boundary?: BoundarySpec;
}

/** A trigger phrase, a horizontal separator, and a value. */
export interface ContextRuleSpec extends RuleCommon {
  readonly kind: "context";
  readonly phrases: readonly string[];
  readonly value_segments: readonly SegmentSpec[];
  readonly sep_chars?: string;
  readonly max_sep_bytes?: number;
  readonly case_insensitive?: boolean;
  readonly left_boundary?: BoundarySpec;
  readonly right_boundary?: BoundarySpec;
  readonly redact_target?: RedactTargetName;
}

/** A `key = value` shape over `=`/`:` delimiters. */
export interface KvRuleSpec extends RuleCommon {
  readonly kind: "kv";
  readonly keys: readonly string[];
  readonly key_match?: KeyMatchName;
  readonly separators?: string;
  readonly anchors?: readonly AnchorName[];
  readonly allow_spaces?: boolean;
  readonly quote_modes?: readonly QuoteModeName[];
  readonly case_insensitive?: boolean;
  /**
   * Treat an ASCII camelCase boundary as a separator while resolving the key.
   * `"segment"` key matching only. Absent means `false`.
   */
  readonly split_camel_case?: boolean;
  /**
   * Treat every `separators` byte as the same separator while resolving the key:
   * in `"exact"` mode (the default) `"api_key"` matches whole-key spellings such
   * as `api-key` and `api.key`, while prefix-separated spellings such as
   * `x-api-key` or `x.api.key` require `key_match: "segment"` (a preceding
   * `.`, `_`, or `-` byte stays inside the exact-mode key word). `"exact"` and
   * `"segment"` key matching, with non-empty `separators`. Absent means `false`.
   */
  readonly separator_equivalence?: boolean;
  /**
   * Which case-folding alphabet the key comparison uses. Absent means `"ascii"`;
   * `"unicode"` with `case_insensitive: false` is refused.
   */
  readonly case_fold?: KeyCaseFold;
  readonly preserve_key?: boolean;
}

/**
 * A whole RFC 3986 ASCII URL token whose scheme is in `schemes`.
 *
 * The match is the whole URL from the scheme's first byte through its path, query
 * and fragment, so a URL is redacted or exempted as one token. `schemes` is
 * `1..=32` RFC 3986 scheme spellings (at most 64 ASCII bytes each), matched
 * ASCII-case-insensitively, and defaults to `["http", "https"]`. `allow_hosts`
 * names up to 128 hosts whose URL tokens stay in the clear.
 *
 * A whole URL token has no capture, and no generic validator asks a question about
 * one, so this spec carries no `validator`: the engine refuses one on a `url` rule,
 * as it refuses `Replace.maskCapture()`.
 */
export interface UrlRuleSpec extends Omit<RuleCommon, "validator"> {
  readonly kind: "url";
  readonly schemes?: readonly string[];
  readonly allow_hosts?: readonly string[];
}

/** One rule in a compiled redactor's spec. */
export type RuleSpec =
  | BuiltinRuleSpec
  | PrefixRuleSpec
  | SegmentRuleSpec
  | LiteralsRuleSpec
  | ContextRuleSpec
  | KvRuleSpec
  | UrlRuleSpec;

// --- the sequence guard ---------------------------------------------------

/**
 * Copy a builder's sequence argument, refusing anything that is not an array.
 *
 * A bare string is the trap this guard exists for: `str` satisfies `Sequence[str]` in
 * Python and a string indexes in JavaScript, so `Rule.prefix("p", "sk-")` would emit
 * a rule whose prefixes are the single characters `s`, `k`, `-` — a rule that scans
 * different text than the caller meant, and silently. The engine refuses that value in
 * the direct mapping schema, so the builders refuse it too, or the two spellings stop
 * being interchangeable. The copy also keeps a later mutation of the caller's array
 * out of an already-built spec.
 */
function sequence<T>(values: readonly T[], argument: string, noun: string): readonly T[] {
  if (!Array.isArray(values)) {
    const detail =
      typeof values === "string"
        ? "a bare string would become one entry per character, so wrap it in an array"
        : "wrap it in an array";
    throw rejection(
      "invalid_argument",
      `${argument} must be a list of ${noun}, not a ${typeof values}: ${detail}`,
    );
  }
  return [...values];
}

// --- the builders ---------------------------------------------------------

/** Options accepted by {@link Seg.literal}. */
export interface LiteralSegmentOptions {
  readonly caseInsensitive?: boolean;
  readonly capture?: boolean;
}

/** Options accepted by {@link Seg.run}. */
export interface RunSegmentOptions {
  readonly min?: number;
  readonly max?: number | null;
  readonly maximal?: boolean;
  readonly capture?: boolean;
}

/** Options accepted by {@link Seg.digits}. */
export interface DigitsSegmentOptions {
  readonly capture?: boolean;
}

/** Options accepted by {@link Seg.delimited}. */
export interface DelimitedSegmentOptions {
  readonly minParts?: number;
  readonly maxParts?: number | null;
  readonly minPartLen?: number;
  readonly maxPartLen?: number | null;
  readonly trailingDelim?: boolean;
  readonly capture?: boolean;
}

/** Options accepted by {@link Seg.repeat}. */
export interface RepeatSegmentOptions {
  readonly min: number;
  readonly max: number;
  readonly sep?: string | null;
  readonly capture?: boolean;
}

const LITERAL_SEGMENT_OPTION_KEYS: Readonly<Record<keyof LiteralSegmentOptions, true>> = {
  caseInsensitive: true,
  capture: true,
};

const RUN_SEGMENT_OPTION_KEYS: Readonly<Record<keyof RunSegmentOptions, true>> = {
  min: true,
  max: true,
  maximal: true,
  capture: true,
};

const DIGITS_SEGMENT_OPTION_KEYS: Readonly<Record<keyof DigitsSegmentOptions, true>> = {
  capture: true,
};

const DELIMITED_SEGMENT_OPTION_KEYS: Readonly<Record<keyof DelimitedSegmentOptions, true>> = {
  minParts: true,
  maxParts: true,
  minPartLen: true,
  maxPartLen: true,
  trailingDelim: true,
  capture: true,
};

const REPEAT_SEGMENT_OPTION_KEYS: Readonly<Record<keyof RepeatSegmentOptions, true>> = {
  min: true,
  max: true,
  sep: true,
  capture: true,
};

/** Builders for one `segment`/`context` value segment. */
export const Seg = {
  /** A fixed string. */
  literal(value: string, options?: LiteralSegmentOptions | null): LiteralSegment {
    const opts = optionalOptions(options);
    assertKnownOptionKeys(opts, LITERAL_SEGMENT_OPTION_KEYS, "Seg.literal", "invalid_spec");
    return {
      kind: "literal",
      value,
      case_insensitive: opts.caseInsensitive ?? false,
      capture: opts.capture ?? false,
    };
  },

  /**
   * A run of characters from `charset`.
   *
   * `maximal` (the default) consumes the whole run, up to `max`; `false` consumes
   * exactly `min`.
   */
  run(charset: CharsetSpec, options?: RunSegmentOptions | null): RunSegment {
    const opts = optionalOptions(options);
    assertKnownOptionKeys(opts, RUN_SEGMENT_OPTION_KEYS, "Seg.run", "invalid_spec");
    return {
      kind: "run",
      charset,
      min: opts.min ?? 1,
      max: opts.max ?? null,
      maximal: opts.maximal ?? true,
      capture: opts.capture ?? false,
    };
  },

  /**
   * A decimal digit run: sugar for {@link Seg.run} with the `"digits"` charset.
   *
   * Note the sugar's own rule: passing `max` makes the run fixed-width at `min`
   * (`maximal: false`), so `Seg.digits(6, 10)` means "exactly six digits", not "six to
   * ten". For a maximal run capped at `max`, spell `Seg.run("digits", { min: 6, max: 10 })`.
   */
  digits(min: number, max?: number | null, options?: DigitsSegmentOptions | null): RunSegment {
    const opts = optionalOptions(options);
    assertKnownOptionKeys(opts, DIGITS_SEGMENT_OPTION_KEYS, "Seg.digits", "invalid_spec");
    return {
      kind: "run",
      charset: "digits",
      min,
      max: max ?? null,
      maximal: max === undefined || max === null,
      capture: opts.capture ?? false,
    };
  },

  /** `part (delim part)*`, with an optional trailing delimiter. */
  delimited(
    delim: string,
    charset: CharsetSpec,
    options?: DelimitedSegmentOptions | null,
  ): DelimitedSegment {
    const opts = optionalOptions(options);
    assertKnownOptionKeys(opts, DELIMITED_SEGMENT_OPTION_KEYS, "Seg.delimited", "invalid_spec");
    return {
      kind: "delimited",
      delim,
      charset,
      min_parts: opts.minParts ?? 1,
      max_parts: opts.maxParts ?? null,
      min_part_len: opts.minPartLen ?? 1,
      max_part_len: opts.maxPartLen ?? null,
      trailing_delim: opts.trailingDelim ?? false,
      capture: opts.capture ?? false,
    };
  },

  /** A bounded repetition of `item`, separated by `sep`. */
  repeat(item: SegmentSpec, options: RepeatSegmentOptions): RepeatSegment {
    assertObject(options, "options");
    assertKnownOptionKeys(options, REPEAT_SEGMENT_OPTION_KEYS, "Seg.repeat", "invalid_spec");
    return {
      kind: "repeat",
      item,
      min: options.min,
      max: options.max,
      sep: options.sep ?? null,
      capture: options.capture ?? false,
    };
  },
} as const;

/** Builders for one rule's `replace` descriptor. */
export const Replace = {
  /** Replace the match with a fixed string. */
  literal(value: string): ReplaceSpec {
    return { mode: "literal", value };
  },

  /** Replace the match with a template over `{label}` and `{rule}`. */
  template(template: string): ReplaceSpec {
    return { mode: "template", template };
  },

  /** Replace the match with `<prefix>~<sha256 prefix>`, so equal matches stay equal. */
  token(prefix?: string | null): ReplaceSpec {
    return { mode: "token", prefix: prefix ?? null };
  },

  /** Delete the match. */
  drop(): ReplaceSpec {
    return { mode: "drop" };
  },

  /** Preserve the match's frame and replace only its captured value. */
  maskCapture(mask = "***"): ReplaceSpec {
    return { mode: "mask_capture", mask };
  },
} as const;

/** Common placement and replacement options shared by every rule builder. */
export interface RuleBaseOptions {
  readonly label?: string | null;
  readonly priority?: number;
  readonly stage?: number;
  readonly replace?: ReplaceSpec | null;
}

/** Policy and allowlist options shared by engine-compiled rule builders. */
export interface RulePolicyOptions extends RuleAllowlistOptions {
  readonly validator?: ValidatorName | null;
}

/** The `replace` and policy fields every engine-compiled rule kind shares. */
function policy(options: RulePolicyOptions) {
  return {
    validator: options.validator ?? null,
    ...allowlist(options),
    ...placement(options),
  };
}

/** The exemption and replacement fields a rule that carries no validator emits. */
function validatorlessFields(options: RuleAllowlistOptions) {
  return { ...allowlist(options), ...placement(options) };
}

/** The exemption fields every rule kind emits, in the schema's own spelling. */
function allowlist(options: RuleAllowlistOptions) {
  return {
    allow_prefixes: sequence(options.allowPrefixes ?? [], "allowPrefixes", "strings"),
    allow_exact: sequence(options.allowExact ?? [], "allowExact", "strings"),
    allow_case_insensitive:
      options.allowCaseInsensitive === undefined ? false : options.allowCaseInsensitive,
  };
}

/** Where a rule sits in the pipeline, and how it replaces. */
function placement(options: RuleBaseOptions) {
  return {
    label: options.label ?? null,
    priority: options.priority ?? 0,
    stage: options.stage ?? 0,
    replace: options.replace ?? null,
  };
}

/** Options accepted by {@link Rule.builtin}. */
export type BuiltinRuleOptions = RuleAllowlistOptions;

/** Options accepted by {@link Rule.prefix}. */
export interface PrefixRuleOptions extends RulePolicyOptions {
  readonly minTail?: number;
  readonly maxTail?: number | null;
  readonly maximal?: boolean;
  readonly tailCharset?: CharsetSpec;
  readonly caseInsensitive?: boolean;
  readonly leftBoundary?: BoundarySpec;
  readonly rightBoundary?: BoundarySpec;
  readonly escapeCarveouts?: boolean;
}

/** Options accepted by {@link Rule.segment}. */
export interface SegmentRuleOptions extends RulePolicyOptions {
  readonly caseInsensitive?: boolean;
  readonly leftBoundary?: BoundarySpec;
  readonly rightBoundary?: BoundarySpec;
}

/** Options accepted by {@link Rule.context}. */
export interface ContextRuleOptions extends RulePolicyOptions {
  readonly sepChars?: string;
  readonly maxSepBytes?: number;
  readonly caseInsensitive?: boolean;
  readonly leftBoundary?: BoundarySpec;
  readonly rightBoundary?: BoundarySpec;
  readonly redactTarget?: RedactTargetName;
}

/** Options accepted by {@link Rule.literals}. */
export interface LiteralsRuleOptions extends RulePolicyOptions {
  /** Fold ASCII letters only while matching. Absent means `false`. */
  readonly caseInsensitive?: boolean;
  readonly leftBoundary?: BoundarySpec;
  readonly rightBoundary?: BoundarySpec;
}

/** Options accepted by {@link Rule.kv}. */
export interface KvRuleOptions extends RulePolicyOptions {
  readonly keyMatch?: KeyMatchName;
  readonly separators?: string;
  readonly anchors?: readonly AnchorName[];
  readonly allowSpaces?: boolean;
  readonly quoteModes?: readonly QuoteModeName[];
  readonly caseInsensitive?: boolean;
  readonly splitCamelCase?: boolean;
  /**
   * Treat every `separators` byte as the same separator while resolving the
   * key: in `"exact"` mode (the default) `"api_key"` matches whole-key
   * spellings (`api-key`, `api.key`), while prefix-separated spellings
   * (`x-api-key`, `x.api.key`) require `keyMatch: "segment"` (a preceding
   * `.`, `_`, or `-` byte stays inside the exact-mode key word). Valid in
   * `"exact"` and `"segment"` mode with non-empty `separators`.
   */
  readonly separatorEquivalence?: boolean;
  readonly caseFold?: KeyCaseFold;
  readonly preserveKey?: boolean;
}

const BUILTIN_RULE_OPTION_KEYS: Readonly<Record<keyof BuiltinRuleOptions, true>> = {
  label: true,
  priority: true,
  stage: true,
  replace: true,
  allowPrefixes: true,
  allowExact: true,
  allowCaseInsensitive: true,
};

const RULE_POLICY_OPTION_KEYS: Readonly<Record<keyof RulePolicyOptions, true>> = {
  ...BUILTIN_RULE_OPTION_KEYS,
  validator: true,
};

const PREFIX_RULE_OPTION_KEYS: Readonly<Record<keyof PrefixRuleOptions, true>> = {
  ...RULE_POLICY_OPTION_KEYS,
  minTail: true,
  maxTail: true,
  maximal: true,
  tailCharset: true,
  caseInsensitive: true,
  leftBoundary: true,
  rightBoundary: true,
  escapeCarveouts: true,
};

const SEGMENT_RULE_OPTION_KEYS: Readonly<Record<keyof SegmentRuleOptions, true>> = {
  ...RULE_POLICY_OPTION_KEYS,
  caseInsensitive: true,
  leftBoundary: true,
  rightBoundary: true,
};

const CONTEXT_RULE_OPTION_KEYS: Readonly<Record<keyof ContextRuleOptions, true>> = {
  ...RULE_POLICY_OPTION_KEYS,
  sepChars: true,
  maxSepBytes: true,
  caseInsensitive: true,
  leftBoundary: true,
  rightBoundary: true,
  redactTarget: true,
};

const LITERALS_RULE_OPTION_KEYS: Readonly<Record<keyof LiteralsRuleOptions, true>> = {
  ...RULE_POLICY_OPTION_KEYS,
  caseInsensitive: true,
  leftBoundary: true,
  rightBoundary: true,
};

const KV_RULE_OPTION_KEYS: Readonly<Record<keyof KvRuleOptions, true>> = {
  ...RULE_POLICY_OPTION_KEYS,
  keyMatch: true,
  separators: true,
  anchors: true,
  allowSpaces: true,
  quoteModes: true,
  caseInsensitive: true,
  splitCamelCase: true,
  separatorEquivalence: true,
  caseFold: true,
  preserveKey: true,
};

/** Options accepted by {@link Rule.url}. */
export interface UrlRuleOptions extends RuleAllowlistOptions {
  /**
   * The RFC 3986 schemes the rule accepts: `1..=32` spellings of at most 64 ASCII
   * bytes each, matched case-insensitively. Absent means `["http", "https"]`; an
   * explicit `null` is refused rather than read as that default.
   */
  readonly schemes?: readonly string[];
  /**
   * Hosts whose URL tokens stay in the clear. An exact hostname (case-insensitive,
   * one optional trailing FQDN dot normalized), an IPv4 or IPv6 address compared by address value,
   * or a leading `*.domain` wildcard matching one or more subdomain labels and never
   * the bare domain. Absent means no exemptions; an explicit `null` is refused.
   */
  readonly allowHosts?: readonly string[];
}

const URL_RULE_OPTION_KEYS: Readonly<Record<keyof UrlRuleOptions, true>> = {
  ...BUILTIN_RULE_OPTION_KEYS,
  schemes: true,
  allowHosts: true,
};

/**
 * A `url` rule's list field: omission selects `fallback`, a bare string is the trap
 * {@link sequence} refuses, and an explicit `null` is refused rather than defaulted.
 *
 * `schemes` carries a documented default and `allowHosts` decides which hosts stay in
 * the clear, so neither may read a `null` as "omitted": a config value that failed to
 * load must be reported, not become a policy. `invalid_spec` is the code the engine
 * reports for the same document, so the builder and the literal mapping agree.
 */
function urlList(
  value: readonly string[] | null | undefined,
  argument: string,
  fallback: readonly string[],
): readonly string[] {
  if (value === undefined) {
    return [...fallback];
  }
  if (value === null) {
    throw rejection(
      "invalid_spec",
      `${argument} must be an array of strings, not null: omit the field to select its default`,
    );
  }
  return sequence(value, argument, "strings");
}

/**
 * Builders for one rule, one per rule kind.
 *
 * Each returns exactly the mapping `CompiledRedactor` accepts, so a rule built here
 * and the identical literal mapping compile to the same engine.
 */
export const Rule = {
  /**
   * One built-in rule atomically: `log:<rule>`, `secret:<rule>` or `pii:<rule>`,
   * or a namespace preset such as `log:all` that selects a whole family as one
   * rule.
   */
  builtin(
    name: string,
    builtin: BuiltinSpec,
    options?: BuiltinRuleOptions | null,
  ): BuiltinRuleSpec {
    const opts = optionalOptions(options);
    assertKnownOptionKeys(opts, BUILTIN_RULE_OPTION_KEYS, "Rule.builtin", "invalid_spec");
    // A built-in rule carries no validator: the engine compiles the built-in rule set,
    // so the type does not offer one. Its allowlists still apply, and this shape matches
    // Python's builder field for field.
    return {
      kind: "builtin",
      name,
      builtin,
      ...validatorlessFields(opts),
    };
  },

  /** A marker/prefix plus a charset-bounded tail. */
  prefix(
    name: string,
    prefixes: readonly string[],
    options?: PrefixRuleOptions | null,
  ): PrefixRuleSpec {
    const opts = optionalOptions(options);
    assertKnownOptionKeys(opts, PREFIX_RULE_OPTION_KEYS, "Rule.prefix", "invalid_spec");
    return {
      kind: "prefix",
      name,
      prefixes: sequence(prefixes, "prefixes", "strings"),
      min_tail: opts.minTail ?? 8,
      max_tail: opts.maxTail ?? null,
      maximal: opts.maximal ?? true,
      tail_charset: opts.tailCharset ?? "token",
      case_insensitive: opts.caseInsensitive ?? false,
      left_boundary: opts.leftBoundary ?? "token",
      right_boundary: opts.rightBoundary ?? "none",
      escape_carveouts: opts.escapeCarveouts ?? false,
      ...policy(opts),
    };
  },

  /** A bounded sequence of value segments. */
  segment(
    name: string,
    segments: readonly SegmentSpec[],
    options?: SegmentRuleOptions | null,
  ): SegmentRuleSpec {
    const opts = optionalOptions(options);
    assertKnownOptionKeys(opts, SEGMENT_RULE_OPTION_KEYS, "Rule.segment", "invalid_spec");
    return {
      kind: "segment",
      name,
      segments: sequence(segments, "segments", "segments"),
      case_insensitive: opts.caseInsensitive ?? false,
      left_boundary: opts.leftBoundary ?? "word",
      right_boundary: opts.rightBoundary ?? "word",
      ...policy(opts),
    };
  },

  /** A trigger phrase, a horizontal separator, and a value. */
  context(
    name: string,
    phrases: readonly string[],
    valueSegments: readonly SegmentSpec[],
    options?: ContextRuleOptions | null,
  ): ContextRuleSpec {
    const opts = optionalOptions(options);
    assertKnownOptionKeys(opts, CONTEXT_RULE_OPTION_KEYS, "Rule.context", "invalid_spec");
    return {
      kind: "context",
      name,
      phrases: sequence(phrases, "phrases", "strings"),
      value_segments: sequence(valueSegments, "valueSegments", "segments"),
      sep_chars: opts.sepChars ?? " \t:#-.",
      max_sep_bytes: opts.maxSepBytes ?? 8,
      case_insensitive: opts.caseInsensitive ?? true,
      left_boundary: opts.leftBoundary ?? "word",
      right_boundary: opts.rightBoundary ?? "word",
      redact_target: opts.redactTarget ?? "value",
      ...policy(opts),
    };
  },

  /** A runtime set of literal strings, matched by one automaton. */
  literals(
    name: string,
    literals: readonly string[],
    options?: LiteralsRuleOptions | null,
  ): LiteralsRuleSpec {
    const opts = optionalOptions(options);
    assertKnownOptionKeys(opts, LITERALS_RULE_OPTION_KEYS, "Rule.literals", "invalid_spec");
    return {
      kind: "literals",
      name,
      literals: sequence(literals, "literals", "strings"),
      // An explicit `null` reaches the engine and is refused there, matching
      // the allowlist flag's spelling: only an omitted option is the default.
      case_insensitive: opts.caseInsensitive === undefined ? false : opts.caseInsensitive,
      left_boundary: opts.leftBoundary ?? "none",
      right_boundary: opts.rightBoundary ?? "none",
      ...policy(opts),
    };
  },

  /**
   * A `key = value` shape over `=`/`:` delimiters.
   *
   * An exempt `kv` match skips its entire value span, and an unquoted value
   * runs until ASCII whitespace (space, `\t`, `\n`, `\r`), `&`, `;`, `,`, `"`,
   * or `'` (not `:` or `=`), so `allowPrefixes: ["vault:"]` on
   * `password=vault:x:api_key=secret` exempts the entire run without
   * re-examining the nested `api_key=secret` pair inside that rule. Prefer
   * `allowExact` or separate rules when untrusted `:`/`=`-adjacent text can
   * follow an allowlisted prefix.
   */
  kv(name: string, keys: readonly string[], options?: KvRuleOptions | null): KvRuleSpec {
    const opts = optionalOptions(options);
    assertKnownOptionKeys(opts, KV_RULE_OPTION_KEYS, "Rule.kv", "invalid_spec");
    return {
      kind: "kv",
      name,
      keys: sequence(keys, "keys", "strings"),
      key_match: opts.keyMatch ?? "exact",
      separators: opts.separators ?? "._-",
      anchors: sequence(opts.anchors ?? ["query", "conninfo"], "anchors", "anchors"),
      allow_spaces: opts.allowSpaces ?? false,
      quote_modes: sequence(
        opts.quoteModes ?? ["single", "double", "unquoted"],
        "quoteModes",
        "quote modes",
      ),
      case_insensitive: opts.caseInsensitive ?? true,
      split_camel_case: opts.splitCamelCase ?? false,
      separator_equivalence: opts.separatorEquivalence ?? false,
      case_fold: opts.caseFold ?? "ascii",
      preserve_key: opts.preserveKey ?? true,
      ...policy(opts),
    };
  },

  /**
   * A whole RFC 3986 ASCII URL token whose scheme is in `schemes`.
   *
   * The match runs from the scheme's first byte through the path, query and fragment,
   * so a URL is redacted or exempted as one token. `allowHosts` names the hosts that
   * stay in the clear; a URL carrying userinfo is never exempt, a folded scan judges
   * the host on the original text, and a percent-encoded host fails closed, so neither
   * credentials nor a lookalike spelling can borrow an exemption.
   *
   * A URL has no capture and no generic validator asks about a whole token, so the
   * engine refuses `validator` and `Replace.maskCapture()` on this kind at compile
   * time. Use `allowExact` for one reviewed credentialed URL.
   */
  url(name: string, options?: UrlRuleOptions | null): UrlRuleSpec {
    const opts = optionalOptions(options);
    assertKnownOptionKeys(opts, URL_RULE_OPTION_KEYS, "Rule.url", "invalid_spec");
    return {
      kind: "url",
      name,
      schemes: urlList(opts.schemes, "schemes", ["http", "https"]),
      allow_hosts: urlList(opts.allowHosts, "allowHosts", []),
      ...validatorlessFields(opts),
    };
  },
} as const;

// Re-export preset constants and report types so spec builders need no WASM import.
export * from "./constants.js";
export type * from "./types.js";
