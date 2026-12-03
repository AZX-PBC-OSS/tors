/**
 * Typed builders for the portable rule spec `CompiledRedactor` compiles.
 *
 * The spec is the JSON document `tors.CompiledRedactor` takes as a Python mapping,
 * so a rule built here and the identical literal mapping are interchangeable: the
 * builders only assemble that document, and the engine — not this layer — validates
 * it at compile time. Every key keeps the schema's snake_case spelling, which is
 * what makes a spec portable between Python and TypeScript unchanged.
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
 * The builders are pure data constructors — like Python's — with one guard of their
 * own: a sequence argument must be an array, never a bare string, which would
 * otherwise become a list of single-character entries.
 */

import { rejection } from "./errors.js";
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

/** A built-in rule the engine already knows. */
export type BuiltinSpec =
  | `log:${LogRuleName}`
  | `secret:${SecretRuleName}`
  | `pii:${PiiRuleName}`;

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
  /** Values a match may start with without being redacted. */
  readonly allow_prefixes?: readonly string[];
  /** Whole values that are not redacted. */
  readonly allow_exact?: readonly string[];
}

/**
 * One built-in rule, compiled atomically as `log:<rule>`, `secret:<rule>` or
 * `pii:<rule>`.
 *
 * A built-in rule carries no `validator`: the engine compiles the built-in rule set and
 * refuses a spec that sets one, so the type does not offer it. Its allowlists still
 * apply, because they filter the built-in rule's own matches.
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
  readonly preserve_key?: boolean;
}

/** One rule in a compiled redactor's spec. */
export type RuleSpec =
  | BuiltinRuleSpec
  | PrefixRuleSpec
  | SegmentRuleSpec
  | ContextRuleSpec
  | KvRuleSpec;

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

/** Builders for one `segment`/`context` value segment. */
export const Seg = {
  /** A fixed string. */
  literal(
    value: string,
    options: {
      readonly caseInsensitive?: boolean;
      readonly capture?: boolean;
    } = {},
  ): LiteralSegment {
    return {
      kind: "literal",
      value,
      case_insensitive: options.caseInsensitive ?? false,
      capture: options.capture ?? false,
    };
  },

  /**
   * A run of characters from `charset`.
   *
   * `maximal` (the default) consumes the whole run, up to `max`; `false` consumes
   * exactly `min`.
   */
  run(
    charset: CharsetSpec,
    options: {
      readonly min?: number;
      readonly max?: number | null;
      readonly maximal?: boolean;
      readonly capture?: boolean;
    } = {},
  ): RunSegment {
    return {
      kind: "run",
      charset,
      min: options.min ?? 1,
      max: options.max ?? null,
      maximal: options.maximal ?? true,
      capture: options.capture ?? false,
    };
  },

  /**
   * A decimal digit run: sugar for {@link Seg.run} with the `"digits"` charset.
   *
   * Note the sugar's own rule: passing `max` makes the run fixed-width at `min`
   * (`maximal: false`), so `Seg.digits(6, 10)` means "exactly six digits", not "six to
   * ten". For a maximal run capped at `max`, spell `Seg.run("digits", { min: 6, max: 10 })`.
   */
  digits(
    min: number,
    max?: number | null,
    options: { readonly capture?: boolean } = {},
  ): RunSegment {
    return {
      kind: "run",
      charset: "digits",
      min,
      max: max ?? null,
      maximal: max === undefined || max === null,
      capture: options.capture ?? false,
    };
  },

  /** `part (delim part)*`, with an optional trailing delimiter. */
  delimited(
    delim: string,
    charset: CharsetSpec,
    options: {
      readonly minParts?: number;
      readonly maxParts?: number | null;
      readonly minPartLen?: number;
      readonly maxPartLen?: number | null;
      readonly trailingDelim?: boolean;
      readonly capture?: boolean;
    } = {},
  ): DelimitedSegment {
    return {
      kind: "delimited",
      delim,
      charset,
      min_parts: options.minParts ?? 1,
      max_parts: options.maxParts ?? null,
      min_part_len: options.minPartLen ?? 1,
      max_part_len: options.maxPartLen ?? null,
      trailing_delim: options.trailingDelim ?? false,
      capture: options.capture ?? false,
    };
  },

  /** A bounded repetition of `item`, separated by `sep`. */
  repeat(
    item: SegmentSpec,
    options: {
      readonly min: number;
      readonly max: number;
      readonly sep?: string | null;
      readonly capture?: boolean;
    },
  ): RepeatSegment {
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

// The reported shapes and the preset constants travel with the builders too: a caller
// assembling a spec often also names a preset or reads a constant, and neither needs
// the compiled module.
export * from "./constants.js";
export type * from "./types.js";

/** The `replace` and policy fields every rule kind shares. */
function policy(options: {
  readonly validator?: ValidatorName | null;
  readonly allowPrefixes?: readonly string[];
  readonly allowExact?: readonly string[];
  readonly label?: string | null;
  readonly priority?: number;
  readonly stage?: number;
  readonly replace?: ReplaceSpec | null;
}): {
  validator: ValidatorName | null;
  allow_prefixes: readonly string[];
  allow_exact: readonly string[];
  label: string | null;
  priority: number;
  stage: number;
  replace: ReplaceSpec | null;
} {
  return {
    validator: options.validator ?? null,
    allow_prefixes: sequence(options.allowPrefixes ?? [], "allowPrefixes", "strings"),
    allow_exact: sequence(options.allowExact ?? [], "allowExact", "strings"),
    label: options.label ?? null,
    priority: options.priority ?? 0,
    stage: options.stage ?? 0,
    replace: options.replace ?? null,
  };
}

/**
 * Builders for one rule, one per rule kind.
 *
 * Each returns exactly the mapping `CompiledRedactor` accepts, so a rule built here
 * and the identical literal mapping compile to the same engine.
 */
export const Rule = {
  /** One built-in rule atomically: `log:<rule>`, `secret:<rule>` or `pii:<rule>`. */
  builtin(
    name: string,
    builtin: BuiltinSpec,
    options: {
      readonly label?: string | null;
      readonly priority?: number;
      readonly stage?: number;
      readonly replace?: ReplaceSpec | null;
    } = {},
  ): BuiltinRuleSpec {
    // A built-in rule carries no policy of its own: the engine compiles the built-in
    // rule set, so Python's builder emits only these fields and this one matches it.
    return {
      kind: "builtin",
      name,
      builtin,
      label: options.label ?? null,
      priority: options.priority ?? 0,
      stage: options.stage ?? 0,
      replace: options.replace ?? null,
    };
  },

  /** A marker/prefix plus a charset-bounded tail. */
  prefix(
    name: string,
    prefixes: readonly string[],
    options: {
      readonly minTail?: number;
      readonly maxTail?: number | null;
      readonly maximal?: boolean;
      readonly tailCharset?: CharsetSpec;
      readonly caseInsensitive?: boolean;
      readonly leftBoundary?: BoundarySpec;
      readonly rightBoundary?: BoundarySpec;
      readonly escapeCarveouts?: boolean;
      readonly validator?: ValidatorName | null;
      readonly allowPrefixes?: readonly string[];
      readonly allowExact?: readonly string[];
      readonly label?: string | null;
      readonly priority?: number;
      readonly stage?: number;
      readonly replace?: ReplaceSpec | null;
    } = {},
  ): PrefixRuleSpec {
    return {
      kind: "prefix",
      name,
      prefixes: sequence(prefixes, "prefixes", "strings"),
      min_tail: options.minTail ?? 8,
      max_tail: options.maxTail ?? null,
      maximal: options.maximal ?? true,
      tail_charset: options.tailCharset ?? "token",
      case_insensitive: options.caseInsensitive ?? false,
      left_boundary: options.leftBoundary ?? "token",
      right_boundary: options.rightBoundary ?? "none",
      escape_carveouts: options.escapeCarveouts ?? false,
      ...policy(options),
    };
  },

  /** A bounded sequence of value segments. */
  segment(
    name: string,
    segments: readonly SegmentSpec[],
    options: {
      readonly caseInsensitive?: boolean;
      readonly leftBoundary?: BoundarySpec;
      readonly rightBoundary?: BoundarySpec;
      readonly validator?: ValidatorName | null;
      readonly allowPrefixes?: readonly string[];
      readonly allowExact?: readonly string[];
      readonly label?: string | null;
      readonly priority?: number;
      readonly stage?: number;
      readonly replace?: ReplaceSpec | null;
    } = {},
  ): SegmentRuleSpec {
    return {
      kind: "segment",
      name,
      segments: sequence(segments, "segments", "segments"),
      case_insensitive: options.caseInsensitive ?? false,
      left_boundary: options.leftBoundary ?? "word",
      right_boundary: options.rightBoundary ?? "word",
      ...policy(options),
    };
  },

  /** A trigger phrase, a horizontal separator, and a value. */
  context(
    name: string,
    phrases: readonly string[],
    valueSegments: readonly SegmentSpec[],
    options: {
      readonly sepChars?: string;
      readonly maxSepBytes?: number;
      readonly caseInsensitive?: boolean;
      readonly leftBoundary?: BoundarySpec;
      readonly rightBoundary?: BoundarySpec;
      readonly redactTarget?: RedactTargetName;
      readonly validator?: ValidatorName | null;
      readonly allowPrefixes?: readonly string[];
      readonly allowExact?: readonly string[];
      readonly label?: string | null;
      readonly priority?: number;
      readonly stage?: number;
      readonly replace?: ReplaceSpec | null;
    } = {},
  ): ContextRuleSpec {
    return {
      kind: "context",
      name,
      phrases: sequence(phrases, "phrases", "strings"),
      value_segments: sequence(valueSegments, "valueSegments", "segments"),
      sep_chars: options.sepChars ?? " \t:#-.",
      max_sep_bytes: options.maxSepBytes ?? 8,
      case_insensitive: options.caseInsensitive ?? true,
      left_boundary: options.leftBoundary ?? "word",
      right_boundary: options.rightBoundary ?? "word",
      redact_target: options.redactTarget ?? "value",
      ...policy(options),
    };
  },

  /** A `key = value` shape over `=`/`:` delimiters. */
  kv(
    name: string,
    keys: readonly string[],
    options: {
      readonly keyMatch?: KeyMatchName;
      readonly separators?: string;
      readonly anchors?: readonly AnchorName[];
      readonly allowSpaces?: boolean;
      readonly quoteModes?: readonly QuoteModeName[];
      readonly caseInsensitive?: boolean;
      readonly preserveKey?: boolean;
      readonly validator?: ValidatorName | null;
      readonly allowPrefixes?: readonly string[];
      readonly allowExact?: readonly string[];
      readonly label?: string | null;
      readonly priority?: number;
      readonly stage?: number;
      readonly replace?: ReplaceSpec | null;
    } = {},
  ): KvRuleSpec {
    return {
      kind: "kv",
      name,
      keys: sequence(keys, "keys", "strings"),
      key_match: options.keyMatch ?? "exact",
      separators: options.separators ?? "._-",
      anchors: sequence(options.anchors ?? ["query", "conninfo"], "anchors", "anchors"),
      allow_spaces: options.allowSpaces ?? false,
      quote_modes: sequence(
        options.quoteModes ?? ["single", "double", "unquoted"],
        "quoteModes",
        "quote modes",
      ),
      case_insensitive: options.caseInsensitive ?? true,
      preserve_key: options.preserveKey ?? true,
      ...policy(options),
    };
  },
} as const;
