/**
 * The built-in scrub, fold and unfold functions, typed for Node and Bun.
 *
 * Each function validates the string arguments this boundary owns — a wrong-typed value
 * is refused rather than coerced by the module — then delegates to the compiled module.
 * Text arguments are total over lone UTF-16 surrogates: the module receives each one as a
 * single `U+FFFD`, so every UTF-16 offset stays the caller's, and the
 * printability-sensitive functions also receive the surrogate positions so a lone
 * surrogate keeps the non-printable classification a literal `U+FFFD` never has. Config
 * arguments (`mode`, `salt`, `rules`, `families`, `folded.text`) stay strict and refuse a
 * lone surrogate with `argument_not_utf8`. Every other refusal is the crate's: the preset
 * and mode names it does not know, a numeric limit it cannot accept, a span outside the
 * folded text.
 */

import {
  assertBoolean,
  assertKnownOptionKeys,
  assertObject,
  assertString,
  assertValidOptionalUtf16,
  assertValidUtf16,
  kindOf,
  optionalOptions,
  rejection,
} from "./errors.js";
import type { LogRuleName, PiiRuleName, SecretRuleName } from "./constants.js";
import {
  countsOf,
  documentOf,
  integerOf,
  jsonText,
  originEndsOf,
  originsOf,
  spanListOf,
  spansOf,
  textOf,
} from "./json.js";
import { exceedsScalarCap, loneSurrogateScalarIndices } from "./surrogates.js";
import type {
  FoldedText,
  LimitExceededAction,
  PiiReport,
  SecretReport,
  SpanInput,
} from "./types.js";
import { translated, wasmModule } from "./wasm.js";

/** Load the compiled module on the first WASM-backed call and return its version. */
export function version(): string {
  return translated(() => wasmModule().version());
}

/** The log rules `scrubLogText` runs: the default preset, all rules, or a selection. */
export type LogRules = "default" | "all" | readonly LogRuleName[];

/** The secret rules `scrubSecrets` runs: the default preset, all rules, or a selection. */
export type SecretRules = "default" | "all" | readonly SecretRuleName[];

/**
 * The input limit a scrub call applies.
 *
 * `maxInputChars` caps the Unicode scalar values one call accepts, counted as the module
 * counts them: a valid surrogate pair is one scalar, a lone surrogate is one. `"throw"`
 * (the default) refuses a text past it with `input_limit_exceeded`; `"redact"` answers
 * `overflowReplacement` (default `"***"`) without reading the text at all, which is why
 * the cap is measured on the caller's own string before it is ever copied into the
 * module's linear memory. Unlike `scrubPii` and `scrubSecrets`, which replace matches
 * with correlation tokens (`<head>~<digest>` or PII tags), `scrubLogText` masks matches
 * with `"***"`. A value that is already exactly one `scrubSecrets` correlation token is
 * left unchanged, so the two calls compose. Configure a distinct marker (such as
 * `"[too long]"`) if callers need to tell an overflow from a normal redaction.
 */
export interface ScrubLimitOptions {
  readonly maxInputChars?: number;
  readonly onLimitExceeded?: LimitExceededAction;
  readonly overflowReplacement?: string | null;
}

/**
 * The report twins' limit options: the cap alone.
 *
 * A report can never be fabricated from a text the scan did not examine, so it has no
 * overflow answer to configure and refuses an oversized text whatever the policy.
 */
export type ScrubReportLimitOptions = Pick<ScrubLimitOptions, "maxInputChars">;

/** Closed set of option keys accepted by a scrub call's limit bag. */
const SCRUB_LIMIT_OPTION_KEYS: Readonly<Record<keyof ScrubLimitOptions, true>> = {
  maxInputChars: true,
  onLimitExceeded: true,
  overflowReplacement: true,
};

/** Closed set of option keys accepted by a report call's limit bag. */
const SCRUB_REPORT_LIMIT_OPTION_KEYS: Readonly<Record<keyof ScrubReportLimitOptions, true>> = {
  maxInputChars: true,
};

/**
 * Read a scrub call's closed limit-options bag.
 *
 * An unknown key is refused rather than ignored: a caller who mistyped
 * `overflowReplacement`, or passed one to a report that can never answer with it, would
 * otherwise get a plain `"***"` and never learn why. The cap's shape is checked here
 * only as far as "a number": the module refuses a negative, fractional, non-finite or
 * above-`u32::MAX` value as `invalid_argument`, after the rule selection and before the
 * cap, exactly as the rest of the boundary's precedence does.
 */
function readLimitOptions(
  operation: string,
  options: ScrubLimitOptions | null | undefined,
  reportOnly: boolean,
): ScrubLimitOptions {
  const limits = optionalOptions(options, `${operation} options`);
  if (reportOnly) {
    assertKnownOptionKeys<ScrubReportLimitOptions>(
      limits,
      SCRUB_REPORT_LIMIT_OPTION_KEYS,
      operation,
      "invalid_argument",
    );
  } else {
    assertKnownOptionKeys(limits, SCRUB_LIMIT_OPTION_KEYS, operation, "invalid_argument");
  }
  if (limits.maxInputChars !== undefined && typeof limits.maxInputChars !== "number") {
    throw rejection(
      "invalid_argument",
      `maxInputChars must be a number, not ${kindOf(limits.maxInputChars)}`,
    );
  }
  assertValidOptionalUtf16(limits.onLimitExceeded, "onLimitExceeded");
  assertValidOptionalUtf16(limits.overflowReplacement ?? undefined, "overflowReplacement");
  return limits;
}

/** One crate call carrying the resolved limit arguments. */
type LimitedScrub = (
  text: string,
  maxInputChars: number | null,
  onLimitExceeded: string | null,
  overflowReplacement: string | null,
) => string;

/**
 * Whether `cap` is a value the pre-WASM scalar count can measure against.
 *
 * The module owns the cap's validation and reports an unusable number as `invalid_argument`
 * at its own precedence point; this guard only says whether the cheap local pre-check can
 * trust the number, and a value it cannot trust falls through to that refusal.
 */
function measurableCap(cap: number): boolean {
  return Number.isInteger(cap) && cap >= 0 && cap <= 0xffffffff;
}

/**
 * Run a scrub under the pre-WASM input cap.
 *
 * The scalar count is measured on the caller's own string, so an oversized text is never
 * copied into the module. The rule selection and the limit options still have to be
 * validated before the cap answers, so an oversized call makes one extra call with the
 * empty text: zero bytes of the caller's text cross the boundary, and an invalid `rules`
 * or an unaffordable `overflowReplacement` reports itself instead of being hidden behind
 * `input_limit_exceeded`.
 */
function scrubWithLimit(text: string, limits: ScrubLimitOptions, run: LimitedScrub): string {
  const max = limits.maxInputChars;
  const action = limits.onLimitExceeded ?? null;
  const replacement = limits.overflowReplacement ?? null;
  if (max !== undefined && measurableCap(max) && exceedsScalarCap(text, max)) {
    run("", max, action, replacement);
    if (limits.onLimitExceeded === "redact") {
      return limits.overflowReplacement ?? "***";
    }
    throw rejection("input_limit_exceeded", `text is longer than maxInputChars (${max})`);
  }
  return run(text, max ?? null, action, replacement);
}

/**
 * Run a report under the same pre-WASM cap, always refusing an oversized text: a report
 * assembled from text no scan examined would describe redactions that never happened.
 */
function reportWithLimit<T>(
  text: string,
  limits: ScrubReportLimitOptions,
  run: (text: string, maxInputChars: number | null) => T,
): T {
  const max = limits.maxInputChars;
  if (max !== undefined && measurableCap(max) && exceedsScalarCap(text, max)) {
    run("", max);
    throw rejection("input_limit_exceeded", `text is longer than maxInputChars (${max})`);
  }
  return run(text, max ?? null);
}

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
export type FoldMode =
  | "nfkc_invisible"
  | "nfkc_default_ignorable"
  | "nfkc_renderless"
  | "ascii_printable"
  | "default_ignorable"
  | "minimal"
  | "renderless";

/**
 * The modes {@link foldWithOffsets} accepts: {@link FoldMode} plus `compact_alnum`.
 *
 * `compact_alnum` is a separate non-normalizing search mode that keeps only Unicode
 * letters and decimal digits, dropping punctuation, whitespace, marks, and other numbers.
 * It performs no NFKC normalization (fullwidth `ＡＢＣ` stays fullwidth and `Nl` Roman
 * numerals like `Ⅰ` are dropped rather than normalized). Because deleting punctuation has
 * no meaning for the redactor's folded lanes, it is not part of {@link FoldMode}. Every
 * `FoldMode` value is a valid `FoldWithOffsetsMode`.
 */
export type FoldWithOffsetsMode = FoldMode | "compact_alnum";

/**
 * The options form of {@link foldWithOffsets}.
 *
 * `maxChars` and `foldFullstop` mean what they mean in the positional form. On the seven
 * base {@link FoldMode}s, the three optional stage flags run after the mode's own
 * filtering and (for the NFKC modes) normalization, in this fixed order:
 * `foldTypographic` maps the 15 unambiguous typographic dashes and quotes to ASCII;
 * `casefold` applies Unicode default full case folding (`ß` to `ss`, `İ` to `i` plus a
 * combining dot); and `collapseWhitespace` collapses each maximal run of whitespace to
 * one ASCII space without trimming leading or trailing whitespace.
 *
 * `compact_alnum` is a separate non-normalizing search mode rather than a composable
 * stage: it performs no NFKC normalization (fullwidth `ＡＢＣ` stays fullwidth and Roman
 * numerals like `Ⅰ` are dropped), allows `casefold` (running its letter/digit filter
 * after `casefold` so `İ`'s combining dot is dropped), and refuses `foldFullstop`,
 * `foldTypographic`, and `collapseWhitespace`. An option the mode cannot carry is
 * `invalid_argument`.
 */
export interface FoldWithOffsetsOptions {
  readonly mode?: FoldWithOffsetsMode;
  readonly maxChars?: number;
  readonly foldFullstop?: boolean;
  readonly casefold?: boolean;
  readonly collapseWhitespace?: boolean;
  readonly foldTypographic?: boolean;
}

/** Closed set of option keys accepted by the {@link FoldWithOffsetsOptions} overload. */
const FOLD_WITH_OFFSETS_OPTION_KEYS: Readonly<Record<keyof FoldWithOffsetsOptions, true>> = {
  mode: true,
  maxChars: true,
  foldFullstop: true,
  casefold: true,
  collapseWhitespace: true,
  foldTypographic: true,
};

/** A table mode `stripInvisible` deletes under. */
export type StripMode = "default_ignorable" | "minimal" | "renderless";

/** A mode `stripControls` scrubs under. */
export type ControlMode = "c0" | "nonprintable";

/**
 * Scrub the credential material an exception text carries.
 *
 * `rules` absent or `"default"` runs the high-precision default set; `"all"` adds
 * the opt-in truncated-PEM, full-userinfo, and bare-bearer lanes; an array
 * selects exactly the named rules.
 *
 * One call returns the stable, fully redacted value: the core repeats the whole
 * rule chain until a round leaves the text unchanged (at most 32 rounds), failing
 * closed to `"***"` when the value is still changing at the cap. A cross-rule
 * interaction (`scrubLogText("x://u:p&pwd=a/b&x@h")` returns
 * `"x://u:***@h"`) therefore arrives fully redacted, and the result never
 * needs reapplying.
 *
 * `limits.maxInputChars` bounds the input without copying an oversized text into the
 * module; see {@link ScrubLimitOptions}.
 */
export function scrubLogText(
  text: string,
  rules?: LogRules | null,
  limits?: ScrubLimitOptions | null,
): string {
  assertString(text, "text");
  const resolved = readLimitOptions("scrubLogText", limits, false);
  const rulesJson = presetOrList(rules);
  return scrubWithLimit(text, resolved, (input, max, action, replacement) =>
    translated(() =>
      wasmModule().scrub_log_text_with_limit(input, rulesJson, max, action, replacement),
    ),
  );
}

/**
 * Replace each vendor secret matched by `rules` with a correlation token.
 *
 * The token keeps the rule's head and hashes the secret under `salt`, so the same
 * secret scrubs to the same token across log lines.
 */
export function scrubSecrets(
  text: string,
  rules?: SecretRules | null,
  salt?: string | null,
  limits?: ScrubLimitOptions | null,
): string {
  assertString(text, "text");
  const resolved = readLimitOptions("scrubSecrets", limits, false);
  assertValidOptionalUtf16(salt ?? undefined, "salt");
  const rulesJson = presetOrList(rules);
  return scrubWithLimit(text, resolved, (input, max, action, replacement) =>
    translated(() =>
      wasmModule().scrub_secrets_with_limit(
        input,
        rulesJson,
        salt ?? null,
        max,
        action,
        replacement,
      ),
    ),
  );
}

/** {@link scrubSecrets}, plus what fired and the spans it replaced in the input. */
export function scrubSecretsReport(
  text: string,
  rules?: SecretRules | null,
  salt?: string | null,
  limits?: ScrubReportLimitOptions | null,
): SecretReport {
  assertString(text, "text");
  const resolved = readLimitOptions("scrubSecretsReport", limits, true);
  assertValidOptionalUtf16(salt ?? undefined, "salt");
  const rulesJson = presetOrList(rules);
  const answer = reportWithLimit(text, resolved, (input, max) =>
    translated(() =>
      wasmModule().scrub_secrets_report_with_limit(input, rulesJson, salt ?? null, max),
    ),
  );
  const operation = "scrubSecretsReport";
  const report = documentOf(answer, operation);
  return {
    text: textOf(report, "text", operation),
    redacted: countsOf(report, "redacted", operation),
    spans: spansOf(report, "spans", operation),
  };
}

/**
 * Replace the contact material, credential material and opt-in structured
 * identifiers matched by `rules` with correlation tokens.
 *
 * `rules` absent runs the contact rules plus the keys rule; the structured
 * identifiers are opt-in, so a caller redacting card or SSN text passes
 * `PII_RULES_STRUCTURED` or `PII_RULES_ALL`. `families` narrows the keys rule to the
 * named provider families; absent means every family, and an empty selection is
 * refused rather than silently redacting nothing.
 */
export function scrubPii(
  text: string,
  rules?: readonly PiiRuleName[] | null,
  salt?: string | null,
  families?: readonly string[] | null,
  limits?: ScrubLimitOptions | null,
): string {
  assertString(text, "text");
  const resolved = readLimitOptions("scrubPii", limits, false);
  assertValidOptionalUtf16(salt ?? undefined, "salt");
  const rulesJson = listJson(rules, "rules");
  const familiesJson = listJson(families, "families");
  return scrubWithLimit(text, resolved, (input, max, action, replacement) =>
    translated(() =>
      wasmModule().scrub_pii_with_limit(
        input,
        rulesJson,
        salt ?? null,
        familiesJson,
        max,
        action,
        replacement,
      ),
    ),
  );
}

/** {@link scrubPii}, plus what fired, what the family selection skipped, and the spans. */
export function scrubPiiReport(
  text: string,
  rules?: readonly PiiRuleName[] | null,
  salt?: string | null,
  families?: readonly string[] | null,
  limits?: ScrubReportLimitOptions | null,
): PiiReport {
  assertString(text, "text");
  const resolved = readLimitOptions("scrubPiiReport", limits, true);
  assertValidOptionalUtf16(salt ?? undefined, "salt");
  const rulesJson = listJson(rules, "rules");
  const familiesJson = listJson(families, "families");
  const answer = reportWithLimit(text, resolved, (input, max) =>
    translated(() =>
      wasmModule().scrub_pii_report_with_limit(
        input,
        rulesJson,
        salt ?? null,
        familiesJson,
        max,
      ),
    ),
  );
  const operation = "scrubPiiReport";
  const report = documentOf(answer, operation);
  return {
    text: textOf(report, "text", operation),
    redacted: countsOf(report, "redacted", operation),
    skipped: countsOf(report, "skipped", operation),
    spans: spansOf(report, "spans", operation),
  };
}

/**
 * Does the text hold a scalar that renders as something other than whitespace?
 *
 * This is the "has ink" question a log line answers before it is worth shipping:
 * whitespace and invisible formatting characters alone are not ink, and neither is a
 * lone surrogate — it is non-printable, even though the `U+FFFD` standing in for it at
 * the boundary is printable.
 */
export function hasVisibleInk(text: string): boolean {
  assertString(text, "text");
  const mask = loneSurrogateScalarIndices(text);
  return translated(() => wasmModule().has_visible_ink(text, mask));
}

/**
 * Delete every scalar `mode`'s table marks as invisible; absent means `"renderless"`.
 * `"renderless"` drops lone surrogates with the rest of the non-printables, while
 * `"minimal"` and `"default_ignorable"` keep them as their `U+FFFD` replacement — the
 * same split Python's `strip_invisible` takes.
 */
export function stripInvisible(text: string, mode?: StripMode): string {
  assertString(text, "text");
  assertValidOptionalUtf16(mode, "mode");
  const mask = loneSurrogateScalarIndices(text);
  return translated(() => wasmModule().strip_invisible(text, mode ?? null, mask));
}

/**
 * Replace every maximal run of control characters in `text` with one ASCII space, or
 * delete it when `replacement` is `""`.
 *
 * `"c0"` (the default) scrubs the C0 controls and DEL, `\t`, `\n` and `\r` included,
 * the shape single-line display text needs before it is stored or served. `"nonprintable"`
 * is the maximal scrub: every non-printable scalar (C0, DEL, C1, line and paragraph
 * separators, bidi and format controls, non-ASCII spaces) collapses to one space. A lone
 * surrogate is non-printable, so `"nonprintable"` collapses it while `"c0"` keeps it as
 * the `U+FFFD` the boundary substituted.
 *
 * `stripAnsi` first removes ANSI/VT500 escape sequences (CSI, OSC with every accepted
 * terminator, DCS, SOS/PM/APC, and two-byte escapes, 8-bit C1 forms included) in the same
 * pass, dropping an unterminated sequence at end of input. `replacement` is the closed
 * policy for a scrubbed run: `" "` (the default) writes one space, `""` deletes it. Any
 * other value is `invalid_argument`, so a caller cannot amplify output through the scrub.
 */
export function stripControls(
  text: string,
  mode?: ControlMode,
  stripAnsi?: boolean,
  replacement?: " " | "",
): string {
  assertString(text, "text");
  assertValidOptionalUtf16(mode, "mode");
  if (stripAnsi !== undefined) {
    assertBoolean(stripAnsi, "stripAnsi");
  }
  if (replacement !== undefined && replacement !== " " && replacement !== "") {
    const shown =
      typeof replacement === "string" ? JSON.stringify(replacement) : kindOf(replacement);
    throw rejection("invalid_argument", `replacement must be " " or "", not ${shown}`);
  }
  const mask = loneSurrogateScalarIndices(text);
  return translated(() =>
    wasmModule().strip_controls(
      text,
      mode ?? null,
      stripAnsi ?? false,
      replacement ?? null,
      mask,
    ),
  );
}

/**
 * Delete every scalar a PostgreSQL text/varchar/jsonb string value cannot hold:
 * `U+0000` and lone UTF-16 surrogates.
 *
 * Nothing else is touched: newlines, tabs, the remaining C0 controls and DEL, C1
 * controls, a literal `U+FFFD`, and all ordinary Unicode including astral scalars
 * survive verbatim. Reach for {@link stripControls} when control runs must become
 * spaces or disappear. This makes a value safe to store in a `text`/`varchar`
 * column or a `jsonb` string value; it is not a JSON escaper.
 *
 * A lone surrogate is deleted, never substituted: `stripUnstorable("a\ud800b")` is
 * `"ab"`, while a valid high+low pair is one astral scalar and stays.
 */
export function stripUnstorable(text: string): string {
  assertString(text, "text");
  const mask = loneSurrogateScalarIndices(text);
  return translated(() => wasmModule().strip_unstorable(text, mask));
}

/**
 * Fold the text under a mode — absent means `"ascii_printable"` — and report how to
 * map a span back to the source.
 *
 * Folding is what defeats an attacker's evasion via invisible characters: detection
 * runs over the folded text, and {@link unfoldSpans} maps what fired back onto the
 * original. `maxChars` bounds the folded output; a limit that is negative, fractional,
 * non-finite or above `u32::MAX` is `invalid_argument`, while exceeding a *valid* limit
 * is `char_limit_exceeded`. `foldFullstop` turns the ideographic full stop `U+3002` into
 * `.`; absent means `true` for the NFKC modes and `false` for the table modes, and
 * `true` with a table mode is `invalid_argument` rather than a silently ignored argument.
 *
 * Two disjoint forms, never mixed: the positional form takes `(text, mode?, maxChars?,
 * foldFullstop?)`, and the options form takes a {@link FoldWithOffsetsOptions} object as
 * the second argument, whose closed key set adds `casefold`, `collapseWhitespace`, and
 * `foldTypographic`. An unknown key is `invalid_argument` rather than a silently applied
 * default.
 *
 * The origin map keeps exact source UTF-16 offsets even when the text holds a lone
 * surrogate: `renderless`, `nfkc_renderless`, and `ascii_printable` drop it like any other
 * non-printable, while `minimal`, `default_ignorable`, `nfkc_invisible`, and
 * `nfkc_default_ignorable` keep the `U+FFFD` the boundary substituted; either way a fold
 * that reshapes a scalar still unfolds onto that scalar's whole range. A whitespace run
 * collapsed across several source scalars reports its whole range through `originEnds`.
 */
export function foldWithOffsets(
  text: string,
  mode?: FoldWithOffsetsMode,
  maxChars?: number,
  foldFullstop?: boolean,
): FoldedText;
export function foldWithOffsets(text: string, options?: FoldWithOffsetsOptions | null): FoldedText;
export function foldWithOffsets(
  text: string,
  modeOrOptions?: FoldWithOffsetsMode | FoldWithOffsetsOptions | null,
  maxChars?: number,
  foldFullstop?: boolean,
): FoldedText {
  assertString(text, "text");
  const optionsForm = typeof modeOrOptions === "object" && modeOrOptions !== null;
  if (optionsForm && (maxChars !== undefined || foldFullstop !== undefined)) {
    throw rejection(
      "invalid_argument",
      "foldWithOffsets options cannot be combined with positional maxChars or foldFullstop",
    );
  }
  const options = optionsForm
    ? resolveFoldWithOffsetsOptions(modeOrOptions)
    : {
          mode: modeOrOptions ?? undefined,
          maxChars,
          foldFullstop,
          casefold: false,
          collapseWhitespace: false,
          foldTypographic: false,
        };
  assertValidOptionalUtf16(options.mode, "mode");
  const mask = loneSurrogateScalarIndices(text);
  const answer = translated(() =>
    wasmModule().fold_with_offsets_json(
      text,
      options.mode ?? null,
      options.maxChars ?? null,
      options.foldFullstop,
      options.casefold,
      options.collapseWhitespace,
      options.foldTypographic,
      mask,
    ),
  );
  const operation = "foldWithOffsets";
  const folded = documentOf(answer, operation);
  return {
    text: textOf(folded, "text", operation),
    utf16Length: integerOf(folded, "utf16_length", operation),
    origins: originsOf(folded, operation),
    originEnds: originEndsOf(folded, operation),
  };
}

/** The options overload's normalised, validated argument set. */
function resolveFoldWithOffsetsOptions(options: FoldWithOffsetsOptions): {
  mode: FoldWithOffsetsMode | undefined;
  maxChars: number | undefined;
  foldFullstop: boolean | undefined;
  casefold: boolean;
  collapseWhitespace: boolean;
  foldTypographic: boolean;
} {
  assertObject(options, "options");
  assertKnownOptionKeys(options, FOLD_WITH_OFFSETS_OPTION_KEYS, "foldWithOffsets", "invalid_argument");
  if (options.mode !== undefined && typeof options.mode !== "string") {
    throw rejection("invalid_argument", `mode must be a string, not ${kindOf(options.mode)}`);
  }
  for (const [field, value] of [
    ["foldFullstop", options.foldFullstop],
    ["casefold", options.casefold],
    ["collapseWhitespace", options.collapseWhitespace],
    ["foldTypographic", options.foldTypographic],
  ] as const) {
    if (value !== undefined) {
      assertBoolean(value, field);
    }
  }
  return {
    mode: options.mode,
    maxChars: options.maxChars,
    foldFullstop: options.foldFullstop,
    casefold: options.casefold ?? false,
    collapseWhitespace: options.collapseWhitespace ?? false,
    foldTypographic: options.foldTypographic ?? false,
  };
}

/**
 * Map spans found in a {@link foldWithOffsets} result back to the source text.
 *
 * Pass the object `foldWithOffsets` returned, unmodified: it carries the folded
 * length an identity fold has no origin map to derive. Every span must be non-empty
 * and inside the folded text, or the call is `invalid_argument`.
 */
export function unfoldSpans<T extends SpanInput>(
  folded: FoldedText,
  spans: readonly T[],
): T[] {
  assertObject(folded, "folded");
  assertValidUtf16(folded.text, "folded.text");
  const document = jsonText(
    {
      text: folded.text,
      utf16_length: folded.utf16Length,
      origins: folded.origins,
      origin_ends: folded.originEnds ?? null,
    },
    "the folded result",
  );
  const spansJson = jsonText(spans, "the spans");
  const answer = translated(() => wasmModule().unfold_spans_json(document, spansJson));
  // The mapper preserves pair/object shape and every extra object field; the parser
  // validated the mapped coordinates. Restore the input element type JSON erases.
  return spanListOf(answer, "unfoldSpans") as T[];
}

/**
 * The bare preset word or the JSON selection the crate's rule argument reads.
 *
 * The preset words are not JSON strings: the module accepts the bare word `default`
 * or `all`, so quoting either would be `invalid_json`.
 */
function presetOrList(
  rules: "default" | "all" | readonly string[] | null | undefined,
): string | null {
  if (rules === undefined || rules === null) {
    return null;
  }
  if (typeof rules === "string") {
    assertValidUtf16(rules, "rules");
    return rules;
  }
  return listJson(rules, "rules");
}

/** A name selection as the JSON array the crate reads, or absent. */
function listJson(names: readonly string[] | null | undefined, argument: string): string | null {
  if (names === undefined || names === null) {
    return null;
  }
  if (!Array.isArray(names)) {
    throw rejection(
      "invalid_argument",
      `${argument} must be an array of strings, not ${typeof names}`,
    );
  }
  for (const name of names) {
    // Only a string can carry a lone surrogate. Leave other values to JSON
    // serialization so its established `invalid_json` failure (and cause) is preserved.
    if (typeof name === "string") {
      assertValidUtf16(name, argument);
    }
  }
  return jsonText(names, argument);
}
