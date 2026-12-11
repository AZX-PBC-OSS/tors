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
  assertObject,
  assertString,
  assertValidOptionalUtf16,
  assertValidUtf16,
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
import { loneSurrogateScalarIndices } from "./surrogates.js";
import type { FoldedText, PiiReport, SecretReport, SpanInput } from "./types.js";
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
 * interaction (`scrubLogText("x://u&pwd=a/b&:pw@h")` returns
 * `"x://u&pwd=***&:***@h"`) therefore arrives fully redacted, and the result never
 * needs reapplying.
 */
export function scrubLogText(text: string, rules?: LogRules | null): string {
  assertString(text, "text");
  const rulesJson = presetOrList(rules);
  return translated(() => wasmModule().scrub_log_text(text, rulesJson));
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
): string {
  assertString(text, "text");
  assertValidOptionalUtf16(salt ?? undefined, "salt");
  const rulesJson = presetOrList(rules);
  return translated(() => wasmModule().scrub_secrets(text, rulesJson, salt ?? null));
}

/** {@link scrubSecrets}, plus what fired and the spans it replaced in the input. */
export function scrubSecretsReport(
  text: string,
  rules?: SecretRules | null,
  salt?: string | null,
): SecretReport {
  assertString(text, "text");
  assertValidOptionalUtf16(salt ?? undefined, "salt");
  const rulesJson = presetOrList(rules);
  const answer = translated(() =>
    wasmModule().scrub_secrets_report_json(text, rulesJson, salt ?? null),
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
): string {
  assertString(text, "text");
  assertValidOptionalUtf16(salt ?? undefined, "salt");
  const rulesJson = listJson(rules, "rules");
  const familiesJson = listJson(families, "families");
  return translated(() => wasmModule().scrub_pii(text, rulesJson, salt ?? null, familiesJson));
}

/** {@link scrubPii}, plus what fired, what the family selection skipped, and the spans. */
export function scrubPiiReport(
  text: string,
  rules?: readonly PiiRuleName[] | null,
  salt?: string | null,
  families?: readonly string[] | null,
): PiiReport {
  assertString(text, "text");
  assertValidOptionalUtf16(salt ?? undefined, "salt");
  const rulesJson = listJson(rules, "rules");
  const familiesJson = listJson(families, "families");
  const answer = translated(() =>
    wasmModule().scrub_pii_report_json(text, rulesJson, salt ?? null, familiesJson),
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
 * Replace every maximal run of control characters in `text` with one ASCII space.
 *
 * `"c0"` (the default) scrubs the C0 controls and DEL — `\t`, `\n` and `\r` included —
 * the shape single-line display text needs before it is stored or served. `"nonprintable"`
 * is the maximal scrub: every non-printable scalar (C0, DEL, C1, line and paragraph
 * separators, bidi and format controls, non-ASCII spaces) collapses to one space. A lone
 * surrogate is non-printable, so `"nonprintable"` collapses it while `"c0"` keeps it as
 * the `U+FFFD` the boundary substituted.
 */
export function stripControls(text: string, mode?: ControlMode): string {
  assertString(text, "text");
  assertValidOptionalUtf16(mode, "mode");
  const mask = loneSurrogateScalarIndices(text);
  return translated(() => wasmModule().strip_controls(text, mode ?? null, mask));
}

/**
 * Fold the text under `mode` — absent means `"ascii_printable"` — and report how to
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
 * The origin map keeps exact source UTF-16 offsets even when the text holds a lone
 * surrogate: `renderless`, `nfkc_renderless`, and `ascii_printable` drop it like any other
 * non-printable, while `minimal`, `default_ignorable`, `nfkc_invisible`, and
 * `nfkc_default_ignorable` keep the `U+FFFD` the boundary substituted; either way a fold
 * that reshapes a scalar still unfolds onto that scalar's whole range.
 */
export function foldWithOffsets(
  text: string,
  mode?: FoldMode,
  maxChars?: number,
  foldFullstop?: boolean,
): FoldedText {
  assertString(text, "text");
  assertValidOptionalUtf16(mode, "mode");
  const mask = loneSurrogateScalarIndices(text);
  const answer = translated(() =>
    wasmModule().fold_with_offsets_json(
      text,
      mode ?? null,
      maxChars ?? null,
      foldFullstop,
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
