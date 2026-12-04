/**
 * The built-in scrub, fold and unfold functions, typed for Node and Bun.
 *
 * Each function validates the string arguments this boundary owns — a wrong-typed value
 * is refused rather than coerced by the module, and a lone surrogate has no UTF-8
 * spelling, so it is refused here rather than silently replaced with U+FFFD on the way
 * into the module — then delegates to the compiled module. Every other refusal is the
 * crate's: the preset and mode names it does not know, a numeric limit it cannot accept,
 * a span outside the folded text.
 */

import { assertValidOptionalUtf16, assertValidUtf16 } from "./errors.js";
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
 * `nfkc_invisible` and `nfkc_renderless` normalize each scalar to NFKC (the latter also
 * drops everything that renders nothing and folds the Turkish dotted/dotless I to `i`),
 * which is what defeats fullwidth, ligature, Kelvin, long-s and Turkish-I evasions. The
 * four table modes only delete scalars.
 */
export type FoldMode =
  | "nfkc_invisible"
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
 * `rules` absent or `"default"` runs the high-precision default set; `"all"` adds the
 * opt-in truncated-PEM lane; an array selects exactly the named rules.
 *
 * One call returns the stable, fully redacted value: the core repeats the whole
 * rule chain until a round leaves the text unchanged (at most 32 rounds), failing
 * closed to `"***"` when the value is still changing at the cap. A cross-rule
 * interaction (`scrubLogText("x://u?pwd=a/b&:pw@h")` returns
 * `"x://u?pwd=***&:***@h"`) therefore arrives fully redacted, and the result never
 * needs reapplying.
 */
export function scrubLogText(text: string, rules?: LogRules): string {
  assertValidUtf16(text, "text");
  return translated(() => wasmModule().scrub_log_text(text, presetOrList(rules)));
}

/**
 * Replace each vendor secret matched by `rules` with a correlation token.
 *
 * The token keeps the rule's head and hashes the secret under `salt`, so the same
 * secret scrubs to the same token across log lines.
 */
export function scrubSecrets(text: string, rules?: SecretRules, salt?: string): string {
  assertValidUtf16(text, "text");
  assertValidOptionalUtf16(salt, "salt");
  return translated(() => wasmModule().scrub_secrets(text, presetOrList(rules), salt ?? null));
}

/** {@link scrubSecrets}, plus what fired and the spans it replaced in the input. */
export function scrubSecretsReport(
  text: string,
  rules?: SecretRules,
  salt?: string,
): SecretReport {
  assertValidUtf16(text, "text");
  assertValidOptionalUtf16(salt, "salt");
  const answer = translated(() =>
    wasmModule().scrub_secrets_report_json(text, presetOrList(rules), salt ?? null),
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
  rules?: readonly PiiRuleName[],
  salt?: string,
  families?: readonly string[],
): string {
  assertValidUtf16(text, "text");
  assertValidOptionalUtf16(salt, "salt");
  return translated(() =>
    wasmModule().scrub_pii(
      text,
      listJson(rules, "rules"),
      salt ?? null,
      listJson(families, "families"),
    ),
  );
}

/** {@link scrubPii}, plus what fired, what the family selection skipped, and the spans. */
export function scrubPiiReport(
  text: string,
  rules?: readonly PiiRuleName[],
  salt?: string,
  families?: readonly string[],
): PiiReport {
  assertValidUtf16(text, "text");
  assertValidOptionalUtf16(salt, "salt");
  const answer = translated(() =>
    wasmModule().scrub_pii_report_json(
      text,
      listJson(rules, "rules"),
      salt ?? null,
      listJson(families, "families"),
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
 * whitespace and invisible formatting characters alone are not ink.
 */
export function hasVisibleInk(text: string): boolean {
  assertValidUtf16(text, "text");
  return translated(() => wasmModule().has_visible_ink(text));
}

/** Delete every scalar `mode`'s table marks as invisible; absent means `"renderless"`. */
export function stripInvisible(text: string, mode?: StripMode): string {
  assertValidUtf16(text, "text");
  assertValidOptionalUtf16(mode, "mode");
  return translated(() => wasmModule().strip_invisible(text, mode ?? null));
}

/**
 * Replace every maximal run of control characters in `text` with one ASCII space.
 *
 * `"c0"` (the default) scrubs the C0 controls and DEL — `\t`, `\n` and `\r` included —
 * the shape single-line display text needs before it is stored or served. `"nonprintable"`
 * is the maximal scrub: every non-printable scalar (C0, DEL, C1, line and paragraph
 * separators, bidi and format controls, non-ASCII spaces) collapses to one space.
 */
export function stripControls(text: string, mode?: ControlMode): string {
  assertValidUtf16(text, "text");
  assertValidOptionalUtf16(mode, "mode");
  return translated(() => wasmModule().strip_controls(text, mode ?? null));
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
 */
export function foldWithOffsets(
  text: string,
  mode?: FoldMode,
  maxChars?: number,
  foldFullstop?: boolean,
): FoldedText {
  assertValidUtf16(text, "text");
  assertValidOptionalUtf16(mode, "mode");
  const answer = translated(() =>
    wasmModule().fold_with_offsets_json(
      text,
      mode ?? null,
      maxChars ?? null,
      foldFullstop,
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
function presetOrList(rules: "default" | "all" | readonly string[] | undefined): string | null {
  if (rules === undefined) {
    return null;
  }
  if (typeof rules === "string") {
    assertValidUtf16(rules, "rules");
    return rules;
  }
  return listJson(rules, "rules");
}

/** A name selection as the JSON array the crate reads, or absent. */
function listJson(names: readonly string[] | undefined, argument: string): string | null {
  if (names === undefined) {
    return null;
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
