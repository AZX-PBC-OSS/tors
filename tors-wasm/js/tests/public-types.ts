import {
  AUTH_HEADER_SCHEMES,
  CompiledKeyMatcher,
  CompiledRedactor,
  foldWithOffsets,
  scrubLogText,
  scrubPii,
  scrubPiiReport,
  scrubSecrets,
  scrubSecretsReport,
  stripControls,
  stripUnstorable,
  unfoldSpans,
  type AnchorName,
  type AuthHeaderScheme,
  type BoundaryName,
  type CharsetName,
  type CompiledSpan,
  type ControlMode,
  type FoldedFindSpansOptions,
  type FoldMode,
  type FoldOptions,
  type FoldWithOffsetsMode,
  type FoldWithOffsetsOptions,
  type FoldedText,
  type KeyCaseFold,
  type KeyMatcherLimitExceededAction,
  type KeyMatcherOptions,
  type KeyMatchName,
  type LimitExceededAction,
  type LogRulePreset,
  type LogRules,
  type PiiRulePreset,
  type QuoteModeName,
  type RedactTargetName,
  type RedactorOptions,
  type RedactorReport,
  type ReplaceSpec,
  type ScrubLimitOptions,
  type ScrubReportLimitOptions,
  type SecretRulePreset,
  type SecretRules,
  type SpanInput,
  type StripMode,
  type TorsErrorCode,
  type UrlRuleOptions,
  type UrlRuleSpec,
  type ValidatorName,
} from "../src/index.js";
import {
  Replace,
  Rule,
  Seg,
  type KeyCaseFold as BuildersKeyCaseFold,
  type LiteralsRuleSpec,
  type PrefixRuleSpec,
  type RuleAllowlistOptions,
  type RuleSpec,
  type SegmentSpec,
} from "../src/builders.js";
import {
  ANCHOR_NAMES,
  BOUNDARY_NAMES,
  CHARSET_NAMES,
  CONTROL_MODE_NAMES,
  CONTROL_REPLACEMENT_NAMES,
  FOLD_MODE_NAMES,
  FOLD_WITH_OFFSETS_MODE_NAMES,
  KEY_CASE_FOLD_NAMES,
  KEY_MATCH_NAMES,
  KEY_MATCHER_LIMIT_POLICY_NAMES,
  LIMIT_POLICY_NAMES,
  LOG_RULE_PRESET_NAMES,
  PII_RULE_PRESET_NAMES,
  QUOTE_MODE_NAMES,
  REDACT_TARGET_NAMES,
  REPLACE_MODE_NAMES,
  RULE_KIND_NAMES,
  SECRET_RULE_PRESET_NAMES,
  SEGMENT_KIND_NAMES,
  STRIP_MODE_NAMES,
  VALIDATOR_NAMES,
} from "../src/vocabulary.js";

declare const folded: FoldedText;
declare const compiled: CompiledSpan;

// The NFKC modes and the ideographic-full-stop flag are part of the public fold surface,
// and the end map is optional on a hand-built BMP result.
const nfkcFolded: FoldedText = foldWithOffsets("ｓｋ－", "nfkc_renderless", 64, true);
const diMode: FoldMode = "nfkc_default_ignorable";
const diFolded: FoldedText = foldWithOffsets("4111\u20631111\n", diMode, 64, true);
const noFullstop: FoldedText = foldWithOffsets("end。", "nfkc_invisible", undefined, false);
void diFolded;

// Pin the exact closed mode unions and their exact `{"compact_alnum"}` difference:
// adding or removing a member on either side without updating this contract fails tsc.
type AssertExact<A, B> = [A] extends [B] ? ([B] extends [A] ? true : never) : never;
const _charsetNameExact: AssertExact<CharsetName, (typeof CHARSET_NAMES)[number]> = true;
const _boundaryNameExact: AssertExact<BoundaryName, (typeof BOUNDARY_NAMES)[number]> = true;
const _validatorNameExact: AssertExact<ValidatorName, (typeof VALIDATOR_NAMES)[number]> = true;
const _keyMatchNameExact: AssertExact<KeyMatchName, (typeof KEY_MATCH_NAMES)[number]> = true;
const _anchorNameExact: AssertExact<AnchorName, (typeof ANCHOR_NAMES)[number]> = true;
const _quoteModeNameExact: AssertExact<QuoteModeName, (typeof QUOTE_MODE_NAMES)[number]> = true;
const _redactTargetNameExact: AssertExact<
  RedactTargetName,
  (typeof REDACT_TARGET_NAMES)[number]
> = true;
const _keyCaseFoldExact: AssertExact<KeyCaseFold, (typeof KEY_CASE_FOLD_NAMES)[number]> = true;
const _logRulePresetExact: AssertExact<
  LogRulePreset,
  (typeof LOG_RULE_PRESET_NAMES)[number]
> = true;
const _secretRulePresetExact: AssertExact<
  SecretRulePreset,
  (typeof SECRET_RULE_PRESET_NAMES)[number]
> = true;
const _piiRulePresetExact: AssertExact<
  PiiRulePreset,
  (typeof PII_RULE_PRESET_NAMES)[number]
> = true;
const _logRulesPresetExact: AssertExact<
  Extract<LogRules, string>,
  (typeof LOG_RULE_PRESET_NAMES)[number]
> = true;
const _secretRulesPresetExact: AssertExact<
  Extract<SecretRules, string>,
  (typeof SECRET_RULE_PRESET_NAMES)[number]
> = true;
const _replaceModeExact: AssertExact<
  Extract<ReplaceSpec, { readonly mode: unknown }>["mode"],
  (typeof REPLACE_MODE_NAMES)[number]
> = true;
const _segmentKindExact: AssertExact<
  SegmentSpec["kind"],
  (typeof SEGMENT_KIND_NAMES)[number]
> = true;
const _ruleKindExact: AssertExact<RuleSpec["kind"], (typeof RULE_KIND_NAMES)[number]> = true;
const _limitExceededActionExact: AssertExact<
  LimitExceededAction,
  (typeof LIMIT_POLICY_NAMES)[number]
> = true;
const _keyMatcherLimitExceededActionExact: AssertExact<
  KeyMatcherLimitExceededAction,
  (typeof KEY_MATCHER_LIMIT_POLICY_NAMES)[number]
> = true;
const _stripModeExact: AssertExact<StripMode, (typeof STRIP_MODE_NAMES)[number]> = true;
const _controlModeExact: AssertExact<ControlMode, (typeof CONTROL_MODE_NAMES)[number]> = true;
const _stripControlsReplacementExact: AssertExact<
  NonNullable<Parameters<typeof stripControls>[3]>,
  (typeof CONTROL_REPLACEMENT_NAMES)[number]
> = true;
const _foldModeExact: AssertExact<FoldMode, (typeof FOLD_MODE_NAMES)[number]> = true;
const _foldWithOffsetsModeExact: AssertExact<
  FoldWithOffsetsMode,
  (typeof FOLD_WITH_OFFSETS_MODE_NAMES)[number]
> = true;
const _foldModeExtraExact: AssertExact<
  Exclude<FoldWithOffsetsMode, FoldMode>,
  "compact_alnum"
> = true;
const _redactorModesSubsetExact: AssertExact<
  Exclude<FoldMode, FoldWithOffsetsMode>,
  never
> = true;
// @ts-expect-error -- `compact_alnum` is search-only and not a redactor `FoldMode`.
const notRedactorMode: FoldMode = "compact_alnum";
void _charsetNameExact;
void _boundaryNameExact;
void _validatorNameExact;
void _keyMatchNameExact;
void _anchorNameExact;
void _quoteModeNameExact;
void _redactTargetNameExact;
void _keyCaseFoldExact;
void _logRulePresetExact;
void _secretRulePresetExact;
void _piiRulePresetExact;
void _logRulesPresetExact;
void _secretRulesPresetExact;
void _replaceModeExact;
void _segmentKindExact;
void _ruleKindExact;
void _limitExceededActionExact;
void _keyMatcherLimitExceededActionExact;
void _stripModeExact;
void _controlModeExact;
void _stripControlsReplacementExact;
void _foldModeExact;
void _foldWithOffsetsModeExact;
void _foldModeExtraExact;
void _redactorModesSubsetExact;
void notRedactorMode;

// The search-only mode and the stage flags ride the options overload; every legacy
// `FoldMode` value is still a valid `FoldWithOffsetsMode`.
const searchMode: FoldWithOffsetsMode = "compact_alnum";
const legacyAsSearch: FoldWithOffsetsMode = "minimal";
const searchOptions: FoldWithOffsetsOptions = {
  mode: searchMode,
  maxChars: 64,
  foldFullstop: false,
  casefold: true,
  collapseWhitespace: false,
  foldTypographic: false,
};
const searchFolded: FoldedText = foldWithOffsets("ｓｋ－", searchOptions);
const legacyOptionsFolded: FoldedText = foldWithOffsets("ｓｋ－", {
  mode: legacyAsSearch,
});
void searchFolded;
void legacyOptionsFolded;
void nfkcFolded;
void noFullstop;

// The control-scrub surface: the mode names are a closed pair, the mode argument is
// optional, and anything else is refused at compile time. The ANSI flag is a boolean and
// the replacement is the closed `" " | ""` pair.
const scrubbedC0: string = stripControls("a\u0000b");
const scrubbedNonprintable: string = stripControls("a\u00a0b", "nonprintable");
const explicitMode: ControlMode = "c0";
const scrubbedAnsi: string = stripControls("a\u001b[31mb", "c0", true);
const scrubbedDeleted: string = stripControls("a\u0000b", "c0", false, "");
void scrubbedC0;
void scrubbedNonprintable;
void explicitMode;
void scrubbedAnsi;
void scrubbedDeleted;
// @ts-expect-error -- the replacement policy is a closed pair, never an arbitrary string.
stripControls("a", "c0", false, "x");

// The storage-safety deletion takes exactly one text argument.
const storable: string = stripUnstorable("a\u0000b\ud800c");
void storable;
// @ts-expect-error -- text is a string, never a number.
stripUnstorable(1);

// @ts-expect-error -- the ANSI flag is a boolean, not its string spelling.
stripControls("a", "c0", "true");
const handBuilt: FoldedText = { text: "ab", utf16Length: 2, origins: [0, 1] };
unfoldSpans(nfkcFolded, [[0, 2]]);
unfoldSpans(noFullstop, [[0, 1]]);
unfoldSpans(handBuilt, [[0, 2]]);
const endMap: readonly number[] | null | undefined = nfkcFolded.originEnds;
void endMap;

// External interfaces and inline metadata-bearing objects are both valid inputs.
const input: SpanInput = compiled;
unfoldSpans(folded, [input]);
unfoldSpans(folded, [compiled]);
unfoldSpans(folded, [{ rule: "credential", label: "secret", start: 1, end: 2 }]);
unfoldSpans(folded, [{ type: "aws_access_key", start: 1, end: 2 }]);
unfoldSpans(folded, [[0, 1]]);
unfoldSpans(folded, [{ type: "aws_access_key", start: 1, end: 2 }, [0, 1]]);
// Mapping preserves the input's element type, including compiled-span metadata.
const mappedCompiled: CompiledSpan[] = unfoldSpans(folded, [compiled]);
void mappedCompiled;

// Every rule kind is a `RuleSpec`, and a builder's own kind narrows it.
const rules: readonly RuleSpec[] = [
  Rule.builtin("jwt", "log:jwt_tokens", { stage: 2 }),
  Rule.builtin("userinfo_full", "log:uri_userinfo_full"),
  Rule.builtin("bearer", "log:bare_bearer"),
  // Every namespace preset is one built-in rule spelling.
  Rule.builtin("log_default", "log:default"),
  Rule.builtin("log_all", "log:all"),
  Rule.builtin("secret_default", "secret:default"),
  Rule.builtin("secret_all", "secret:all"),
  Rule.builtin("pii_default", "pii:default"),
  Rule.builtin("pii_structured", "pii:structured"),
  Rule.builtin("pii_all", "pii:all"),
  Rule.prefix("sk", ["sk-"], {
    minTail: 4,
    escapeCarveouts: true,
    replace: Replace.maskCapture(),
  }),
  Rule.segment("marker", [
    Seg.literal("abc"),
    Seg.run("hex", { min: 8 }),
    Seg.delimited("/", "path_seg", {
      minParts: 1,
      maxParts: 4,
      minPartLen: 2,
      maxPartLen: 16,
      trailingDelim: true,
      capture: true,
    }),
    Seg.repeat(Seg.digits(2), { min: 1, max: 3, sep: "-", capture: false }),
  ]),
  Rule.context(
    "dob",
    ["dob"],
    [Seg.digits(2), Seg.literal("/"), Seg.digits(2), Seg.literal("/"), Seg.digits(4)],
    { maxSepBytes: 12, redactTarget: "full", validator: "calendar_date" },
  ),
  Rule.kv("password", ["password"], {
    keyMatch: "segment",
    anchors: ["query"],
    quoteModes: ["double", "unquoted"],
    allowSpaces: true,
    preserveKey: false,
    splitCamelCase: true,
    separatorEquivalence: true,
    caseFold: "unicode",
    allowPrefixes: ["vault:"],
    allowExact: ["public"],
    allowCaseInsensitive: true,
  }),
  Rule.literals("known_secret", ["cg-secret-one", "cg-secret-two"], {
    caseInsensitive: true,
    leftBoundary: "token",
    rightBoundary: "none",
    validator: "has_digit",
    allowExact: ["public"],
    allowCaseInsensitive: true,
    label: "known",
    priority: 1,
    stage: 0,
    replace: Replace.literal("[known]"),
  }),
  Rule.url("outbound", {
    schemes: ["http", "https"],
    allowHosts: ["*.example.test", "10.0.0.1", "[::1]"],
    allowExact: ["https://user:pw@allowlisted.example"],
    label: "outbound",
    stage: 3,
    replace: Replace.template("<{label}>"),
  }),
];
const prefix: PrefixRuleSpec = Rule.prefix("p", ["p-"]);
const literals: LiteralsRuleSpec = Rule.literals("l", ["l-"], { caseInsensitive: true });
const urlRule: UrlRuleSpec = Rule.url("u");
// A hand-written portable spec may omit both lists and take their schema defaults.
const portableUrlRule: UrlRuleSpec = { kind: "url", name: "portable" };
CompiledRedactor.fromRules([portableUrlRule]);
const urlOptions: UrlRuleOptions = { schemes: ["ftp"], allowHosts: [] };
Rule.url("u", urlOptions);
// @ts-expect-error -- a url rule carries no validator, and the spec type says so.
const urlWithValidator: UrlRuleSpec = { kind: "url", name: "u", validator: "ipv4" };
void urlRule;
void urlWithValidator;
// The round budget and the code a spent one reports are part of the public contract.
const roundOptions: RedactorOptions = { maxRounds: 4 };
CompiledRedactor.fromRules([Rule.url("u")], roundOptions);
// @ts-expect-error -- the round budget is a number, never its string spelling.
CompiledRedactor.fromRules([], { maxRounds: "2" });
const roundCode: TorsErrorCode = "round_limit_exceeded";
// Extract remains deletion-sensitive even though the public union accepts future strings.
const _roundCodeExact: AssertExact<
  Extract<TorsErrorCode, "round_limit_exceeded">,
  "round_limit_exceeded"
> = true;
void roundCode;
void _roundCodeExact;
void literals;

// The exemption options are one shared shape on every rule builder, built-in rules
// included, and the builder subpath publishes the key-fold vocabulary it uses so a
// spec can be built without loading the compiled module.
const allowlistOptions: RuleAllowlistOptions = {
  allowPrefixes: ["/v1/"],
  allowExact: ["public"],
  allowCaseInsensitive: true,
};
Rule.builtin("bearer", "log:bare_bearer", allowlistOptions);
Rule.prefix("p", ["p-"], allowlistOptions);
Rule.segment("s", [Seg.literal("abc")], allowlistOptions);
Rule.context("c", ["dob"], [Seg.digits(8)], allowlistOptions);
Rule.kv("k", ["password"], allowlistOptions);
Rule.literals("l", ["l-"], allowlistOptions);
Rule.url("u", allowlistOptions);
const builderFold: BuildersKeyCaseFold = "unicode";
const sharedFold: KeyCaseFold = builderFold;
void sharedFold;
// @ts-expect-error -- a built-in rule carries no validator, but it does carry the allowlists.
Rule.builtin("bearer", "log:bare_bearer", { validator: "luhn" });
// @ts-expect-error -- a url rule carries no validator either; its allowlists still apply.
Rule.url("u", { validator: "luhn" });
// @ts-expect-error -- an invented preset alias is not a built-in spelling.
Rule.builtin("log", "log:none");
// @ts-expect-error -- a preset is always namespaced.
Rule.builtin("log", "default");
// @ts-expect-error -- the log namespace has no structured preset.
Rule.builtin("log", "log:structured");
// @ts-expect-error -- the secret namespace has no structured preset.
Rule.builtin("secret", "secret:structured");
// @ts-expect-error -- ASCII and Unicode are the only key folds a kv rule takes.
Rule.kv("k", ["password"], { caseFold: "full" });
// @ts-expect-error -- the allowlist case flag is a boolean, not its string spelling.
Rule.kv("k", ["password"], { allowCaseInsensitive: "yes" });
// @ts-expect-error -- a literals rule's case flag is a boolean, not its string spelling.
Rule.literals("l", ["l-"], { caseInsensitive: "yes" });
// @ts-expect-error -- a literals rule's boundaries use the shared boundary vocabulary.
Rule.literals("l", ["l-"], { leftBoundary: "sideways" });

/**
 * A `using` block releases both compiled handles on every exit path, which only
 * type-checks because both classes implement `Disposable`.
 */
export function scrubWithHandles(): readonly string[] {
  // The two opt-in segmentations are part of the published options type, alone and composed.
  const camelOnly: KeyMatcherOptions = { splitCamelCase: true, separators: "" };
  const equivalent: KeyMatcherOptions = { separatorEquivalence: true };
  const composed: KeyMatcherOptions = { splitCamelCase: true, separatorEquivalence: true };
  // Case folding is a closed pair of names, and omitting it is the ASCII default
  // (`exactOptionalPropertyTypes` forbids spelling that omission as `undefined` here;
  // the runtime spelling is covered by the JS suite).
  const unicodeFold: KeyCaseFold = "unicode";
  const unicodeFolding: KeyMatcherOptions = { caseFold: unicodeFold };
  const asciiFolding: KeyMatcherOptions = { caseFold: "ascii" };
  // @ts-expect-error -- full folding is deliberately not a supported key fold.
  const invalidFold: KeyCaseFold = "full";
  // @ts-expect-error -- the options field keeps the same closed vocabulary.
  const invalidFolding: KeyMatcherOptions = { caseFold: "full" };
  void invalidFold;
  void invalidFolding;
  using redactor = CompiledRedactor.fromRules(rules, { maxSpans: 8, salt: null });
  using defaultRedactor = CompiledRedactor.fromRules([Rule.prefix("q", ["q-"], null)], null);
  const limitAction: LimitExceededAction = "redact";
  using limited = CompiledRedactor.fromRules(rules, {
    maxInputChars: 1024,
    onLimitExceeded: limitAction,
    overflowReplacement: "***",
  });
  using throwing = CompiledRedactor.fromRules(rules, { maxInputChars: 0, onLimitExceeded: "throw" });
  const keyLimitAction: KeyMatcherLimitExceededAction = "match";
  using limitedMatcher = CompiledKeyMatcher.fromKeys(["token"], {
    maxInputChars: 64,
    onLimitExceeded: keyLimitAction,
  });
  // @ts-expect-error -- redaction is the redactor's policy, never a key-match answer.
  using invalidMatcherPolicy = CompiledKeyMatcher.fromKeys(["token"], { onLimitExceeded: "redact" });
  using matcher = CompiledKeyMatcher.fromKeys(["token"], { matchMode: "segment" });
  using defaultMatcher = CompiledKeyMatcher.fromKeys(["token"], null);
  using camelMatcher = CompiledKeyMatcher.fromKeys(["api"], camelOnly);
  using equivalentMatcher = CompiledKeyMatcher.fromKeys(["api_key"], equivalent);
  using composedMatcher = CompiledKeyMatcher.fromKeys(["api_key"], composed);
  using unicodeMatcher = CompiledKeyMatcher.fromKeys(["passwd"], unicodeFolding);
  using asciiMatcher = CompiledKeyMatcher.fromKeys(["passwd"], asciiFolding);
  void defaultRedactor;
  void throwing;
  void limitedMatcher;
  void defaultMatcher;
  void scrubLogText("text", null);
  void scrubLogText("text", "all");
  void scrubLogText("text", ["uri_userinfo_full"]);
  void scrubLogText("text", ["bare_bearer"]);
  void scrubLogText("text", ["uri_query_creds_bare"]);
  void scrubLogText("text", ["auth_headers_extended"]);
  void scrubLogText("text", ["uri_userinfo_passwordless"]);
  void scrubLogText("text", ["auth_headers_strict"]);
  void scrubLogText("text", ["bare_bearer_strict"]);
  void scrubLogText("text", ["api_key_headers"]);
  // The published scheme table is a readonly tuple of literals, and its element
  // type is exactly the schemes the auth-header lanes accept.
  const schemes: readonly AuthHeaderScheme[] = AUTH_HEADER_SCHEMES;
  const scheme: AuthHeaderScheme = "AWS4-HMAC-SHA256";
  const schemeTable: readonly string[] = AUTH_HEADER_SCHEMES;
  // @ts-expect-error -- the table is closed: an unlisted scheme is not one.
  const unknownScheme: AuthHeaderScheme = "NotAScheme";
  void schemes;
  void scheme;
  void schemeTable;
  void unknownScheme;
  void scrubSecrets("text", null, null);
  void scrubSecretsReport("text", null, null);
  void scrubPii("text", null, null, null);
  void scrubPiiReport("text", null, null, null);
  // The scrubbers' input limit is the compiled redactor's option vocabulary.
  const scrubLimit: LimitExceededAction = "redact";
  const scrubLimits: ScrubLimitOptions = { maxInputChars: 8, onLimitExceeded: scrubLimit };
  void scrubLogText("text", null, { maxInputChars: 8 });
  void scrubLogText("text", "all", {
    ...scrubLimits,
    overflowReplacement: "[too long]",
  });
  void scrubSecrets("text", null, null, { maxInputChars: 8 });
  void scrubPii("text", null, null, null, { maxInputChars: 8, onLimitExceeded: "throw" });
  // A report takes the cap alone: it never has an overflow answer.
  const reportLimits: ScrubReportLimitOptions = { maxInputChars: 8 };
  void scrubSecretsReport("text", null, null, reportLimits);
  void scrubPiiReport("text", null, null, null, reportLimits);
  // @ts-expect-error -- a report has no overflow answer to configure.
  void scrubPiiReport("text", null, null, null, { onLimitExceeded: "redact" });
  // @ts-expect-error -- the action is the closed pair, never an arbitrary word.
  void scrubLogText("text", null, { onLimitExceeded: "ignore" });

  const report: RedactorReport = redactor.scrubReport("text");
  const matched: string | undefined = matcher.matchingKey("x.token");
  const camelMatched: string | undefined = camelMatcher.matchingKey("userApiKey");
  const equivalentMatched: string | undefined = equivalentMatcher.matchingKey("x-api-key");
  const composedMatched: string | undefined = composedMatcher.matchingKey("xApiKey");
  const unicodeMatched: string | undefined = unicodeMatcher.matchingKey("x.pa\u017fswd");
  const asciiMatched: string | undefined = asciiMatcher.matchingKey("x.passwd");
  const spans: readonly CompiledSpan[] = redactor.findSpans("text", false);
  const foldedOptions: FoldedFindSpansOptions = {
    mode: diMode,
    maxChars: 64,
    foldFullstop: true,
    resolveOverlaps: false,
  };
  const foldedSpans: readonly CompiledSpan[] = limited.findSpansFolded("text", foldedOptions);
  const defaultFoldedSpans: readonly CompiledSpan[] = limited.findSpansFolded("text", null);
  const foundFolded: boolean = redactor.containsFolded("text", "nfkc_renderless", 64, true);
  const foundDiFolded: boolean = redactor.containsFolded("text", diMode, 64, false);
  // A classification is a plain string array; the folded one takes the fold options alone.
  const matchedLabels: string[] = redactor.matchedLabels("text");
  const foldedLabels: FoldOptions = { mode: diMode, maxChars: 64, foldFullstop: true };
  const foundLabels: string[] = limited.matchedLabelsFolded("text", foldedLabels);
  const defaultFoundLabels: string[] = limited.matchedLabelsFolded("text", null);
  // @ts-expect-error -- a label set has no span resolution to configure.
  limited.matchedLabelsFolded("text", { resolveOverlaps: false });
  const foldedText: string = redactor.scrubFolded("text", "nfkc_invisible", 64, false);
  const diFoldedText: string = redactor.scrubFolded("text", diMode, 64, true);
  void foundDiFolded;
  void diFoldedText;
  const count: number = prefix.min_tail ?? 0;
  return [
    ...report.spans.map((span) => `${span.rule}:${span.start}-${span.end}`),
    ...spans.map((span) => span.label),
    ...foldedSpans.map((span) => `${span.rule}:${span.start}-${span.end}`),
    ...defaultFoldedSpans.map((span) => span.label),
    ...matchedLabels,
    ...foundLabels,
    ...defaultFoundLabels,
    `${matched ?? ""}:${camelMatched ?? ""}:${equivalentMatched ?? ""}`,
    `${composedMatched ?? ""}:${unicodeMatched ?? ""}:${asciiMatched ?? ""}`,
    `${count}:${foldedText}`,
    String(foundFolded),
  ];
}
