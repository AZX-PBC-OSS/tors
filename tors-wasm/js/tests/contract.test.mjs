/**
 * We drive the shared redaction contract corpus through the built package.
 *
 * The JSON files under `tests/contracts/redaction` are the specification of
 * record for the observable redaction domains. This suite validates every file
 * against the shared schema document, then executes every declared case through
 * the package's public exports: `scrubLogText`, `scrubSecrets`, `scrubPii`,
 * `CompiledRedactor`, and `CompiledKeyMatcher`.
 */

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";

import {
  CompiledKeyMatcher,
  CompiledRedactor,
  scrubLogText,
  scrubPii,
  scrubPiiReport,
  scrubSecrets,
  scrubSecretsReport,
} from "@azx-pbc/tors";

import { refused, test, utf16OffsetOfCodePoint, withHandle } from "./support.mjs";

const CORPUS_BASE = new URL("../../../tests/contracts/redaction/", import.meta.url);

function readJson(name) {
  return JSON.parse(readFileSync(new URL(name, CORPUS_BASE), "utf8"));
}

const SCHEMA = readJson("schema.json");

function expectFields(value, required, optional, context) {
  const allowed = new Set([...required, ...optional]);
  const unknown = Object.keys(value).filter((key) => !allowed.has(key)).sort();
  if (unknown.length > 0) {
    throw new Error(`${context} has unknown fields: ${unknown.join(", ")}`);
  }
  const missing = [...required].filter((key) => !(key in value)).sort();
  if (missing.length > 0) {
    throw new Error(`${context} is missing required fields: ${missing.join(", ")}`);
  }
}

function validateSpans(value, spanFields, context) {
  if (!Array.isArray(value)) {
    throw new Error(`${context} expected_spans must be a list`);
  }
  value.forEach((span, index) => {
    if (span === null || typeof span !== "object" || Array.isArray(span)) {
      throw new Error(`${context} span ${index} must be an object`);
    }
    expectFields(span, spanFields, [], `${context} span ${index}`);
    for (const key of ["start", "end"]) {
      if (!Number.isInteger(span[key]) || span[key] < 0) {
        throw new Error(`${context} span ${index} ${key} must be a non-negative integer`);
      }
    }
    for (const key of ["rule", "label"]) {
      if (typeof span[key] !== "string" || span[key].length === 0) {
        throw new Error(`${context} span ${index} ${key} must be a non-empty string`);
      }
    }
  });
}

function validateReportCounts(value, context) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${context} must be an object`);
  }
  for (const [name, count] of Object.entries(value)) {
    if (name.length === 0) {
      throw new Error(`${context} keys must be non-empty strings`);
    }
    if (!Number.isInteger(count) || count < 0) {
      throw new Error(`${context} ${name} must be a non-negative integer`);
    }
  }
}

function validateReportSpans(value, spanFields, redactor, context) {
  if (!Array.isArray(value)) {
    throw new Error(`${context} must be a list`);
  }
  value.forEach((span, index) => {
    if (span === null || typeof span !== "object" || Array.isArray(span)) {
      throw new Error(`${context} span ${index} must be an object`);
    }
    expectFields(span, spanFields, [], `${context} span ${index}`);
    for (const key of ["start", "end"]) {
      if (!Number.isInteger(span[key]) || span[key] < 0) {
        throw new Error(`${context} span ${index} ${key} must be a non-negative integer`);
      }
    }
    if (redactor) {
      for (const key of ["rule", "label"]) {
        if (typeof span[key] !== "string" || span[key].length === 0) {
          throw new Error(`${context} span ${index} ${key} must be a non-empty string`);
        }
      }
    } else if (typeof span.type !== "string" || span.type.length === 0) {
      throw new Error(`${context} span ${index} type must be a non-empty string`);
    }
    if (typeof span.slice !== "string" || span.slice.replaceAll("%%", "").length === 0) {
      throw new Error(`${context} span ${index} slice must be a non-empty string`);
    }
  });
}

function validateSpec(caseValue, schema, context) {
  const { operation, spec } = caseValue;
  if (operation === "scrub_log_text" || operation === "scrub_secrets") {
    if (typeof spec === "string") {
      if (spec.length === 0) {
        throw new Error(`${context} string spec must be non-empty`);
      }
      return;
    }
    if (!Array.isArray(spec) || !spec.every((item) => typeof item === "string" && item)) {
      throw new Error(`${context} spec must be a preset name or a list of rule names`);
    }
    return;
  }
  if (operation === "scrub_pii") {
    if (spec === null || typeof spec !== "object" || Array.isArray(spec)) {
      throw new Error(`${context} pii spec must be an object`);
    }
    expectFields(
      spec,
      ["rules"],
      schema.pii_spec_fields.filter((field) => field !== "rules"),
      `${context} pii spec`,
    );
    if (!Array.isArray(spec.rules) || !spec.rules.every((item) => typeof item === "string" && item)) {
      throw new Error(`${context} pii spec rules must be a list of names`);
    }
    if (
      "families" in spec &&
      (!Array.isArray(spec.families) ||
        !spec.families.every((item) => typeof item === "string" && item))
    ) {
      throw new Error(`${context} pii spec families must be a list of names`);
    }
    return;
  }
  if (operation === "redactor") {
    if (!Array.isArray(spec)) {
      throw new Error(`${context} redactor spec must be a list of rules`);
    }
    spec.forEach((rule, index) => {
      if (rule === null || typeof rule !== "object" || Array.isArray(rule)) {
        throw new Error(`${context} rule ${index} must be an object`);
      }
      expectFields(
        rule,
        ["kind", "name"],
        schema.redactor_rule_fields.filter((field) => field !== "kind" && field !== "name"),
        `${context} rule ${index}`,
      );
      for (const key of ["kind", "name"]) {
        if (typeof rule[key] !== "string" || rule[key].length === 0) {
          throw new Error(`${context} rule ${index} ${key} must be a non-empty string`);
        }
      }
    });
    return;
  }
  if (operation === "key_matcher") {
    if (spec === null || typeof spec !== "object" || Array.isArray(spec)) {
      throw new Error(`${context} key_matcher spec must be an object`);
    }
    expectFields(
      spec,
      ["keys"],
      schema.key_matcher_spec_fields.filter((field) => field !== "keys"),
      `${context} key_matcher spec`,
    );
    if (!Array.isArray(spec.keys) || !spec.keys.every((item) => typeof item === "string" && item)) {
      throw new Error(`${context} key_matcher keys must be a list of names`);
    }
    return;
  }
  throw new Error(`${context} has unknown operation ${String(operation)}`);
}

function validateCorpus(schema, documents) {
  if (schema.schema_version !== 1) {
    throw new Error("schema_version must be 1");
  }
  const domains = schema.domains;
  const documentDomains = Object.keys(documents).sort();
  const schemaDomains = Object.keys(domains).sort();
  if (JSON.stringify(documentDomains) !== JSON.stringify(schemaDomains)) {
    throw new Error(`corpus domains ${documentDomains} do not match schema domains ${schemaDomains}`);
  }
  const supportedSurfaces = new Set(schema.surfaces);
  const seenIds = new Set();
  const cases = [];
  for (const [domain, document] of Object.entries(documents)) {
    if (document === null || typeof document !== "object" || Array.isArray(document)) {
      throw new Error(`${domain} document must be an object`);
    }
    expectFields(
      document,
      schema.file_fields.required,
      schema.file_fields.optional,
      domain,
    );
    if (typeof document.comment !== "string" || document.comment.length === 0) {
      throw new Error(`${domain} comment must be a non-empty string`);
    }
    if (document.schema_version !== schema.schema_version) {
      throw new Error(`${domain} schema_version does not match the schema`);
    }
    if (document.domain !== domain) {
      throw new Error(`${domain} document declares domain ${String(document.domain)}`);
    }
    if (
      !Array.isArray(document.reserved_ids) ||
      !document.reserved_ids.every((item) => typeof item === "string" && item)
    ) {
      throw new Error(`${domain} reserved_ids must be a list of non-empty strings`);
    }
    for (const reservedId of document.reserved_ids) {
      if (seenIds.has(reservedId)) {
        throw new Error(`duplicate reserved or case id ${reservedId}`);
      }
      seenIds.add(reservedId);
    }
    if (!Array.isArray(document.cases)) {
      throw new Error(`${domain} cases must be a list`);
    }
    for (const caseValue of document.cases) {
      if (caseValue === null || typeof caseValue !== "object" || Array.isArray(caseValue)) {
        throw new Error(`${domain} case must be an object`);
      }
      const context = `${domain} case ${String(caseValue.id ?? "<unnamed>")}`;
      expectFields(
        caseValue,
        schema.case_fields.required,
        schema.case_fields.optional,
        context,
      );
      if (typeof caseValue.id !== "string" || caseValue.id.length === 0) {
        throw new Error(`${context} id must be a non-empty string`);
      }
      if (seenIds.has(caseValue.id)) {
        throw new Error(`duplicate reserved or case id ${caseValue.id}`);
      }
      seenIds.add(caseValue.id);
      if (caseValue.domain !== domain) {
        throw new Error(`${context} domain ${String(caseValue.domain)} does not match ${domain}`);
      }
      const { operation } = caseValue;
      if (!domains[domain].includes(operation)) {
        throw new Error(`${context} operation ${String(operation)} is not allowed in ${domain}`);
      }
      if (!(operation in schema.operations)) {
        throw new Error(`${context} has unknown operation ${String(operation)}`);
      }
      const operationSchema = schema.operations[operation];
      validateSpec(caseValue, schema, context);
      if (typeof caseValue.input !== "string") {
        throw new Error(`${context} input must be a string`);
      }
      if (caseValue.options === null || typeof caseValue.options !== "object" || Array.isArray(caseValue.options)) {
        throw new Error(`${context} options must be an object`);
      }
      const allowedOptions = new Set(operationSchema.options);
      const unknownOptions = Object.keys(caseValue.options)
        .filter((key) => !allowedOptions.has(key))
        .sort();
      if (unknownOptions.length > 0) {
        throw new Error(`${context} has unknown options: ${unknownOptions.join(", ")}`);
      }
      const missingOptions = operationSchema.required_options.filter(
        (key) => !(key in caseValue.options),
      );
      if (missingOptions.length > 0) {
        throw new Error(`${context} is missing required options: ${missingOptions.join(", ")}`);
      }
      if ("fold_mode" in caseValue.options) {
        const foldMode = caseValue.options.fold_mode;
        if (typeof foldMode !== "string" || foldMode.length === 0) {
          throw new Error(`${context} fold_mode must be a non-empty string`);
        }
        if (!schema.fold_modes.includes(foldMode)) {
          throw new Error(`${context} unknown fold_mode ${foldMode}`);
        }
        if ("expected_spans" in caseValue) {
          throw new Error(`${context} fold_mode cannot be combined with expected_spans`);
        }
      }
      for (const field of ["must_not_contain", "must_preserve"]) {
        if (
          !Array.isArray(caseValue[field]) ||
          !caseValue[field].every(
            (item) => typeof item === "string" && item.replaceAll("%%", ""),
          )
        ) {
          throw new Error(`${context} ${field} must be a list of non-empty strings`);
        }
      }
      if (!Array.isArray(caseValue.surfaces) || caseValue.surfaces.length === 0) {
        throw new Error(`${context} surfaces must be a non-empty list`);
      }
      if (new Set(caseValue.surfaces).size !== caseValue.surfaces.length) {
        throw new Error(`${context} surfaces contains duplicates`);
      }
      const unknownSurfaces = caseValue.surfaces.filter((surface) => !supportedSurfaces.has(surface));
      if (unknownSurfaces.length > 0) {
        throw new Error(`${context} has unsupported surfaces: ${unknownSurfaces.join(", ")}`);
      }

      if (operationSchema.expectation === "text_or_error") {
        const hasText = "expected_text" in caseValue;
        const hasError = "expected_error_kind" in caseValue;
        if (hasText === hasError) {
          throw new Error(
            `${context} needs exactly one of expected_text and expected_error_kind`,
          );
        }
        if (hasText) {
          if (typeof caseValue.expected_text !== "string") {
            throw new Error(`${context} expected_text must be a string`);
          }
          if ("expected_spans" in caseValue) {
            if (operation !== "redactor") {
              throw new Error(`${context} expected_spans requires the redactor operation`);
            }
            validateSpans(caseValue.expected_spans, schema.span_fields, context);
          }
          if ("refusal_code" in caseValue) {
            throw new Error(`${context} refusal_code needs an error expectation`);
          }
        } else {
          if (!schema.error_kinds.includes(caseValue.expected_error_kind)) {
            throw new Error(
              `${context} unknown expected_error_kind ${String(caseValue.expected_error_kind)}`,
            );
          }
          if (
            "refusal_code" in caseValue &&
            (typeof caseValue.refusal_code !== "string" || caseValue.refusal_code.length === 0)
          ) {
            throw new Error(`${context} refusal_code must be a non-empty string`);
          }
          if ("expected_spans" in caseValue) {
            throw new Error(`${context} expected_spans needs an expected_text`);
          }
        }
        if ("expected_match" in caseValue || "expected_sensitive" in caseValue) {
          throw new Error(`${context} key matcher expectations need key_matcher`);
        }
      } else if (operationSchema.expectation === "match_and_sensitive") {
        if (
          !("expected_match" in caseValue) ||
          !(caseValue.expected_match === null || typeof caseValue.expected_match === "string")
        ) {
          throw new Error(`${context} expected_match must be a string or null`);
        }
        if (typeof caseValue.expected_sensitive !== "boolean") {
          throw new Error(`${context} expected_sensitive must be a boolean`);
        }
        for (const field of [
          "expected_text",
          "expected_error_kind",
          "expected_spans",
          "expected_report",
          "refusal_code",
        ]) {
          if (field in caseValue) {
            throw new Error(`${context} ${field} is not valid for key_matcher`);
          }
        }
      } else {
        throw new Error(`${context} has unknown expectation mode ${String(operationSchema.expectation)}`);
      }
      if ("expected_report" in caseValue) {
        if (!("expected_text" in caseValue)) {
          throw new Error(`${context} expected_report needs an expected_text`);
        }
        const allowedReportFields = schema.report_fields[operation];
        if (allowedReportFields === undefined) {
          throw new Error(`${context} expected_report is not valid for ${String(operation)}`);
        }
        const report = caseValue.expected_report;
        if (report === null || typeof report !== "object" || Array.isArray(report)) {
          throw new Error(`${context} expected_report must be an object`);
        }
        if (Object.keys(report).length === 0) {
          throw new Error(`${context} expected_report must not be empty`);
        }
        expectFields(report, [], allowedReportFields, `${context} expected_report`);
        for (const field of ["redacted", "skipped", "counts"]) {
          if (field in report) {
            validateReportCounts(report[field], `${context} expected_report ${field}`);
          }
        }
        const redactorReport = operation === "redactor";
        const reportSpanFields = redactorReport
          ? schema.report_redactor_span_fields
          : schema.report_typed_span_fields;
        for (const field of ["spans", "folded_spans"]) {
          if (field in report) {
            validateReportSpans(
              report[field],
              reportSpanFields,
              redactorReport,
              `${context} expected_report ${field}`,
            );
          }
        }
      }
      cases.push(caseValue);
    }
  }
  return cases;
}

function loadDocuments(schema) {
  const expected = new Set([
    "schema.json",
    ...Object.keys(schema.domains).map((domain) => `${domain}.json`),
  ]);
  const actual = new Set(
    readdirSync(CORPUS_BASE, { withFileTypes: true })
      .filter((entry) => entry.isFile() && entry.name.endsWith(".json"))
      .map((entry) => entry.name),
  );
  const missing = [...expected].filter((name) => !actual.has(name)).sort();
  const orphan = [...actual].filter((name) => !expected.has(name)).sort();
  if (missing.length > 0 || orphan.length > 0) {
    throw new Error(
      `corpus files do not match schema files: missing [${missing.join(", ")}], orphan [${orphan.join(", ")}]`,
    );
  }
  return Object.fromEntries(
    Object.keys(schema.domains).map((domain) => [domain, readJson(`${domain}.json`)]),
  );
}

const DOCUMENTS = loadDocuments(SCHEMA);
const CASES = validateCorpus(SCHEMA, DOCUMENTS).filter((entry) =>
  entry.surfaces.includes("node"),
);

const SCRUB_OPTION_FIELDS = {
  max_input_chars: "maxInputChars",
  on_limit_exceeded: "onLimitExceeded",
  overflow_replacement: "overflowReplacement",
};

const REDACTOR_OPTION_FIELDS = {
  default_replace: "defaultReplace",
  salt: "salt",
  max_spans: "maxSpans",
  max_input_chars: "maxInputChars",
  max_rounds: "maxRounds",
  on_limit_exceeded: "onLimitExceeded",
  overflow_replacement: "overflowReplacement",
};

const KEY_MATCHER_OPTION_FIELDS = {
  exact_keys: "exactKeys",
  match_mode: "matchMode",
  separators: "separators",
  case_insensitive: "caseInsensitive",
  case_fold: "caseFold",
  split_camel_case: "splitCamelCase",
  separator_equivalence: "separatorEquivalence",
  max_input_chars: "maxInputChars",
  on_limit_exceeded: "onLimitExceeded",
};

function mappedOptions(options, fields) {
  const mapped = {};
  for (const [portable, local] of Object.entries(fields)) {
    if (portable in options) {
      mapped[local] = options[portable];
    }
  }
  return Object.keys(mapped).length > 0 ? mapped : undefined;
}

function splice(value) {
  return value.replaceAll("%%", "");
}

function assertReportSpans(actual, expected, input, context) {
  assert.equal(actual.length, expected.length, `${context}: span count`);
  expected.forEach((want, index) => {
    const got = actual[index];
    const expectedShape = {
      start: utf16OffsetOfCodePoint(input, want.start),
      end: utf16OffsetOfCodePoint(input, want.end),
    };
    for (const [key, value] of Object.entries(want)) {
      if (key !== "start" && key !== "end" && key !== "slice") {
        expectedShape[key] = value;
      }
    }
    assert.deepEqual(got, expectedShape, `${context}[${index}]`);
    assert.equal(input.slice(got.start, got.end), splice(want.slice), `${context}[${index}] slice`);
  });
}

function assertTextCase(caseValue, output) {
  assert.equal(output, splice(caseValue.expected_text), caseValue.id);
  for (const needle of caseValue.must_not_contain) {
    const spliced = splice(needle);
    assert.ok(!output.includes(spliced), `${caseValue.id}: ${spliced} survived the scrub`);
  }
  for (const kept of caseValue.must_preserve) {
    const spliced = splice(kept);
    assert.ok(output.includes(spliced), `${caseValue.id}: ${spliced} was lost`);
  }
}

function expectedErrorCode(caseValue) {
  return (
    caseValue.refusal_code ??
    (caseValue.expected_error_kind === "refused" ? "invalid_spec" : caseValue.expected_error_kind)
  );
}

function assertErrorCase(caseValue, error) {
  assert.equal(error.code, expectedErrorCode(caseValue), caseValue.id);
  for (const needle of caseValue.must_not_contain) {
    const spliced = splice(needle);
    assert.ok(
      !String(error.message).includes(spliced),
      `${caseValue.id}: ${spliced} leaked into the error message`,
    );
  }
}

function errorFrom(caseValue, call) {
  return refused(expectedErrorCode(caseValue), call);
}

test("the shared redaction corpus validates against its schema", () => {
  assert.ok(CASES.length > 0);
  const ids = CASES.map((entry) => entry.id);
  assert.equal(new Set(ids).size, ids.length);
});

test("the shared schema validator rejects corpus drift", () => {
  const topLevelField = structuredClone(DOCUMENTS);
  topLevelField.headers.extra = true;
  assert.throws(() => validateCorpus(SCHEMA, topLevelField), /unknown fields/);

  const clone = structuredClone(DOCUMENTS);
  clone.headers.cases[0].unexpected = true;
  assert.throws(() => validateCorpus(SCHEMA, clone), /unknown fields/);

  const duplicate = structuredClone(DOCUMENTS);
  duplicate.uri.cases[0].id = duplicate.headers.cases[0].id;
  assert.throws(() => validateCorpus(SCHEMA, duplicate), /duplicate/);

  const duplicateReserved = structuredClone(DOCUMENTS);
  duplicateReserved.headers.reserved_ids.push("synthetic-reserved-id");
  duplicateReserved.uri.reserved_ids.push("synthetic-reserved-id");
  assert.throws(() => validateCorpus(SCHEMA, duplicateReserved), /duplicate/);

  const caseReservedCollision = structuredClone(DOCUMENTS);
  caseReservedCollision.headers.reserved_ids.push("synthetic-reserved-id");
  caseReservedCollision.uri.cases[0].id = "synthetic-reserved-id";
  assert.throws(() => validateCorpus(SCHEMA, caseReservedCollision), /duplicate/);

  const unsupported = structuredClone(DOCUMENTS);
  unsupported.headers.cases[0].surfaces.push("ruby");
  assert.throws(() => validateCorpus(SCHEMA, unsupported), /unsupported surfaces/);

  const missing = structuredClone(DOCUMENTS);
  delete missing.headers.cases[0].input;
  assert.throws(() => validateCorpus(SCHEMA, missing), /missing required fields/);

  const disallowedOperation = structuredClone(DOCUMENTS);
  disallowedOperation.headers.cases[0].operation = "key_matcher";
  assert.throws(() => validateCorpus(SCHEMA, disallowedOperation), /operation/);

  const unknownOption = structuredClone(DOCUMENTS);
  unknownOption.headers.cases[0].options.cap = 1;
  assert.throws(() => validateCorpus(SCHEMA, unknownOption), /unknown options/);

  const unknownFoldMode = structuredClone(DOCUMENTS);
  unknownFoldMode.redactor.cases[0].options.fold_mode = "not-a-mode";
  assert.throws(() => validateCorpus(SCHEMA, unknownFoldMode), /fold_mode/);

  for (const invalid of ["", 1]) {
    const invalidFoldMode = structuredClone(DOCUMENTS);
    invalidFoldMode.redactor.cases[0].options.fold_mode = invalid;
    assert.throws(() => validateCorpus(SCHEMA, invalidFoldMode), /fold_mode/);
  }

  const foldedSpans = structuredClone(DOCUMENTS);
  const spansCase = foldedSpans.redactor.cases.find((caseValue) => "expected_spans" in caseValue);
  assert.ok(spansCase, "a redactor case with expected_spans");
  spansCase.options.fold_mode = "nfkc_renderless";
  assert.throws(() => validateCorpus(SCHEMA, foldedSpans), /fold_mode/);

  const missingRequiredOption = structuredClone(DOCUMENTS);
  delete missingRequiredOption.secrets.cases[0].options.salt;
  assert.throws(() => validateCorpus(SCHEMA, missingRequiredOption), /required options/);

  const conflictingExpectations = structuredClone(DOCUMENTS);
  conflictingExpectations.headers.cases[0].expected_error_kind = "input_limit_exceeded";
  assert.throws(() => validateCorpus(SCHEMA, conflictingExpectations), /exactly one/);

  const emptyPreserve = structuredClone(DOCUMENTS);
  emptyPreserve.headers.cases[0].must_preserve = [""];
  assert.throws(() => validateCorpus(SCHEMA, emptyPreserve), /non-empty/);

  const splicedEmptyPreserve = structuredClone(DOCUMENTS);
  splicedEmptyPreserve.headers.cases[0].must_preserve = ["%%"];
  assert.throws(() => validateCorpus(SCHEMA, splicedEmptyPreserve), /non-empty/);

  const standaloneSpans = structuredClone(DOCUMENTS);
  standaloneSpans.headers.cases[0].expected_spans = [];
  assert.throws(() => validateCorpus(SCHEMA, standaloneSpans), /redactor/);

  const unknownExpectation = structuredClone(SCHEMA);
  unknownExpectation.operations.key_matcher.expectation = "unknown";
  assert.throws(() => validateCorpus(unknownExpectation, DOCUMENTS), /unknown expectation mode/);
});

for (const caseValue of CASES) {
  test(`scrub contract: ${caseValue.id}`, () => {
    const { operation } = caseValue;
    const input = splice(caseValue.input);
    const options = caseValue.options;
    if (operation === "scrub_log_text") {
      const limits = mappedOptions(options, SCRUB_OPTION_FIELDS);
      if ("expected_error_kind" in caseValue) {
        const error = errorFrom(caseValue, () => scrubLogText(input, caseValue.spec, limits));
        assertErrorCase(caseValue, error);
        return;
      }
      assertTextCase(caseValue, scrubLogText(input, caseValue.spec, limits));
      return;
    }
    if (operation === "scrub_secrets") {
      const limits = mappedOptions(options, SCRUB_OPTION_FIELDS);
      const salt = options.salt ?? null;
      if ("expected_error_kind" in caseValue) {
        const error = errorFrom(caseValue, () =>
          scrubSecrets(input, caseValue.spec, salt, limits),
        );
        assertErrorCase(caseValue, error);
        return;
      }
      assertTextCase(caseValue, scrubSecrets(input, caseValue.spec, salt, limits));
      if ("expected_report" in caseValue) {
        const report = scrubSecretsReport(
          input,
          caseValue.spec,
          salt,
          mappedOptions(options, { max_input_chars: "maxInputChars" }),
        );
        assert.equal(report.text, splice(caseValue.expected_text), caseValue.id);
        const expectedReport = caseValue.expected_report;
        if ("redacted" in expectedReport) {
          assert.deepEqual(report.redacted, expectedReport.redacted, caseValue.id);
        }
        if ("spans" in expectedReport) {
          assertReportSpans(
            report.spans,
            expectedReport.spans,
            input,
            `${caseValue.id}: report spans`,
          );
        }
      }
      return;
    }
    if (operation === "scrub_pii") {
      const limits = mappedOptions(options, SCRUB_OPTION_FIELDS);
      const salt = options.salt ?? null;
      const families = caseValue.spec.families ?? null;
      if ("expected_error_kind" in caseValue) {
        const error = errorFrom(caseValue, () =>
          scrubPii(input, caseValue.spec.rules, salt, families, limits),
        );
        assertErrorCase(caseValue, error);
        return;
      }
      assertTextCase(
        caseValue,
        scrubPii(input, caseValue.spec.rules, salt, families, limits),
      );
      if ("expected_report" in caseValue) {
        const report = scrubPiiReport(
          input,
          caseValue.spec.rules,
          salt,
          families,
          mappedOptions(options, { max_input_chars: "maxInputChars" }),
        );
        assert.equal(report.text, splice(caseValue.expected_text), caseValue.id);
        const expectedReport = caseValue.expected_report;
        if ("redacted" in expectedReport) {
          assert.deepEqual(report.redacted, expectedReport.redacted, caseValue.id);
        }
        if ("skipped" in expectedReport) {
          assert.deepEqual(report.skipped, expectedReport.skipped, caseValue.id);
        }
        if ("spans" in expectedReport) {
          assertReportSpans(
            report.spans,
            expectedReport.spans,
            input,
            `${caseValue.id}: report spans`,
          );
        }
      }
      return;
    }
    if (operation === "redactor") {
      const redactorOptions = mappedOptions(options, REDACTOR_OPTION_FIELDS);
      const foldMode = options.fold_mode;
      if ("expected_error_kind" in caseValue) {
        const error = errorFrom(caseValue, () => {
          withHandle(CompiledRedactor.fromRules(caseValue.spec, redactorOptions), (redactor) => {
            if (foldMode === undefined) {
              redactor.scrub(input);
            } else {
              redactor.scrubFolded(input, foldMode);
            }
          });
        });
        assertErrorCase(caseValue, error);
        return;
      }
      withHandle(CompiledRedactor.fromRules(caseValue.spec, redactorOptions), (redactor) => {
        const output =
          foldMode === undefined ? redactor.scrub(input) : redactor.scrubFolded(input, foldMode);
        assertTextCase(caseValue, output);
        if ("expected_spans" in caseValue) {
          const spans = redactor.findSpans(input).map(({ start, end, rule, label }) => ({
            start,
            end,
            rule,
            label,
          }));
          assert.deepEqual(spans, caseValue.expected_spans, caseValue.id);
        }
        if ("expected_report" in caseValue) {
          const expectedReport = caseValue.expected_report;
          if ("counts" in expectedReport || "spans" in expectedReport) {
            const report = redactor.scrubReport(input);
            if (foldMode === undefined) {
              assert.equal(report.text, splice(caseValue.expected_text), caseValue.id);
            }
            if ("counts" in expectedReport) {
              assert.deepEqual(report.counts, expectedReport.counts, caseValue.id);
            }
            if ("spans" in expectedReport) {
              assertReportSpans(
                report.spans,
                expectedReport.spans,
                input,
                `${caseValue.id}: report spans`,
              );
              assertReportSpans(
                redactor.findSpans(input),
                expectedReport.spans,
                input,
                `${caseValue.id}: findSpans`,
              );
            }
          }
          if ("folded_spans" in expectedReport) {
            assert.notEqual(foldMode, undefined, caseValue.id);
            assertReportSpans(
              redactor.findSpansFolded(input, { mode: foldMode }),
              expectedReport.folded_spans,
              input,
              `${caseValue.id}: findSpansFolded`,
            );
          }
        }
      });
      return;
    }
    if (operation === "key_matcher") {
      const matcherOptions = mappedOptions(caseValue.spec, KEY_MATCHER_OPTION_FIELDS);
      withHandle(
        CompiledKeyMatcher.fromKeys(caseValue.spec.keys, matcherOptions),
        (matcher) => {
          const expectedMatch =
            typeof caseValue.expected_match === "string"
              ? splice(caseValue.expected_match)
              : caseValue.expected_match;
          assert.equal(matcher.matchingKey(input) ?? null, expectedMatch, caseValue.id);
          assert.equal(matcher.isSensitive(input), caseValue.expected_sensitive, caseValue.id);
        },
      );
      return;
    }
    assert.fail(`unhandled operation ${String(operation)}`);
  });
}
