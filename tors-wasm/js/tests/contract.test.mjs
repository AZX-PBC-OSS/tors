/**
 * We drive the shared redaction contract corpus through the built package.
 *
 * The JSON files under `tests/contracts/redaction` are the specification of
 * record for the observable redaction domains. The Python and Rust harnesses
 * validate corpus documents against the shared JSON Schema; this suite checks
 * the cross-file invariants and executes every declared case through the
 * package's public exports: `scrubLogText`, `scrubSecrets`, `scrubPii`,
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

function declaredDomains(schema) {
  return schema.properties.domain.enum;
}

function checkCorpusInvariants(schema, documents) {
  const documentDomains = Object.keys(documents).sort();
  const expectedDomains = [...declaredDomains(schema)].sort();
  if (JSON.stringify(documentDomains) !== JSON.stringify(expectedDomains)) {
    throw new Error(
      `corpus domains ${documentDomains} do not match schema domains ${expectedDomains}`,
    );
  }
  const seenIds = new Set();
  for (const [domain, document] of Object.entries(documents)) {
    if (document === null || typeof document !== "object" || Array.isArray(document)) {
      throw new Error(`${domain} document must be an object`);
    }
    if (document.domain !== domain) {
      throw new Error(`${domain} document declares domain ${String(document.domain)}`);
    }
    if (!Array.isArray(document.reserved_ids)) {
      throw new Error(`${domain} reserved_ids must be a list`);
    }
    for (const reservedId of document.reserved_ids) {
      if (typeof reservedId !== "string" || reservedId.length === 0) {
        throw new Error(`${domain} reserved_ids entries must be non-empty strings`);
      }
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
      if (typeof caseValue.id !== "string" || caseValue.id.length === 0) {
        throw new Error(`${domain} case id must be a non-empty string`);
      }
      if (seenIds.has(caseValue.id)) {
        throw new Error(`duplicate reserved or case id ${caseValue.id}`);
      }
      seenIds.add(caseValue.id);
      if (caseValue.domain !== domain) {
        throw new Error(`${domain} case ${caseValue.id} domain does not match ${domain}`);
      }
      for (const field of ["must_not_contain", "must_preserve"]) {
        if (!Array.isArray(caseValue[field])) {
          throw new Error(`${domain} case ${caseValue.id} ${field} must be a list`);
        }
        for (const needle of caseValue[field]) {
          if (typeof needle !== "string" || splice(needle).length === 0) {
            throw new Error(
              `${domain} case ${caseValue.id} ${field} entries must be non-empty after splicing`,
            );
          }
        }
      }
      const report = caseValue.expected_report;
      if (report !== null && typeof report === "object" && !Array.isArray(report)) {
        for (const field of ["spans", "folded_spans"]) {
          if (!Array.isArray(report[field])) {
            continue;
          }
          for (const span of report[field]) {
            if (
              span !== null &&
              typeof span === "object" &&
              typeof span.slice === "string" &&
              splice(span.slice).length === 0
            ) {
              throw new Error(
                `${domain} case ${caseValue.id} expected_report ${field} slice must be non-empty after splicing`,
              );
            }
          }
        }
      }
    }
  }
}

function loadDocuments(schema) {
  const domains = declaredDomains(schema);
  const expected = new Set([
    "schema.json",
    ...domains.map((domain) => `${domain}.json`),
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
  return Object.fromEntries(domains.map((domain) => [domain, readJson(`${domain}.json`)]));
}

const DOCUMENTS = loadDocuments(SCHEMA);
checkCorpusInvariants(SCHEMA, DOCUMENTS);
const CASES = declaredDomains(SCHEMA)
  .flatMap((domain) => DOCUMENTS[domain].cases)
  .filter((entry) => entry.surfaces.includes("node"));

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

test("the shared redaction corpus loads with unique case ids", () => {
  assert.ok(CASES.length > 0);
  const ids = CASES.map((entry) => entry.id);
  assert.equal(new Set(ids).size, ids.length);
});

test("the corpus loader rejects cross-file id collisions and domain drift", () => {
  const duplicate = structuredClone(DOCUMENTS);
  duplicate.uri.cases[0].id = duplicate.headers.cases[0].id;
  assert.throws(() => checkCorpusInvariants(SCHEMA, duplicate), /duplicate/);

  const duplicateReserved = structuredClone(DOCUMENTS);
  duplicateReserved.headers.reserved_ids.push("synthetic-reserved-id");
  duplicateReserved.uri.reserved_ids.push("synthetic-reserved-id");
  assert.throws(() => checkCorpusInvariants(SCHEMA, duplicateReserved), /duplicate/);

  const caseReservedCollision = structuredClone(DOCUMENTS);
  caseReservedCollision.headers.reserved_ids.push("synthetic-reserved-id");
  caseReservedCollision.uri.cases[0].id = "synthetic-reserved-id";
  assert.throws(() => checkCorpusInvariants(SCHEMA, caseReservedCollision), /duplicate/);

  const wrongDomain = structuredClone(DOCUMENTS);
  wrongDomain.uri.domain = "headers";
  assert.throws(() => checkCorpusInvariants(SCHEMA, wrongDomain), /declares domain/);
});

test("the corpus loader rejects empty spliced preservation needles and report slices", () => {
  const splicedEmptyPreserve = structuredClone(DOCUMENTS);
  splicedEmptyPreserve.headers.cases[0].must_preserve = ["%%"];
  assert.throws(
    () => checkCorpusInvariants(SCHEMA, splicedEmptyPreserve),
    /non-empty after splicing/,
  );

  const splicedEmptySlice = structuredClone(DOCUMENTS);
  splicedEmptySlice.pii.cases.at(-1).expected_report.spans[0].slice = "%%";
  assert.throws(
    () => checkCorpusInvariants(SCHEMA, splicedEmptySlice),
    /non-empty after splicing/,
  );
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
