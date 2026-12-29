"""We drive the shared redaction contract corpus through the Python extension.

The corpus under ``tests/contracts/redaction`` is the specification of record
for the observable redaction domains. This module validates every file against
the shared schema document, then executes every declared case through the real
public Python entry points: ``scrub_log_text``, ``scrub_secrets``,
``scrub_pii``, ``CompiledRedactor``, and ``CompiledKeyMatcher``. Each case
asserts the exact observable answer plus its canary absence and safe-frame
preservation lists.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

import tors

CORPUS_DIR = Path(__file__).parent / "contracts" / "redaction"
SCHEMA_PATH = CORPUS_DIR / "schema.json"


def _load_documents(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    expected = {"schema.json"} | {f"{domain}.json" for domain in schema["domains"]}
    actual = {path.name for path in CORPUS_DIR.glob("*.json") if path.is_file()}
    if actual != expected:
        missing = sorted(expected - actual)
        orphan = sorted(actual - expected)
        raise ValueError(
            f"corpus files do not match schema files: missing {missing}, orphan {orphan}"
        )
    documents: dict[str, dict[str, Any]] = {}
    for domain in schema["domains"]:
        path = CORPUS_DIR / f"{domain}.json"
        documents[domain] = json.loads(path.read_text(encoding="utf-8"))
    return documents


SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
DOCUMENTS = _load_documents(SCHEMA)


def _expect_fields(
    value: dict[str, Any], required: list[str], optional: list[str], context: str
) -> None:
    allowed = set(required) | set(optional)
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ValueError(f"{context} has unknown fields: {unknown}")
    missing = sorted(set(required) - set(value))
    if missing:
        raise ValueError(f"{context} is missing required fields: {missing}")


def _validate_spans(value: Any, span_fields: list[str], context: str) -> None:
    if not isinstance(value, list):
        raise ValueError(f"{context} expected_spans must be a list")
    for index, span in enumerate(value):
        if not isinstance(span, dict):
            raise ValueError(f"{context} span {index} must be an object")
        _expect_fields(span, span_fields, [], f"{context} span {index}")
        for key in ("start", "end"):
            if not isinstance(span[key], int) or isinstance(span[key], bool) or span[key] < 0:
                raise ValueError(f"{context} span {index} {key} must be a non-negative integer")
        for key in ("rule", "label"):
            if not isinstance(span[key], str) or not span[key]:
                raise ValueError(f"{context} span {index} {key} must be a non-empty string")


def _validate_report_counts(value: Any, context: str) -> None:
    if not isinstance(value, dict):
        raise ValueError(f"{context} must be an object")
    for name, count in value.items():
        if not isinstance(name, str) or not name:
            raise ValueError(f"{context} keys must be non-empty strings")
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError(f"{context} {name!r} must be a non-negative integer")


def _validate_report_spans(
    value: Any, span_fields: list[str], redactor: bool, context: str
) -> None:
    if not isinstance(value, list):
        raise ValueError(f"{context} must be a list")
    for index, span in enumerate(value):
        if not isinstance(span, dict):
            raise ValueError(f"{context} span {index} must be an object")
        _expect_fields(span, span_fields, [], f"{context} span {index}")
        for key in ("start", "end"):
            if not isinstance(span[key], int) or isinstance(span[key], bool) or span[key] < 0:
                raise ValueError(
                    f"{context} span {index} {key} must be a non-negative integer"
                )
        if redactor:
            for key in ("rule", "label"):
                if not isinstance(span[key], str) or not span[key]:
                    raise ValueError(
                        f"{context} span {index} {key} must be a non-empty string"
                    )
        elif not isinstance(span["type"], str) or not span["type"]:
            raise ValueError(f"{context} span {index} type must be a non-empty string")
        if not isinstance(span["slice"], str) or not span["slice"].replace("%%", ""):
            raise ValueError(f"{context} span {index} slice must be a non-empty string")


def _validate_spec(case: dict[str, Any], schema: dict[str, Any], context: str) -> None:
    operation = case["operation"]
    spec = case["spec"]
    if operation in ("scrub_log_text", "scrub_secrets"):
        if isinstance(spec, str):
            if not spec:
                raise ValueError(f"{context} string spec must be non-empty")
            return
        if not isinstance(spec, list) or not all(isinstance(item, str) and item for item in spec):
            raise ValueError(f"{context} spec must be a preset name or a list of rule names")
        return
    if operation == "scrub_pii":
        if not isinstance(spec, dict):
            raise ValueError(f"{context} pii spec must be an object")
        pii_fields = schema["pii_spec_fields"]
        _expect_fields(
            spec,
            ["rules"],
            [field for field in pii_fields if field != "rules"],
            f"{context} pii spec",
        )
        if not isinstance(spec["rules"], list) or not all(
            isinstance(item, str) and item for item in spec["rules"]
        ):
            raise ValueError(f"{context} pii spec rules must be a list of names")
        if "families" in spec and (
            not isinstance(spec["families"], list)
            or not all(isinstance(item, str) and item for item in spec["families"])
        ):
            raise ValueError(f"{context} pii spec families must be a list of names")
        return
    if operation == "redactor":
        if not isinstance(spec, list):
            raise ValueError(f"{context} redactor spec must be a list of rules")
        for index, rule in enumerate(spec):
            if not isinstance(rule, dict):
                raise ValueError(f"{context} rule {index} must be an object")
            _expect_fields(
                rule,
                ["kind", "name"],
                [
                    field
                    for field in schema["redactor_rule_fields"]
                    if field not in ("kind", "name")
                ],
                f"{context} rule {index}",
            )
            for key in ("kind", "name"):
                if not isinstance(rule[key], str) or not rule[key]:
                    raise ValueError(f"{context} rule {index} {key} must be a non-empty string")
        return
    if operation == "key_matcher":
        if not isinstance(spec, dict):
            raise ValueError(f"{context} key_matcher spec must be an object")
        _expect_fields(
            spec,
            ["keys"],
            [field for field in schema["key_matcher_spec_fields"] if field != "keys"],
            f"{context} key_matcher spec",
        )
        if not isinstance(spec["keys"], list) or not all(
            isinstance(item, str) and item for item in spec["keys"]
        ):
            raise ValueError(f"{context} key_matcher keys must be a list of names")
        return
    raise ValueError(f"{context} has unknown operation {operation!r}")


def validate_corpus(
    schema: dict[str, Any], documents: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    """We return every validated case and reject any corpus shape drift."""
    if schema.get("schema_version") != 1:
        raise ValueError("schema_version must be 1")
    domains = schema["domains"]
    if set(documents) != set(domains):
        raise ValueError(
            f"corpus domains {sorted(documents)} do not match schema domains {sorted(domains)}"
        )
    supported_surfaces = schema["surfaces"]
    file_required = schema["file_fields"]["required"]
    file_optional = schema["file_fields"]["optional"]
    case_required = schema["case_fields"]["required"]
    case_optional = schema["case_fields"]["optional"]
    error_kinds = schema["error_kinds"]
    fold_modes = schema["fold_modes"]
    span_fields = schema["span_fields"]
    report_fields = schema["report_fields"]
    report_typed_span_fields = schema["report_typed_span_fields"]
    report_redactor_span_fields = schema["report_redactor_span_fields"]
    seen_ids: set[str] = set()
    cases: list[dict[str, Any]] = []
    for domain, document in documents.items():
        if not isinstance(document, dict):
            raise ValueError(f"{domain} document must be an object")
        _expect_fields(document, file_required, file_optional, domain)
        if not isinstance(document["comment"], str) or not document["comment"]:
            raise ValueError(f"{domain} comment must be a non-empty string")
        if document["schema_version"] != schema["schema_version"]:
            raise ValueError(f"{domain} schema_version does not match the schema")
        if document["domain"] != domain:
            raise ValueError(f"{domain} document declares domain {document['domain']!r}")
        if not isinstance(document["reserved_ids"], list) or not all(
            isinstance(item, str) and item for item in document["reserved_ids"]
        ):
            raise ValueError(f"{domain} reserved_ids must be a list of non-empty strings")
        reserved = document["reserved_ids"]
        for reserved_id in reserved:
            if reserved_id in seen_ids:
                raise ValueError(f"duplicate reserved or case id {reserved_id!r}")
            seen_ids.add(reserved_id)
        if not isinstance(document["cases"], list):
            raise ValueError(f"{domain} cases must be a list")
        for case in document["cases"]:
            if not isinstance(case, dict):
                raise ValueError(f"{domain} case must be an object")
            context = f"{domain} case {case.get('id', '<unnamed>')!r}"
            _expect_fields(case, case_required, case_optional, context)
            if not isinstance(case["id"], str) or not case["id"]:
                raise ValueError(f"{context} id must be a non-empty string")
            if case["id"] in seen_ids:
                raise ValueError(f"duplicate reserved or case id {case['id']!r}")
            seen_ids.add(case["id"])
            if case["domain"] != domain:
                raise ValueError(f"{context} domain {case['domain']!r} does not match {domain!r}")
            operation = case["operation"]
            if operation not in domains[domain]:
                raise ValueError(f"{context} operation {operation!r} is not allowed in {domain}")
            if operation not in schema["operations"]:
                raise ValueError(f"{context} has unknown operation {operation!r}")
            operation_schema = schema["operations"][operation]
            _validate_spec(case, schema, context)
            if not isinstance(case["input"], str):
                raise ValueError(f"{context} input must be a string")
            if not isinstance(case["options"], dict):
                raise ValueError(f"{context} options must be an object")
            allowed_options = set(operation_schema["options"])
            unknown_options = sorted(set(case["options"]) - allowed_options)
            if unknown_options:
                raise ValueError(f"{context} has unknown options: {unknown_options}")
            missing_options = sorted(
                set(operation_schema["required_options"]) - set(case["options"])
            )
            if missing_options:
                raise ValueError(f"{context} is missing required options: {missing_options}")
            if "fold_mode" in case["options"]:
                fold_mode = case["options"]["fold_mode"]
                if not isinstance(fold_mode, str) or not fold_mode:
                    raise ValueError(f"{context} fold_mode must be a non-empty string")
                if fold_mode not in fold_modes:
                    raise ValueError(f"{context} unknown fold_mode {fold_mode!r}")
                if "expected_spans" in case:
                    raise ValueError(f"{context} fold_mode cannot be combined with expected_spans")
            for field in ("must_not_contain", "must_preserve"):
                if not isinstance(case[field], list) or not all(
                    isinstance(item, str) and item.replace("%%", "") for item in case[field]
                ):
                    raise ValueError(f"{context} {field} must be a list of non-empty strings")
            surfaces = case["surfaces"]
            if not isinstance(surfaces, list) or not surfaces:
                raise ValueError(f"{context} surfaces must be a non-empty list")
            if len(set(surfaces)) != len(surfaces):
                raise ValueError(f"{context} surfaces contains duplicates")
            unknown_surfaces = sorted(set(surfaces) - set(supported_surfaces))
            if unknown_surfaces:
                raise ValueError(f"{context} has unsupported surfaces: {unknown_surfaces}")

            expectation = operation_schema["expectation"]
            if expectation == "text_or_error":
                has_text = "expected_text" in case
                has_error = "expected_error_kind" in case
                if has_text == has_error:
                    raise ValueError(
                        f"{context} needs exactly one of expected_text and expected_error_kind"
                    )
                if has_text:
                    if not isinstance(case["expected_text"], str):
                        raise ValueError(f"{context} expected_text must be a string")
                    if "expected_spans" in case:
                        if operation != "redactor":
                            raise ValueError(
                                f"{context} expected_spans requires the redactor operation"
                            )
                        _validate_spans(case["expected_spans"], span_fields, context)
                    if "refusal_code" in case:
                        raise ValueError(f"{context} refusal_code needs an error expectation")
                else:
                    if case["expected_error_kind"] not in error_kinds:
                        raise ValueError(
                            f"{context} unknown expected_error_kind "
                            f"{case['expected_error_kind']!r}"
                        )
                    if "refusal_code" in case and (
                        not isinstance(case["refusal_code"], str) or not case["refusal_code"]
                    ):
                        raise ValueError(f"{context} refusal_code must be a non-empty string")
                    if "expected_spans" in case:
                        raise ValueError(f"{context} expected_spans needs an expected_text")
                if "expected_match" in case or "expected_sensitive" in case:
                    raise ValueError(f"{context} key matcher expectations need key_matcher")
            elif expectation == "match_and_sensitive":
                if "expected_match" not in case or not (
                    case["expected_match"] is None or isinstance(case["expected_match"], str)
                ):
                    raise ValueError(f"{context} expected_match must be a string or null")
                if not isinstance(case.get("expected_sensitive"), bool):
                    raise ValueError(f"{context} expected_sensitive must be a boolean")
                for field in (
                    "expected_text",
                    "expected_error_kind",
                    "expected_spans",
                    "expected_report",
                    "refusal_code",
                ):
                    if field in case:
                        raise ValueError(f"{context} {field} is not valid for key_matcher")
            else:
                raise ValueError(f"{context} has unknown expectation mode {expectation!r}")
            if "expected_report" in case:
                if "expected_text" not in case:
                    raise ValueError(f"{context} expected_report needs an expected_text")
                allowed_report_fields = report_fields.get(operation)
                if allowed_report_fields is None:
                    raise ValueError(
                        f"{context} expected_report is not valid for {operation!r}"
                    )
                report = case["expected_report"]
                if not isinstance(report, dict):
                    raise ValueError(f"{context} expected_report must be an object")
                if not report:
                    raise ValueError(f"{context} expected_report must not be empty")
                _expect_fields(
                    report, [], allowed_report_fields, f"{context} expected_report"
                )
                for field in ("redacted", "skipped", "counts"):
                    if field in report:
                        _validate_report_counts(
                            report[field], f"{context} expected_report {field}"
                        )
                redactor_report = operation == "redactor"
                report_span_fields = (
                    report_redactor_span_fields
                    if redactor_report
                    else report_typed_span_fields
                )
                for field in ("spans", "folded_spans"):
                    if field in report:
                        _validate_report_spans(
                            report[field],
                            report_span_fields,
                            redactor_report,
                            f"{context} expected_report {field}",
                        )
            cases.append(case)
    return cases


CASES = [case for case in validate_corpus(SCHEMA, DOCUMENTS) if "python" in case["surfaces"]]


def _splice(value: str) -> str:
    return value.replace("%%", "")


def _assert_text_case(case: dict[str, Any], output: str) -> None:
    assert output == _splice(case["expected_text"]), case["id"]
    for needle in case["must_not_contain"]:
        spliced = _splice(needle)
        assert spliced not in output, f"{case['id']}: {spliced!r} survived the scrub"
    for kept in case["must_preserve"]:
        spliced = _splice(kept)
        assert spliced in output, f"{case['id']}: {spliced!r} was lost"


def _assert_report_spans(
    actual: list[dict[str, Any]], expected: list[dict[str, Any]], text: str, context: str
) -> None:
    assert len(actual) == len(expected), context
    for index, (got, want) in enumerate(zip(actual, expected, strict=True)):
        if "type" in want:
            keys = {"start", "end", "type"}
        else:
            keys = {"start", "end", "rule", "label"}
        assert set(got) == keys, f"{context}[{index}]: {got}"
        assert got["start"] == want["start"], f"{context}[{index}]: start"
        assert got["end"] == want["end"], f"{context}[{index}]: end"
        if "type" in want:
            assert got["type"] == want["type"], f"{context}[{index}]: type"
        else:
            assert got["rule"] == want["rule"], f"{context}[{index}]: rule"
            assert got["label"] == want["label"], f"{context}[{index}]: label"
        assert text[got["start"] : got["end"]] == _splice(want["slice"]), (
            f"{context}[{index}]: slice"
        )


def _assert_error_case(case: dict[str, Any], error: BaseException) -> None:
    assert getattr(error, "kind", None) == case["expected_error_kind"], (
        f"{case['id']}: got {getattr(error, 'kind', None)!r}"
    )
    message = str(error)
    for needle in case["must_not_contain"]:
        spliced = _splice(needle)
        assert spliced not in message, f"{case['id']}: {spliced!r} leaked into the error message"


def test_every_corpus_file_validates_against_the_shared_schema() -> None:
    all_cases = validate_corpus(SCHEMA, DOCUMENTS)
    assert all_cases
    assert CASES
    all_ids = [case["id"] for case in all_cases]
    assert len(all_ids) == len(set(all_ids))
    reserved_documents = copy.deepcopy(DOCUMENTS)
    reserved_documents["headers"]["reserved_ids"].append("synthetic-reserved-id")
    assert validate_corpus(SCHEMA, reserved_documents) == all_cases
    assert CASES == [case for case in all_cases if "python" in case["surfaces"]]


def _mutated_document(mutate: Any) -> dict[str, dict[str, Any]]:
    documents = copy.deepcopy(DOCUMENTS)
    mutate(documents)
    return documents


@pytest.mark.parametrize(
    ("label", "mutate", "expected"),
    [
        (
            "unknown-top-level-field",
            lambda docs: docs["headers"].update({"extra": True}),
            "unknown fields",
        ),
        (
            "unknown-case-field",
            lambda docs: docs["headers"]["cases"][0].update({"unexpected": "x"}),
            "unknown fields",
        ),
        (
            "missing-required-field",
            lambda docs: docs["headers"]["cases"][0].pop("input"),
            "missing required fields",
        ),
        (
            "unknown-domain-operation",
            lambda docs: docs["headers"]["cases"][0].update({"operation": "key_matcher"}),
            "operation",
        ),
        (
            "duplicate-case-id",
            lambda docs: docs["uri"]["cases"][0].update(
                {"id": docs["headers"]["cases"][0]["id"]}
            ),
            "duplicate",
        ),
        (
            "duplicate-reserved-id",
            lambda docs: (
                docs["headers"]["reserved_ids"].append("synthetic-reserved-id"),
                docs["uri"]["reserved_ids"].append("synthetic-reserved-id"),
            ),
            "duplicate",
        ),
        (
            "case-id-collides-with-reserved-id",
            lambda docs: (
                docs["headers"]["reserved_ids"].append("synthetic-reserved-id"),
                docs["uri"]["cases"][0].update({"id": "synthetic-reserved-id"}),
            ),
            "duplicate",
        ),
        (
            "unsupported-surface",
            lambda docs: docs["headers"]["cases"][0]["surfaces"].append("ruby"),
            "unsupported surfaces",
        ),
        (
            "unknown-option",
            lambda docs: docs["headers"]["cases"][0]["options"].update({"cap": 1}),
            "unknown options",
        ),
        (
            "unknown-fold-mode",
            lambda docs: docs["redactor"]["cases"][0]["options"].update(
                {"fold_mode": "not-a-mode"}
            ),
            "fold_mode",
        ),
        (
            "empty-fold-mode",
            lambda docs: docs["redactor"]["cases"][0]["options"].update({"fold_mode": ""}),
            "fold_mode",
        ),
        (
            "non-string-fold-mode",
            lambda docs: docs["redactor"]["cases"][0]["options"].update({"fold_mode": 1}),
            "fold_mode",
        ),
        (
            "fold-mode-with-expected-spans",
            lambda docs: next(
                case for case in docs["redactor"]["cases"] if "expected_spans" in case
            )["options"].update({"fold_mode": "nfkc_renderless"}),
            "fold_mode",
        ),
        (
            "empty-preservation-needle",
            lambda docs: docs["headers"]["cases"][0].update({"must_preserve": [""]}),
            "non-empty",
        ),
        (
            "spliced-empty-preservation-needle",
            lambda docs: docs["headers"]["cases"][0].update({"must_preserve": ["%%"]}),
            "non-empty",
        ),
        (
            "spans-on-standalone-case",
            lambda docs: docs["headers"]["cases"][0].update({"expected_spans": []}),
            "redactor",
        ),
        (
            "missing-secret-salt",
            lambda docs: docs["secrets"]["cases"][0]["options"].pop("salt"),
            "required options",
        ),
        (
            "conflicting-expectations",
            lambda docs: docs["headers"]["cases"][0].update(
                {"expected_error_kind": "input_limit_exceeded"}
            ),
            "exactly one",
        ),
    ],
    ids=[
        "unknown-top-level-field",
        "unknown-case-field",
        "missing-required-field",
        "unknown-domain-operation",
        "duplicate-case-id",
        "duplicate-reserved-id",
        "case-id-collides-with-reserved-id",
        "unsupported-surface",
        "unknown-option",
        "unknown-fold-mode",
        "empty-fold-mode",
        "non-string-fold-mode",
        "fold-mode-with-expected-spans",
        "empty-preservation-needle",
        "spliced-empty-preservation-needle",
        "spans-on-standalone-case",
        "missing-secret-salt",
        "conflicting-expectations",
    ],
)
def test_schema_validator_rejects_corpus_drift(
    label: str, mutate: Any, expected: str
) -> None:
    with pytest.raises(ValueError, match=expected):
        validate_corpus(SCHEMA, _mutated_document(mutate))


def test_schema_validator_rejects_unknown_expectation_mode() -> None:
    schema = copy.deepcopy(SCHEMA)
    schema["operations"]["key_matcher"]["expectation"] = "unknown"

    with pytest.raises(ValueError, match="unknown expectation mode"):
        validate_corpus(schema, DOCUMENTS)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["id"])
def test_scrub_contract_case(case: dict[str, Any]) -> None:
    operation = case["operation"]
    text = _splice(case["input"])
    options = dict(case["options"])
    if operation == "scrub_log_text":
        if "expected_error_kind" in case:
            with pytest.raises(ValueError) as raised:
                tors.scrub_log_text(text, case["spec"], **options)
            _assert_error_case(case, raised.value)
            return
        _assert_text_case(case, tors.scrub_log_text(text, case["spec"], **options))
        return
    if operation == "scrub_secrets":
        if "expected_error_kind" in case:
            with pytest.raises(ValueError) as raised:
                tors.scrub_secrets(text, case["spec"], **options)
            _assert_error_case(case, raised.value)
            return
        _assert_text_case(case, tors.scrub_secrets(text, case["spec"], **options))
        if "expected_report" in case:
            report_options = {
                key: value
                for key, value in options.items()
                if key in ("salt", "max_input_chars")
            }
            report = tors.scrub_secrets_report(text, case["spec"], **report_options)
            assert report["text"] == _splice(case["expected_text"]), case["id"]
            expected_report = case["expected_report"]
            if "redacted" in expected_report:
                assert report["redacted"] == expected_report["redacted"], case["id"]
            if "spans" in expected_report:
                _assert_report_spans(
                    report["spans"], expected_report["spans"], text, case["id"]
                )
        return
    if operation == "scrub_pii":
        rules = case["spec"]["rules"]
        families = case["spec"].get("families")
        if "expected_error_kind" in case:
            with pytest.raises(ValueError) as raised:
                tors.scrub_pii(text, rules, families=families, **options)
            _assert_error_case(case, raised.value)
            return
        _assert_text_case(
            case, tors.scrub_pii(text, rules, families=families, **options)
        )
        if "expected_report" in case:
            report_options = {
                key: value
                for key, value in options.items()
                if key in ("salt", "max_input_chars")
            }
            report = tors.scrub_pii_report(
                text, rules, families=families, **report_options
            )
            assert report["text"] == _splice(case["expected_text"]), case["id"]
            expected_report = case["expected_report"]
            if "redacted" in expected_report:
                assert report["redacted"] == expected_report["redacted"], case["id"]
            if "skipped" in expected_report:
                assert report["skipped"] == expected_report["skipped"], case["id"]
            if "spans" in expected_report:
                _assert_report_spans(
                    report["spans"], expected_report["spans"], text, case["id"]
                )
        return
    if operation == "redactor":
        fold_mode = options.pop("fold_mode", None)
        if "expected_error_kind" in case:
            with pytest.raises(ValueError) as raised:
                redactor = tors.CompiledRedactor(case["spec"], **options)
                if fold_mode is None:
                    redactor.scrub(text)
                else:
                    redactor.scrub_folded(text, mode=fold_mode)
            _assert_error_case(case, raised.value)
            return
        redactor = tors.CompiledRedactor(case["spec"], **options)
        output = (
            redactor.scrub(text)
            if fold_mode is None
            else redactor.scrub_folded(text, mode=fold_mode)
        )
        _assert_text_case(case, output)
        if "expected_spans" in case:
            assert redactor.find_spans(text) == case["expected_spans"], case["id"]
        if "expected_report" in case:
            expected_report = case["expected_report"]
            if "counts" in expected_report or "spans" in expected_report:
                report = redactor.scrub_report(text)
                if fold_mode is None:
                    assert report["text"] == _splice(case["expected_text"]), case["id"]
                if "counts" in expected_report:
                    assert report["counts"] == expected_report["counts"], case["id"]
                if "spans" in expected_report:
                    _assert_report_spans(
                        report["spans"],
                        expected_report["spans"],
                        text,
                        f"{case['id']}: report spans",
                    )
                    _assert_report_spans(
                        redactor.find_spans(text),
                        expected_report["spans"],
                        text,
                        f"{case['id']}: find_spans",
                    )
            if "folded_spans" in expected_report:
                assert fold_mode is not None, case["id"]
                _assert_report_spans(
                    redactor.find_spans_folded(text, mode=fold_mode),
                    expected_report["folded_spans"],
                    text,
                    f"{case['id']}: find_spans_folded",
                )
        return
    if operation == "key_matcher":
        matcher = tors.CompiledKeyMatcher(**case["spec"])
        expected_match = case["expected_match"]
        if isinstance(expected_match, str):
            expected_match = _splice(expected_match)
        assert matcher.matching_key(text) == expected_match, case["id"]
        assert matcher.is_sensitive(text) is case["expected_sensitive"], case["id"]
        return
    raise AssertionError(f"unhandled operation {operation!r}")
