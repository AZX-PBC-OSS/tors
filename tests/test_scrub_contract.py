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
from jsonschema import Draft202012Validator

import tors

CORPUS_DIR = Path(__file__).parent / "contracts" / "redaction"
SCHEMA_PATH = CORPUS_DIR / "schema.json"


def _schema_domains(schema: dict[str, Any]) -> list[str]:
    return list(schema["properties"]["domain"]["enum"])


def _load_documents(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    domains = _schema_domains(schema)
    expected = {"schema.json"} | {f"{domain}.json" for domain in domains}
    actual = {path.name for path in CORPUS_DIR.glob("*.json") if path.is_file()}
    if actual != expected:
        missing = sorted(expected - actual)
        orphan = sorted(actual - expected)
        raise ValueError(
            f"corpus files do not match schema files: missing {missing}, orphan {orphan}"
        )
    documents: dict[str, dict[str, Any]] = {}
    for domain in domains:
        path = CORPUS_DIR / f"{domain}.json"
        documents[domain] = json.loads(path.read_text(encoding="utf-8"))
    return documents


SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
DOCUMENTS = _load_documents(SCHEMA)


def _splice(value: str) -> str:
    return value.replace("%%", "")


def _format_schema_error(domain: str, error: Any) -> str:
    path = "/".join(str(part) for part in error.absolute_path)
    location = f"{domain}/{path}" if path else domain
    return f"{location}: {error.message}"


def _validate_document(
    validator: Draft202012Validator, domain: str, document: Any
) -> None:
    errors = sorted(
        validator.iter_errors(document),
        key=lambda error: ([str(part) for part in error.absolute_path], error.message),
    )
    if errors:
        details = "; ".join(
            _format_schema_error(domain, error) for error in errors
        )
        raise ValueError(
            f"{domain} corpus document violates the shared schema: {details}"
        )


def validate_corpus(
    schema: dict[str, Any], documents: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    """We validate every document against the shared schema and return every case."""
    validator = Draft202012Validator(schema)
    domains = _schema_domains(schema)
    if set(documents) != set(domains):
        raise ValueError(
            f"corpus domains {sorted(documents)} do not match schema domains {sorted(domains)}"
        )
    seen_ids: set[str] = set()
    cases: list[dict[str, Any]] = []
    for domain in domains:
        document = documents[domain]
        _validate_document(validator, domain, document)
        if document["domain"] != domain:
            raise ValueError(f"{domain} document declares domain {document['domain']!r}")
        for reserved_id in document["reserved_ids"]:
            if reserved_id in seen_ids:
                raise ValueError(f"duplicate reserved or case id {reserved_id!r}")
            seen_ids.add(reserved_id)
        for case in document["cases"]:
            case_id = case["id"]
            if case_id in seen_ids:
                raise ValueError(f"duplicate reserved or case id {case_id!r}")
            seen_ids.add(case_id)
            context = f"{domain} case {case_id!r}"
            for field in ("must_not_contain", "must_preserve"):
                for needle in case[field]:
                    if not _splice(needle):
                        raise ValueError(
                            f"{context} {field} entries must be non-empty after splicing"
                        )
            report = case.get("expected_report")
            if report is not None:
                for field in ("spans", "folded_spans"):
                    for index, span in enumerate(report.get(field, [])):
                        if not _splice(span["slice"]):
                            raise ValueError(
                                f"{context} expected_report {field} span {index} "
                                "slice must be non-empty after splicing"
                            )
            cases.append(case)
    return cases


CASES = [case for case in validate_corpus(SCHEMA, DOCUMENTS) if "python" in case["surfaces"]]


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


def test_shared_schema_is_valid_draft_2020_12() -> None:
    assert SCHEMA["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    Draft202012Validator.check_schema(SCHEMA)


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
            "extra",
        ),
        (
            "unknown-case-field",
            lambda docs: docs["headers"]["cases"][0].update({"unexpected": "x"}),
            "unexpected",
        ),
        (
            "missing-required-field",
            lambda docs: docs["headers"]["cases"][0].pop("input"),
            "input",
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
            "surfaces",
        ),
        (
            "unknown-option",
            lambda docs: docs["headers"]["cases"][0]["options"].update({"cap": 1}),
            "cap",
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
            "must_preserve",
        ),
        (
            "spliced-empty-preservation-needle",
            lambda docs: docs["headers"]["cases"][0].update({"must_preserve": ["%%"]}),
            "non-empty",
        ),
        (
            "spliced-empty-report-slice",
            lambda docs: docs["pii"]["cases"][-1]["expected_report"]["spans"][0].update(
                {"slice": "%%"}
            ),
            "non-empty",
        ),
        (
            "spans-on-standalone-case",
            lambda docs: docs["headers"]["cases"][0].update({"expected_spans": []}),
            "expected_spans",
        ),
        (
            "missing-secret-salt",
            lambda docs: docs["secrets"]["cases"][0]["options"].pop("salt"),
            "salt",
        ),
        (
            "conflicting-expectations",
            lambda docs: docs["headers"]["cases"][0].update(
                {"expected_error_kind": "input_limit_exceeded"}
            ),
            "expected_error_kind",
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
        "spliced-empty-report-slice",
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
