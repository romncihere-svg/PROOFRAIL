"""Deterministic State Assertion Predicate Evaluator (VERIFICATION_AND_RECOVERY.md / TESTING_STRATEGY.md)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import jsonschema  # type: ignore[import-untyped]


class AssertionOperator(StrEnum):
    """Supported ground-truth assertion predicate operators."""

    EQUALS = "EQUALS"
    NOT_EQUALS = "NOT_EQUALS"
    GREATER_OR_EQUAL = "GREATER_OR_EQUAL"
    LESS_OR_EQUAL = "LESS_OR_EQUAL"
    GREATER_THAN = "GREATER_THAN"
    LESS_THAN = "LESS_THAN"
    CONTAINS = "CONTAINS"
    EXISTS = "EXISTS"
    JSON_SCHEMA_MATCH = "JSON_SCHEMA_MATCH"


@dataclass(frozen=True)
class PredicateEvalResult:
    """Outcome of evaluating expected_outcome assertions against observed external state."""

    passed: bool
    reason: str | None = None
    checked_count: int = 0


_MISSING = object()


def resolve_dotted_path(data: Any, path: str) -> Any:
    """Traverse nested dicts and numeric list segments via dotted path notation."""
    if not path or path == "$":
        return data
    current = data
    for segment in path.split("."):
        if isinstance(current, dict):
            if segment not in current:
                return _MISSING
            current = current[segment]
        elif isinstance(current, list):
            if not segment.isdigit():
                return _MISSING
            idx = int(segment)
            if idx < 0 or idx >= len(current):
                return _MISSING
            current = current[idx]
        else:
            return _MISSING
    return current


def _evaluate_single_assertion(
    assertion: dict[str, Any], observed_state: dict[str, Any]
) -> str | None:
    """Evaluate a single assertion dict; return failure reason or None if matched."""
    target_path = str(assertion.get("target_path") or assertion.get("field") or "")
    op_raw = str(assertion.get("operator") or "EQUALS").strip().upper()
    expected = (
        assertion["expected_value"] if "expected_value" in assertion else assertion.get("value")
    )

    try:
        op = AssertionOperator(op_raw)
    except ValueError:
        return f"Unsupported assertion operator '{op_raw}' for path '{target_path}'."

    actual = resolve_dotted_path(observed_state, target_path)
    if op == AssertionOperator.EXISTS:
        want_exists = True if expected is None else bool(expected)
        exists = actual is not _MISSING and actual is not None
        if exists != want_exists:
            return f"Path '{target_path}' exists={exists}, expected {want_exists}."
        return None

    if actual is _MISSING:
        return f"Observed state missing expected path '{target_path}'."

    if op == AssertionOperator.EQUALS:
        if actual != expected:
            return f"Path '{target_path}' observed {actual!r} != expected {expected!r}."
    elif op == AssertionOperator.NOT_EQUALS:
        if actual == expected:
            return f"Path '{target_path}' observed {actual!r} unexpectedly equals {expected!r}."
    elif op in (
        AssertionOperator.GREATER_OR_EQUAL,
        AssertionOperator.LESS_OR_EQUAL,
        AssertionOperator.GREATER_THAN,
        AssertionOperator.LESS_THAN,
    ):
        if isinstance(actual, bool) or not isinstance(actual, (int, float)):
            return f"Path '{target_path}' expected numeric value, got {actual!r}."
        if isinstance(expected, bool) or not isinstance(expected, (int, float)):
            return f"Expected numeric threshold for {op.value}, got {expected!r}."
        if op == AssertionOperator.GREATER_OR_EQUAL and not (actual >= expected):
            return f"Path '{target_path}' observed {actual} < {expected}."
        if op == AssertionOperator.LESS_OR_EQUAL and not (actual <= expected):
            return f"Path '{target_path}' observed {actual} > {expected}."
        if op == AssertionOperator.GREATER_THAN and not (actual > expected):
            return f"Path '{target_path}' observed {actual} <= {expected}."
        if op == AssertionOperator.LESS_THAN and not (actual < expected):
            return f"Path '{target_path}' observed {actual} >= {expected}."
    elif op == AssertionOperator.CONTAINS:
        if isinstance(actual, str) and isinstance(expected, str):
            if expected not in actual:
                return f"Path '{target_path}' substring {expected!r} not found in {actual!r}."
        elif isinstance(actual, (list, tuple, set, dict)):
            if expected not in actual:
                return f"Path '{target_path}' item {expected!r} not contained in {actual!r}."
        else:
            return f"Path '{target_path}' type {type(actual).__name__} does not support CONTAINS."
    elif op == AssertionOperator.JSON_SCHEMA_MATCH:
        if not isinstance(expected, dict):
            return f"JSON_SCHEMA_MATCH requires dict schema for path '{target_path}'."
        try:
            jsonschema.validate(instance=actual, schema=expected)
        except jsonschema.ValidationError as exc:
            return f"Path '{target_path}' failed JSON schema match: {exc.message}."

    return None


def evaluate_expected_outcome(
    expected_outcome: dict[str, Any],
    observed_state: dict[str, Any] | None,
) -> PredicateEvalResult:
    """Evaluate structured assertions (or key/value expectation map) against observed ground truth."""
    if observed_state is None:
        return PredicateEvalResult(
            passed=False, reason="No observed external state captured.", checked_count=0
        )

    assertions = expected_outcome.get("assertions")
    if isinstance(assertions, list) and assertions:
        for idx, assertion in enumerate(assertions):
            if not isinstance(assertion, dict):
                return PredicateEvalResult(
                    passed=False,
                    reason=f"Malformed assertion entry at index {idx}.",
                    checked_count=idx + 1,
                )
            err = _evaluate_single_assertion(assertion, observed_state)
            if err is not None:
                return PredicateEvalResult(passed=False, reason=err, checked_count=idx + 1)
        return PredicateEvalResult(passed=True, checked_count=len(assertions))

    # Support compact dict expectations (ignoring probe metadata keys)
    checked = 0
    for key, val in expected_outcome.items():
        if key in ("probe_url", "verification_mode", "probe_headers", "webhook_signature"):
            continue
        checked += 1
        actual = resolve_dotted_path(observed_state, key)
        if actual is _MISSING or actual != val:
            return PredicateEvalResult(
                passed=False,
                reason=f"Key '{key}' observed {actual!r} != expected {val!r}.",
                checked_count=checked,
            )

    if checked == 0:
        return PredicateEvalResult(passed=True, checked_count=0)
    return PredicateEvalResult(passed=True, checked_count=checked)
