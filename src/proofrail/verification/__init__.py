"""PROOFRAIL Independent Ground-Truth Verification Engine (M2 / ADR 0004)."""

from proofrail.verification.predicates import (
    AssertionOperator,
    PredicateEvalResult,
    evaluate_expected_outcome,
)
from proofrail.verification.probes import (
    ProbeConfig,
    ProbeExecutionResult,
    ProbeStatus,
    TargetStateProber,
    VerificationMode,
)
from proofrail.verification.service import (
    VerificationOutcome,
    VerificationService,
)

__all__ = [
    "AssertionOperator",
    "PredicateEvalResult",
    "ProbeConfig",
    "ProbeExecutionResult",
    "ProbeStatus",
    "TargetStateProber",
    "VerificationMode",
    "VerificationOutcome",
    "VerificationService",
    "evaluate_expected_outcome",
]
