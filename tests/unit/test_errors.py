"""Unit tests for domain errors and problem details modeling."""

from proofrail.core.errors import (
    ActionQuarantinedAmbiguousError,
    ProblemDetails,
    StaleFencingTokenError,
    TenantIsolationError,
)


def test_problem_details_model() -> None:
    """Verify ProblemDetails serialization conforming to RFC 7807."""
    problem = ProblemDetails(
        title="Conflict",
        status=409,
        detail="Resource already modified",
        code="STALE_TOKEN",
        correlation_id="corr-123",
    )
    dumped = problem.model_dump(exclude_none=True)
    assert dumped["title"] == "Conflict"
    assert dumped["status"] == 409
    assert dumped["code"] == "STALE_TOKEN"
    assert dumped["correlation_id"] == "corr-123"


def test_domain_exceptions() -> None:
    """Verify specific domain error properties."""
    stale_err = StaleFencingTokenError(active_token=15, supplied_token=14)
    assert stale_err.code == "STALE_FENCING_TOKEN"
    assert stale_err.status_code == 409
    assert "14" in stale_err.message
    assert "15" in stale_err.message

    quarantine_err = ActionQuarantinedAmbiguousError(action_id="act-999")
    assert quarantine_err.code == "ACTION_QUARANTINED_AMBIGUOUS"
    assert quarantine_err.status_code == 423

    tenant_err = TenantIsolationError()
    assert tenant_err.code == "TENANT_ISOLATION_VIOLATION"
    assert tenant_err.status_code == 403
