"""PROOFRAIL domain exceptions and RFC 7807 Problem Details error handling."""

from typing import Any

from fastapi import Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from proofrail.core.context import get_correlation_id
from proofrail.core.logging import get_logger
from proofrail.core.sanitizer import sanitize_text

logger = get_logger(__name__)


class ProblemDetails(BaseModel):
    """RFC 7807 Problem Details for HTTP APIs."""

    type: str = Field(default="about:blank", description="URI reference identifying problem type")
    title: str = Field(description="Short human-readable summary of problem")
    status: int = Field(description="HTTP status code")
    detail: str | None = Field(default=None, description="Human-readable explanation of occurrence")
    instance: str | None = Field(
        default=None, description="URI reference identifying specific occurrence"
    )
    code: str = Field(description="Internal error code for deterministic machine handling")
    correlation_id: str | None = Field(default=None, description="Request correlation identifier")
    invalid_params: list[dict[str, Any]] | None = Field(
        default=None, description="List of invalid parameters"
    )


class ProofrailError(Exception):
    """Base exception for all PROOFRAIL domain errors."""

    def __init__(
        self,
        message: str,
        code: str = "INTERNAL_ERROR",
        status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.detail = detail or message


class ConfigurationError(ProofrailError):
    """Raised when environment or startup configuration is invalid."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message=message,
            code="CONFIGURATION_ERROR",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


class DatabaseConnectionError(ProofrailError):
    """Raised when PostgreSQL connection or health check fails."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message=message,
            code="DATABASE_UNAVAILABLE",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


class RedisConnectionError(ProofrailError):
    """Raised when Redis connection or health check fails."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message=message,
            code="REDIS_UNAVAILABLE",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )


class AuthenticationServiceUnavailableError(RedisConnectionError):
    """Raised when authentication cannot proceed due to revocation infrastructure unavailability."""

    def __init__(
        self,
        message: str = "Authentication service unavailable: unable to verify token revocation status",
    ) -> None:
        super().__init__(message=message)
        self.code = "AUTHENTICATION_SERVICE_UNAVAILABLE"
        self.status_code = status.HTTP_503_SERVICE_UNAVAILABLE


class TenantIsolationError(ProofrailError):
    """Raised when a request lacks a valid tenant ID or violates tenant isolation."""

    def __init__(self, message: str = "Tenant context is missing or invalid") -> None:
        super().__init__(
            message=message,
            code="TENANT_ISOLATION_VIOLATION",
            status_code=status.HTTP_403_FORBIDDEN,
        )


class AuthenticationError(ProofrailError):
    """Raised when authentication credentials are missing, invalid, expired, or revoked."""

    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__(
            message=message,
            code="AUTHENTICATION_FAILED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )


class AuthorizationError(ProofrailError):
    """Raised when an authenticated principal lacks required permissions or roles."""

    def __init__(self, message: str = "Access denied: insufficient permissions") -> None:
        super().__init__(
            message=message,
            code="ACCESS_DENIED",
            status_code=status.HTTP_403_FORBIDDEN,
        )


class RateLimitExceededError(ProofrailError):
    """Raised when request frequency exceeds allowed rate limits or account is locked."""

    def __init__(self, message: str = "Rate limit exceeded or account temporarily locked") -> None:
        super().__init__(
            message=message,
            code="RATE_LIMIT_EXCEEDED",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        )


class StaleFencingTokenError(ProofrailError):
    """Raised when a worker attempts a protected database mutation with an obsolete token."""

    def __init__(self, active_token: int, supplied_token: int) -> None:
        super().__init__(
            message=f"Fencing token {supplied_token} is stale. Active token is {active_token}.",
            code="STALE_FENCING_TOKEN",
            status_code=status.HTTP_409_CONFLICT,
        )


class ActionQuarantinedAmbiguousError(ProofrailError):
    """Raised when an operation is attempted on an action quarantined in an ambiguous outcome."""

    def __init__(self, action_id: str) -> None:
        super().__init__(
            message=f"Action {action_id} is quarantined in TRANSMITTED_AMBIGUOUS and locked until reconciliation.",
            code="ACTION_QUARANTINED_AMBIGUOUS",
            status_code=status.HTTP_423_LOCKED,
        )


class IdempotencyConflictError(ProofrailError):
    """Raised when an idempotency key is reused with mismatched parameters or payload."""

    def __init__(
        self, key: str, detail: str = "Idempotency key reused with different request payload"
    ) -> None:
        super().__init__(
            message=f"Idempotency conflict for key '{key}': {detail}",
            code="IDEMPOTENCY_CONFLICT",
            status_code=status.HTTP_409_CONFLICT,
            detail=detail,
        )


class InvalidStateTransitionError(ProofrailError):
    """Raised when an illegal lifecycle state transition is requested."""

    def __init__(
        self,
        current_status: str,
        target_status: str,
        action_id: str | None = None,
        detail: str | None = None,
    ) -> None:
        target = f" for action '{action_id}'" if action_id else ""
        msg = (
            detail
            if detail
            else f"Invalid state transition from '{current_status}' to '{target_status}'{target}."
        )
        super().__init__(
            message=msg,
            code="INVALID_STATE_TRANSITION",
            status_code=status.HTTP_409_CONFLICT,
            detail=detail,
        )


class StaleWorkerError(ProofrailError):
    """Raised when a worker attempts an operation with an obsolete lease or fencing token."""

    def __init__(
        self, worker_id: str, action_id: str, reason: str = "Lease expired or fenced out"
    ) -> None:
        super().__init__(
            message=f"Worker '{worker_id}' cannot mutate action '{action_id}': {reason}.",
            code="STALE_WORKER",
            status_code=status.HTTP_409_CONFLICT,
        )


class LeaseExpiredError(ProofrailError):
    """Raised when a worker lease has expired."""

    def __init__(self, action_id: str, worker_id: str | None = None) -> None:
        worker_info = f" held by '{worker_id}'" if worker_id else ""
        super().__init__(
            message=f"Worker lease{worker_info} for action '{action_id}' has expired.",
            code="LEASE_EXPIRED",
            status_code=status.HTTP_409_CONFLICT,
        )


class LeaseConflictError(ProofrailError):
    """Raised when a worker attempts to acquire an active lease held by another worker."""

    def __init__(self, action_id: str, active_worker_id: str) -> None:
        super().__init__(
            message=f"Action '{action_id}' is currently leased by active worker '{active_worker_id}'.",
            code="LEASE_CONFLICT",
            status_code=status.HTTP_409_CONFLICT,
        )


class InconsistentLeaseStateError(ProofrailError):
    """Raised when an action is in DISPATCHING with missing (NULL) lease expiry."""

    def __init__(self, action_id: str, detail: str | None = None) -> None:
        msg = detail or (
            f"Action '{action_id}' is in DISPATCHING with missing (NULL) lease expiry; "
            "lease acquisition rejected due to inconsistent lease state. "
            "Action must be quarantined through recovery reconciliation."
        )
        super().__init__(
            message=msg,
            code="INCONSISTENT_LEASE_STATE",
            status_code=status.HTTP_409_CONFLICT,
            detail=msg,
        )


class WorkerInstanceIdentityError(ProofrailError):
    """Raised when worker instance identity is missing, empty, or malformed."""

    def __init__(
        self,
        message: str = "Worker instance identity is required and must be between 1 and 128 valid characters",
    ) -> None:
        super().__init__(
            message=message,
            code="INVALID_WORKER_INSTANCE",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=message,
        )


class DispatchGateError(ProofrailError):
    """Raised when an action fails fail-closed dispatch eligibility checks."""

    def __init__(self, action_id: str, reason: str) -> None:
        super().__init__(
            message=f"Action '{action_id}' is ineligible for dispatch: {reason}.",
            code="DISPATCH_GATE_REJECTED",
            status_code=status.HTTP_403_FORBIDDEN,
        )


class AmbiguousOutcomeError(ProofrailError):
    """Raised when an action outcome is uncertain and cannot be automatically retried."""

    def __init__(
        self, action_id: str, detail: str = "Outcome is uncertain and requires verification"
    ) -> None:
        super().__init__(
            message=f"Action '{action_id}' reached ambiguous outcome: {detail}. Automatic retries are prevented.",
            code="AMBIGUOUS_OUTCOME",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=detail,
        )


class ActionNotFoundError(ProofrailError):
    """Raised when an action record does not exist in the tenant context."""

    def __init__(self, action_id: str) -> None:
        super().__init__(
            message=f"Action '{action_id}' not found.",
            code="ACTION_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )


async def proofrail_error_handler(request: Request, exc: ProofrailError) -> JSONResponse:
    """FastAPI exception handler for domain errors returning RFC 7807 Problem Details."""
    logger.warning(
        "ProofrailError encountered: code=%s status=%d message=%s",
        exc.code,
        exc.status_code,
        exc.message,
    )
    problem = ProblemDetails(
        type=f"https://proofrail.io/errors/{exc.code.lower()}",
        title=exc.code.replace("_", " ").title(),
        status=exc.status_code,
        detail=sanitize_text(exc.detail) if exc.detail else None,
        instance=str(request.url),
        code=exc.code,
        correlation_id=get_correlation_id(),
    )
    return JSONResponse(
        status_code=exc.status_code,
        content=problem.model_dump(exclude_none=True),
        headers={"Content-Type": "application/problem+json"},
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """FastAPI exception handler for unexpected exceptions."""
    logger.exception("Unhandled server exception: %s", str(exc))
    problem = ProblemDetails(
        type="https://proofrail.io/errors/internal_server_error",
        title="Internal Server Error",
        status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="An unexpected internal server error occurred.",
        instance=str(request.url),
        code="INTERNAL_SERVER_ERROR",
        correlation_id=get_correlation_id(),
    )
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=problem.model_dump(exclude_none=True),
        headers={"Content-Type": "application/problem+json"},
    )
