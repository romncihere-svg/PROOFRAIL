"""PROOFRAIL Execution API Schemas.

Pydantic v2 data models for execution submission, state transitions, worker leases,
outbox polling, and dispatch outcome reporting.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from proofrail.execution.sanitizer import sanitize_payload, sanitize_text


class ActionCreateRequest(BaseModel):
    """Request payload for proposing an action execution."""

    action_type: str = Field(..., min_length=1, max_length=128, description="Action classification")
    target_system: str = Field(
        ..., min_length=1, max_length=128, description="Target external system"
    )
    environment_id: UUID = Field(..., description="Target environment ID")
    agent_id: UUID | None = Field(
        default=None,
        description="Initiating agent ID (derived from authenticated principal if agent; required for human operator)",
    )
    idempotency_key: str = Field(
        ..., min_length=1, max_length=128, description="Client idempotency key"
    )
    invocation_id: str | None = Field(
        default=None, max_length=128, description="Client invocation ID"
    )
    payload: dict[str, Any] = Field(default_factory=dict, description="Action payload parameters")
    expected_outcome: dict[str, Any] = Field(
        default_factory=dict, description="Expected outcome assertions"
    )
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Risk assessment score")
    correlation_id: str | None = Field(
        default=None, max_length=255, description="Correlation identifier"
    )
    expires_in_seconds: int | None = Field(
        default=None, gt=0, description="Action lifetime TTL in seconds"
    )


class ActionResponse(BaseModel):
    """Detailed response representation of an execution record."""

    id: UUID
    tenant_id: UUID
    environment_id: UUID
    agent_id: UUID
    idempotency_key: str
    invocation_id: str
    operation_id: UUID
    action_type: str
    target_system: str
    status: str
    version: int
    last_fencing_token: int
    worker_id: str | None = None
    worker_instance_id: str | None = None
    lease_expires_at: datetime | None = None
    fingerprint_version: int = 1
    request_fingerprint: str
    authorization_ref: str | None = None
    sanitizer_version: int = 1
    sanitized_payload: dict[str, Any] = Field(
        default_factory=dict,
        description="Sanitized execution payload safe for inspection and audit display",
    )
    sanitized_expected_outcome: dict[str, Any] = Field(
        default_factory=dict,
        description="Sanitized expected outcome assertions",
    )
    expected_outcome: dict[str, Any] = Field(
        default_factory=dict,
        description="Sanitized expected outcome assertions (alias for safe inspection)",
    )
    risk_score: float = 0.0
    correlation_id: str
    error_summary: str | None = None
    failure_metadata: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None = None
    dispatched_at: datetime | None = None
    expires_at: datetime | None = None
    is_replay: bool = False

    @field_validator("failure_metadata", mode="before")
    @classmethod
    def sanitize_failure_metadata_field(cls, v: Any) -> Any:
        if isinstance(v, dict):
            return sanitize_payload(v)
        return v

    @field_validator("error_summary", mode="before")
    @classmethod
    def sanitize_error_summary_field(cls, v: Any) -> Any:
        if isinstance(v, str):
            return sanitize_text(v)
        return v

    class Config:
        from_attributes = True


class StateTransitionRequest(BaseModel):
    """Request payload for requesting an explicit state transition."""

    target_status: str = Field(..., description="Target lifecycle state")
    expected_version: int = Field(
        ..., ge=1, description="Expected concurrency version for optimistic locking"
    )
    reason: str | None = Field(
        default=None, max_length=512, description="Reason for state transition"
    )
    metadata: dict[str, Any] | None = Field(
        default=None, description="Additional transition metadata"
    )


class ActionAuthorizeRequest(BaseModel):
    """Request payload for authoritatively authorizing a proposed action execution."""

    auth_token: str = Field(
        ...,
        min_length=32,
        description="Cryptographic authorization assertion token (payload.signature)",
    )


class LeaseAcquireRequest(BaseModel):
    """Request payload for worker lease acquisition."""

    worker_id: str | None = Field(
        default=None,
        max_length=128,
        description="Optional worker node identifier; derived from authenticated principal",
    )
    worker_instance_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        pattern=r"^[a-zA-Z0-9_\-\.:]{1,128}$",
        description="Unique worker process instance identifier",
    )
    lease_duration_seconds: int = Field(
        default=30, gt=0, le=3600, description="Lease duration in seconds"
    )


class LeaseRenewRequest(BaseModel):
    """Request payload for worker lease heartbeat renewal."""

    worker_id: str | None = Field(
        default=None,
        max_length=128,
        description="Optional worker node identifier; derived from authenticated principal",
    )
    worker_instance_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        pattern=r"^[a-zA-Z0-9_\-\.:]{1,128}$",
        description="Unique worker process instance identifier",
    )
    fencing_token: int = Field(..., gt=0, description="Active monotonic fencing token")
    lease_duration_seconds: int = Field(
        default=30, gt=0, le=3600, description="Lease extension in seconds"
    )


class LeaseReleaseRequest(BaseModel):
    """Request payload for releasing a worker execution lease.

    A worker lease release strictly surrenders the lease and returns the action to QUEUED.
    Terminal outcomes (SUCCEEDED, FAILED, UNKNOWN) or cancellations must be reported
    through dedicated dispatch-outcome or authorized lifecycle endpoints.
    """

    worker_id: str | None = Field(
        default=None,
        max_length=128,
        description="Optional worker node identifier; derived from authenticated principal",
    )
    worker_instance_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        pattern=r"^[a-zA-Z0-9_\-\.:]{1,128}$",
        description="Unique worker process instance identifier",
    )
    fencing_token: int = Field(..., gt=0, description="Active monotonic fencing token")
    target_status: str = Field(
        default="QUEUED",
        description="Target status after release (strictly QUEUED)",
    )
    reason: str | None = Field(default=None, max_length=512, description="Reason for lease release")


class DispatchOutcomeRequest(BaseModel):
    """Request payload for reporting external dispatch execution outcome."""

    worker_id: str | None = Field(
        default=None,
        max_length=128,
        description="Optional worker reporting outcome; derived from authenticated principal",
    )
    worker_instance_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        pattern=r"^[a-zA-Z0-9_\-\.:]{1,128}$",
        description="Unique worker process instance identifier",
    )
    fencing_token: int = Field(..., gt=0, description="Fencing token held during dispatch")
    outcome: str = Field(
        ..., pattern="^(SUCCEEDED|FAILED|UNKNOWN)$", description="Dispatch outcome"
    )
    http_status_code: int | None = Field(
        default=None, description="External HTTP status code if applicable"
    )
    response_payload: dict[str, Any] | None = Field(
        default=None, description="External response payload"
    )
    error_message: str | None = Field(
        default=None, description="Error message if failed or ambiguous"
    )
    latency_ms: int = Field(default=0, ge=0, description="Dispatch latency in milliseconds")
    wire_payload_digest: str | None = Field(
        default=None, description="SHA-256 digest of wire payload"
    )


class DispatchOutboxItemResponse(BaseModel):
    """Response representation of a pending transactional dispatch outbox item.

    Raw dispatch payloads are strictly excluded to avoid leaking sensitive parameters
    to dispatch workers or intermediate observers.
    """

    id: UUID
    tenant_id: UUID
    action_id: UUID
    fencing_token: int
    status: str
    retry_count: int
    max_retries: int
    next_attempt_after: datetime
    created_at: datetime

    class Config:
        from_attributes = True


class ActionAttemptResponse(BaseModel):
    """Response representation of an action execution attempt."""

    id: UUID
    tenant_id: UUID
    action_id: UUID
    attempt_number: int
    worker_instance_id: str | None = None
    fencing_token: int
    status: str
    http_status_code: int | None = None
    sanitizer_version: int = 1
    sanitized_request_headers: dict[str, Any] | None = None
    sanitized_request: dict[str, Any] | None = None
    sanitized_response_headers: dict[str, Any] | None = None
    sanitized_response: dict[str, Any] | None = None
    wire_payload_digest: str
    ephemeral_vault_uri: str | None = None
    latency_ms: int
    error_message: str | None = None
    started_at: datetime
    completed_at: datetime

    class Config:
        from_attributes = True
