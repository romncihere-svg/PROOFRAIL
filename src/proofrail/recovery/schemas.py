"""Pydantic v2 Schemas for Quarantine Inspection, Operator Exits, and Reconciliation Jobs."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class QuarantinedEntityResponse(BaseModel):
    """Serialized quarantined entity row."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    action_id: UUID
    entity_urn: str
    quarantine_reason: str
    status: str
    resolved_by: UUID | None = None
    resolution_action: str | None = None
    resolution_audit_note: str | None = None
    quarantined_at: datetime
    resolved_at: datetime | None = None


class ReconciliationJobResponse(BaseModel):
    """Serialized 3-tier recovery/reconciliation job."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    action_id: UUID
    trigger_reason: str
    compensation_classification: str
    status: str
    compensation_strategy: str
    compensation_payload: dict[str, Any] = Field(default_factory=dict)
    execution_result: dict[str, Any] | None = None
    started_at: datetime
    completed_at: datetime | None = None


class QuarantineResolveRequest(BaseModel):
    """Operator quarantine resolution request supporting all documented operator exits."""

    resolution_action: str = Field(
        pattern="^(OPERATOR_REVERIFY|OPERATOR_COMPENSATE|OPERATOR_RECONCILE_MANUAL|RELEASE_AND_REQUEUE)$"
    )
    audit_note: str = Field(..., min_length=4, max_length=2000)
    resolved_outcome: str | None = Field(
        default=None,
        pattern="^(SUCCEEDED|FAILED)$",
        description="Required for OPERATOR_RECONCILE_MANUAL exit",
    )
    compensator_endpoint: str | None = Field(
        default=None,
        description="HTTPS/HTTP endpoint for idempotent compensating call in OPERATOR_COMPENSATE",
    )
    compensation_payload: dict[str, Any] = Field(default_factory=dict)
    verification_probe_override: dict[str, Any] | None = Field(
        default=None,
        description="Optional override verification query spec for OPERATOR_REVERIFY",
    )
    evidence_bundle: dict[str, Any] | None = Field(
        default=None,
        description="4-part GateReleaseEvidenceBundle payload for RELEASE_AND_REQUEUE",
    )


class QuarantineResolveResponse(BaseModel):
    """Result of executing an operator quarantine resolution exit."""

    quarantine: QuarantinedEntityResponse
    action_status: str
    reconciliation_job: ReconciliationJobResponse | None = None
    verification_verdict: str | None = None
