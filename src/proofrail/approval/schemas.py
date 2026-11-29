"""Pydantic v2 Schemas for PROOFRAIL Human Approval Requests & Multi-Party Votes."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ApprovalVoteResponse(BaseModel):
    """Serialized individual approver vote."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    approval_request_id: UUID
    user_id: UUID
    decision: str
    rationale: str | None = None
    signature: str | None = None
    created_at: datetime


class ApprovalRequestResponse(BaseModel):
    """Serialized HITL approval request with cast votes."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    action_id: UUID
    status: str
    required_approvals: int
    approver_roles: list[str]
    expires_at: datetime
    created_at: datetime
    resolved_at: datetime | None = None
    votes: list[ApprovalVoteResponse] = Field(default_factory=list)


class ApprovalDecisionRequest(BaseModel):
    """Human operator decision payload (POST /api/v1/approvals/{id}/decision)."""

    decision: str = Field(pattern="^(APPROVE|REJECT)$")
    rationale: str | None = Field(default=None, max_length=2000)
    signature: str | None = Field(default=None, max_length=512)
