"""Pydantic v2 Schemas for PROOFRAIL Policy Management & CEL Evaluation."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class PolicyVersionCreateRequest(BaseModel):
    """Create an immutable versioned CEL policy rule."""

    cel_expression: str = Field(min_length=1, max_length=8192)
    effect: str = Field(pattern="^(ALLOW|REQUIRE_APPROVAL|DENY)$")
    approval_config: dict[str, Any] = Field(default_factory=dict)
    risk_weight: float = Field(default=0.5, ge=0.0, le=1.0)


class PolicyCreateRequest(BaseModel):
    """Create a tenant-scoped action evaluation policy with an initial version."""

    name: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    target_system: str = Field(min_length=1, max_length=128)
    action_type: str = Field(min_length=1, max_length=128)
    is_enabled: bool = True
    cel_expression: str = Field(min_length=1, max_length=8192)
    effect: str = Field(pattern="^(ALLOW|REQUIRE_APPROVAL|DENY)$")
    approval_config: dict[str, Any] = Field(default_factory=dict)
    risk_weight: float = Field(default=0.5, ge=0.0, le=1.0)


class PolicyVersionResponse(BaseModel):
    """Serialized policy version."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    policy_id: UUID
    version_number: int
    cel_expression: str
    effect: str
    approval_config: dict[str, Any]
    risk_weight: float
    created_by: UUID | None = None
    created_at: datetime


class PolicyResponse(BaseModel):
    """Serialized policy with versions."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    name: str
    description: str | None = None
    target_system: str
    action_type: str
    is_enabled: bool
    created_at: datetime
    updated_at: datetime
    versions: list[PolicyVersionResponse] = Field(default_factory=list)


class PolicyEvaluateRequest(BaseModel):
    """Request to evaluate a proposed action against tenant CEL policies."""

    target_system: str = Field(min_length=1, max_length=128)
    action_type: str = Field(min_length=1, max_length=128)
    environment: str = Field(default="production", max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)


class PolicyEvaluateResponse(BaseModel):
    """Result of policy evaluation and composite risk scoring."""

    allowed: bool
    effect: str
    require_approval: bool
    required_approvals: int
    approver_roles: list[str]
    risk_score: float
    matched_policy_id: UUID | None = None
    matched_version: int | None = None
    deduplication_scope: str = "EXACT_INVOCATION"
    reason: str
