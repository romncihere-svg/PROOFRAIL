"""PROOFRAIL Policy Management & CEL Evaluation API Routes."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.api.dependencies import require_permission, require_tenant_id
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.identity.permissions import Permission
from proofrail.infrastructure.database.session import get_db_session
from proofrail.policy.schemas import (
    PolicyCreateRequest,
    PolicyEvaluateRequest,
    PolicyEvaluateResponse,
    PolicyResponse,
    PolicyVersionCreateRequest,
)
from proofrail.policy.service import PolicyService

router = APIRouter(prefix="/policies", tags=["Policy Engine"])


@router.post(
    "",
    response_model=PolicyResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create CEL policy rule",
)
async def create_policy(
    request: PolicyCreateRequest,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.POLICIES_CREATE)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> PolicyResponse:
    """Create a versioned CEL policy for the authenticated tenant."""
    svc = PolicyService(db)
    policy = await svc.create_policy(tenant_id=tenant_id, request=request, principal=principal)
    await db.commit()
    return PolicyResponse.model_validate(policy)


@router.get(
    "",
    response_model=list[PolicyResponse],
    summary="List tenant CEL policies",
)
async def list_policies(
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    _principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.POLICIES_READ)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    enabled_only: bool = Query(default=False),
) -> list[PolicyResponse]:
    """List configured policies and versions for the tenant."""
    svc = PolicyService(db)
    policies = await svc.list_policies(tenant_id=tenant_id, enabled_only=enabled_only)
    return [PolicyResponse.model_validate(p) for p in policies]


@router.get(
    "/{policy_id}",
    response_model=PolicyResponse,
    summary="Get policy details",
)
async def get_policy(
    policy_id: UUID,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    _principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.POLICIES_READ)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> PolicyResponse:
    """Retrieve a specific policy and its immutable version history."""
    svc = PolicyService(db)
    policy = await svc.get_policy(tenant_id=tenant_id, policy_id=policy_id)
    return PolicyResponse.model_validate(policy)


@router.post(
    "/{policy_id}/versions",
    response_model=PolicyResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add new immutable policy version",
)
async def add_policy_version(
    policy_id: UUID,
    request: PolicyVersionCreateRequest,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.POLICIES_UPDATE)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> PolicyResponse:
    """Publish a new immutable CEL expression version under an existing policy."""
    svc = PolicyService(db)
    policy = await svc.add_policy_version(
        tenant_id=tenant_id,
        policy_id=policy_id,
        request=request,
        principal=principal,
    )
    await db.commit()
    return PolicyResponse.model_validate(policy)


@router.post(
    "/{policy_id}/disable",
    response_model=PolicyResponse,
    summary="Disable policy",
)
async def disable_policy(
    policy_id: UUID,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.POLICIES_DELETE)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> PolicyResponse:
    """Disable an active policy."""
    svc = PolicyService(db)
    policy = await svc.set_policy_enabled(
        tenant_id=tenant_id,
        policy_id=policy_id,
        enabled=False,
        principal=principal,
    )
    await db.commit()
    return PolicyResponse.model_validate(policy)


@router.post(
    "/evaluate",
    response_model=PolicyEvaluateResponse,
    summary="Dry-run evaluate CEL policies for an action payload",
)
async def evaluate_policy(
    request: PolicyEvaluateRequest,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.POLICIES_READ)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> PolicyEvaluateResponse:
    """Evaluate active tenant CEL policies without creating an action record."""
    svc = PolicyService(db)
    agent_id = UUID(principal.principal_id) if principal.principal_type == "agent" else None
    decision = await svc.evaluate_proposal(
        tenant_id=tenant_id,
        agent_id=agent_id,
        action_type=request.action_type,
        target_system=request.target_system,
        payload=request.payload,
        environment=request.environment,
        context=request.context,
    )
    return PolicyEvaluateResponse(
        allowed=decision.allowed,
        effect=decision.effect.value,
        require_approval=decision.require_approval,
        required_approvals=decision.required_approvals,
        approver_roles=list(decision.approver_roles),
        risk_score=decision.risk_score,
        matched_policy_id=decision.matched_policy_id,
        matched_version=decision.matched_version,
        deduplication_scope=decision.deduplication_scope,
        reason=decision.reason,
    )
