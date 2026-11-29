"""Human-in-the-Loop Approval Queue and Quorum Decision REST API."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.api.dependencies import (
    require_authenticated_principal,
    require_permission,
    require_tenant_id,
)
from proofrail.approval.schemas import ApprovalDecisionRequest, ApprovalRequestResponse
from proofrail.approval.service import ApprovalService, serialize_approval
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.identity.permissions import Permission
from proofrail.infrastructure.database.session import get_db_session

router = APIRouter(prefix="/approvals", tags=["Approvals"])


@router.get(
    "",
    response_model=list[ApprovalRequestResponse],
    summary="List approval requests for active tenant",
)
async def list_approvals(
    status: str | None = Query(default=None),
    action_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.APPROVALS_READ)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> list[ApprovalRequestResponse]:
    del principal
    svc = ApprovalService(db)
    await svc.expire_overdue_requests(tenant_id=tenant_id)
    items = await svc.list_approval_requests(
        tenant_id=tenant_id,
        status=status,
        action_id=action_id,
        limit=limit,
        offset=offset,
    )
    await db.commit()
    return [serialize_approval(req, votes) for req, votes in items]


@router.get(
    "/{approval_id}",
    response_model=ApprovalRequestResponse,
    summary="Get an approval request and cast votes",
)
async def get_approval(
    approval_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.APPROVALS_READ)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> ApprovalRequestResponse:
    del principal
    svc = ApprovalService(db)
    req, votes = await svc.get_approval_request(tenant_id=tenant_id, approval_id=approval_id)
    return serialize_approval(req, votes)


@router.post(
    "/{approval_id}/decision",
    response_model=ApprovalRequestResponse,
    summary="Cast APPROVE or REJECT vote on a pending approval request",
)
async def decide_approval(
    approval_id: UUID,
    body: ApprovalDecisionRequest,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.APPROVALS_VOTE)),
    auth_principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> ApprovalRequestResponse:
    del auth_principal
    svc = ApprovalService(db)
    req, votes, _action = await svc.cast_decision(
        tenant_id=tenant_id,
        approval_id=approval_id,
        principal=principal,
        decision=body.decision,
        rationale=body.rationale,
        signature=body.signature,
    )
    await db.commit()
    return serialize_approval(req, votes)
