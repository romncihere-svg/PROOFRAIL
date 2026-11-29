"""Operator Quarantine Console and Reconciliation Job REST API."""

from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.api.dependencies import require_permission, require_tenant_id
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.identity.permissions import Permission
from proofrail.infrastructure.database.session import get_db_session
from proofrail.recovery.schemas import (
    QuarantinedEntityResponse,
    QuarantineResolveRequest,
    QuarantineResolveResponse,
    ReconciliationJobResponse,
)
from proofrail.recovery.service import RecoveryService

quarantine_router = APIRouter(prefix="/quarantine", tags=["Quarantine & Recovery"])
recovery_router = APIRouter(prefix="/recovery", tags=["Quarantine & Recovery"])


@quarantine_router.get(
    "",
    response_model=list[QuarantinedEntityResponse],
    summary="List quarantined entities for active tenant",
)
async def list_quarantined_entities(
    status: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_RECOVER)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> list[QuarantinedEntityResponse]:
    del principal
    svc = RecoveryService(db)
    rows = await svc.list_quarantined(
        tenant_id=tenant_id,
        status=status,
        limit=limit,
        offset=offset,
    )
    return [QuarantinedEntityResponse.model_validate(r) for r in rows]


@quarantine_router.get(
    "/{quarantine_id}",
    response_model=QuarantinedEntityResponse,
    summary="Inspect a quarantined entity",
)
async def get_quarantined_entity(
    quarantine_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_RECOVER)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> QuarantinedEntityResponse:
    del principal
    svc = RecoveryService(db)
    entity = await svc.get_quarantined(tenant_id=tenant_id, quarantine_id=quarantine_id)
    return QuarantinedEntityResponse.model_validate(entity)


@quarantine_router.post(
    "/{quarantine_id}/resolve",
    response_model=QuarantineResolveResponse,
    summary="Execute fail-closed operator exit on a quarantined entity",
)
async def resolve_quarantined_entity(
    quarantine_id: UUID,
    body: QuarantineResolveRequest,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_RECOVER)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> QuarantineResolveResponse:
    svc = RecoveryService(db)
    result = await svc.resolve_quarantine(
        tenant_id=tenant_id,
        quarantine_id=quarantine_id,
        principal=principal,
        request=body,
    )
    await db.commit()
    return result


@recovery_router.get(
    "/jobs",
    response_model=list[ReconciliationJobResponse],
    summary="List 3-tier recovery and reconciliation jobs",
)
async def list_reconciliation_jobs(
    action_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_RECOVER)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> list[ReconciliationJobResponse]:
    del principal
    svc = RecoveryService(db)
    jobs = await svc.list_reconciliation_jobs(tenant_id=tenant_id, action_id=action_id, limit=limit)
    return [ReconciliationJobResponse.model_validate(j) for j in jobs]
