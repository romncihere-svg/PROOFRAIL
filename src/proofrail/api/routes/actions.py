"""Unified Action Lifecycle API: Propose, Inspect, Stream (SSE), Verify, and Ingress Freeze."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from datetime import datetime
from typing import Any
from uuid import UUID

import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.api.dependencies import (
    get_redis,
    require_authenticated_principal,
    require_permission,
    require_tenant_id,
)
from proofrail.approval.schemas import ApprovalRequestResponse
from proofrail.approval.service import (
    ApprovalService,
    auto_authorize_action_from_policy,
    serialize_approval,
)
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import AuthorizationError
from proofrail.core.logging import get_logger
from proofrail.execution.schemas import ActionCreateRequest
from proofrail.execution.service import ExecutionService
from proofrail.execution.states import TERMINAL_STATES
from proofrail.idempotency.lock import (
    IngressFreezeError,
    RedisFastLock,
    is_ingress_frozen,
    set_ingress_frozen,
)
from proofrail.identity.permissions import Permission
from proofrail.infrastructure.database.models.approval import ApprovalRequest, ApprovalVote
from proofrail.infrastructure.database.models.execution import Action
from proofrail.infrastructure.database.models.recovery import QuarantinedEntity
from proofrail.infrastructure.database.session import get_db_session, get_session_factory
from proofrail.observability import (
    ACTION_PROPOSALS_TOTAL,
    POLICY_DECISIONS_TOTAL,
    get_tracer,
)
from proofrail.policy.engine import PolicyEffect
from proofrail.policy.service import PolicyService
from proofrail.recovery.schemas import QuarantinedEntityResponse
from proofrail.verification.service import VerificationService

logger = get_logger(__name__)

router = APIRouter(prefix="/actions", tags=["Unified Actions"])
system_control_router = APIRouter(prefix="/system", tags=["System Controls"])

_SAFE_LIFECYCLE_TERMINALS = frozenset(s.value for s in TERMINAL_STATES)
_OPEN_QUARANTINES = ("QUARANTINED", "ACTIVE")


class ActionProposeRequest(ActionCreateRequest):
    """Unified proposal payload extending M2 ActionCreateRequest with optional sync wait & context."""

    wait_timeout_seconds: float = Field(
        default=0.0,
        ge=0.0,
        le=30.0,
        description="Optional bounded long-poll window (0-30s) waiting for completion",
    )
    policy_context: dict[str, Any] = Field(
        default_factory=dict,
        description="Additional attribute context passed to CEL policy evaluation",
    )
    approval_required_count: int | None = Field(
        default=None,
        ge=1,
        le=10,
        description="Optional floor on required HITL approvals when policy or caller requires approval",
    )


class PolicyDecisionSummary(BaseModel):
    """Policy verdict attached to action proposal responses."""

    effect: str
    matched_policy_id: UUID | None = None
    risk_score: float = 0.0
    required_approvals: int = 0
    approver_roles: list[str] = Field(default_factory=list)
    reason: str = ""


class UnifiedActionResponse(BaseModel):
    """Enriched unified action view combining execution state, approval queue, and quarantine state."""

    model_config = ConfigDict(from_attributes=True)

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
    lifecycle_stage: str
    version: int
    last_fencing_token: int
    request_fingerprint: str
    authorization_ref: str | None = None
    sanitized_payload: dict[str, Any] = Field(default_factory=dict)
    sanitized_expected_outcome: dict[str, Any] = Field(default_factory=dict)
    risk_score: float = 0.0
    correlation_id: str
    error_summary: str | None = None
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None = None
    dispatched_at: datetime | None = None
    expires_at: datetime | None = None
    is_replay: bool = False
    approval_request: ApprovalRequestResponse | None = None
    quarantine: QuarantinedEntityResponse | None = None
    policy_decision: PolicyDecisionSummary | None = None


class IngressFreezeRequest(BaseModel):
    """Admin payload to toggle emergency API ingress freeze."""

    frozen: bool
    reason: str | None = Field(default=None, max_length=256)


class IngressFreezeResponse(BaseModel):
    """Current ingress freeze circuit breaker state."""

    frozen: bool
    reason: str | None = None


def _compute_lifecycle_stage(
    action: Action,
    approval: ApprovalRequest | None,
    quarantine: QuarantinedEntity | None,
) -> str:
    if quarantine is not None and quarantine.status in _OPEN_QUARANTINES:
        return "QUARANTINED"
    if action.status == "PROPOSED" and approval is not None and approval.status == "PENDING":
        return "PENDING_APPROVAL"
    return action.status


async def _enrich_action(
    db: AsyncSession,
    tenant_id: UUID,
    action: Action,
    *,
    is_replay: bool = False,
    policy_decision: PolicyDecisionSummary | None = None,
) -> UnifiedActionResponse:
    approval = (
        await db.execute(
            select(ApprovalRequest)
            .where(ApprovalRequest.tenant_id == tenant_id, ApprovalRequest.action_id == action.id)
            .order_by(ApprovalRequest.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    approval_dto: ApprovalRequestResponse | None = None
    if approval is not None:
        votes = list(
            (
                await db.execute(
                    select(ApprovalVote)
                    .where(ApprovalVote.approval_request_id == approval.id)
                    .order_by(ApprovalVote.created_at.asc())
                )
            )
            .scalars()
            .all()
        )
        approval_dto = serialize_approval(approval, votes)

    quarantine = (
        await db.execute(
            select(QuarantinedEntity)
            .where(
                QuarantinedEntity.tenant_id == tenant_id,
                QuarantinedEntity.action_id == action.id,
            )
            .order_by(QuarantinedEntity.quarantined_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    stage = _compute_lifecycle_stage(action, approval, quarantine)
    return UnifiedActionResponse(
        id=action.id,
        tenant_id=action.tenant_id,
        environment_id=action.environment_id,
        agent_id=action.agent_id,
        idempotency_key=action.idempotency_key,
        invocation_id=action.invocation_id,
        operation_id=action.operation_id,
        action_type=action.action_type,
        target_system=action.target_system,
        status=action.status,
        lifecycle_stage=stage,
        version=action.version,
        last_fencing_token=action.last_fencing_token,
        request_fingerprint=action.request_fingerprint,
        authorization_ref=action.authorization_ref,
        sanitized_payload=action.sanitized_payload or {},
        sanitized_expected_outcome=action.sanitized_expected_outcome or {},
        risk_score=float(action.risk_score),
        correlation_id=action.correlation_id,
        error_summary=action.error_summary,
        created_at=action.created_at,
        updated_at=action.updated_at,
        completed_at=action.completed_at,
        dispatched_at=action.dispatched_at,
        expires_at=action.expires_at,
        is_replay=is_replay,
        approval_request=approval_dto,
        quarantine=QuarantinedEntityResponse.model_validate(quarantine) if quarantine else None,
        policy_decision=policy_decision,
    )


@router.post(
    "/propose",
    response_model=UnifiedActionResponse,
    summary="Propose an agent action with Tier-1 idempotency lock, CEL policy gate, HITL routing, and auto-queueing",
)
async def propose_action(
    body: ActionProposeRequest,
    response: Response,
    idempotency_key_header: str | None = Header(default=None, alias="Idempotency-Key"),
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_PROPOSE)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    redis: aioredis.Redis = Depends(get_redis),
) -> Any:
    effective_key = body.idempotency_key
    if idempotency_key_header and idempotency_key_header.strip() != body.idempotency_key:
        effective_key = idempotency_key_header.strip()

    frozen, freeze_reason = await is_ingress_frozen(redis)
    if frozen:
        raise IngressFreezeError(freeze_reason)

    fast_lock = RedisFastLock(redis, default_ttl_ms=15000)
    lease = await fast_lock.acquire(tenant_id=tenant_id, key_scope=effective_key)
    if lease is None:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            headers={"Retry-After": "5"},
            content={
                "error_code": "IDEMPOTENCY_IN_FLIGHT",
                "message": "Duplicate action proposal currently in flight; retry after 5 seconds.",
                "idempotency_key": effective_key,
            },
        )

    policy_summary: PolicyDecisionSummary | None = None
    try:
        create_req = ActionCreateRequest(
            action_type=body.action_type,
            target_system=body.target_system,
            environment_id=body.environment_id,
            agent_id=body.agent_id,
            idempotency_key=effective_key,
            invocation_id=body.invocation_id,
            payload=body.payload,
            expected_outcome=body.expected_outcome,
            risk_score=body.risk_score,
            correlation_id=body.correlation_id,
            expires_in_seconds=body.expires_in_seconds,
        )

        existing_action = (
            await db.execute(
                select(Action).where(
                    Action.tenant_id == tenant_id,
                    Action.idempotency_key == effective_key,
                )
            )
        ).scalar_one_or_none()

        exec_svc = ExecutionService(db)
        if existing_action is not None:
            action, is_replay = await exec_svc.submit_action(
                tenant_id=tenant_id,
                request=create_req,
                principal=principal,
            )
            await db.flush()
            await db.refresh(action)
            enriched = await _enrich_action(db, tenant_id, action, is_replay=is_replay)
            await db.commit()
            if action.status in _SAFE_LIFECYCLE_TERMINALS:
                return JSONResponse(
                    status_code=status.HTTP_200_OK,
                    headers={"Idempotency-Replayed": "true"},
                    content=enriched.model_dump(mode="json"),
                )
            response.status_code = status.HTTP_202_ACCEPTED
            response.headers["Idempotency-Replayed"] = "true"
            return enriched

        try:
            agent_uuid: UUID | None = (
                UUID(principal.principal_id)
                if principal.principal_type == "agent"
                else body.agent_id
            )
        except ValueError:
            agent_uuid = body.agent_id

        tracer = get_tracer("proofrail.actions")
        policy_svc = PolicyService(db)
        with tracer.start_as_current_span("policy.evaluate") as pol_span:
            decision = await policy_svc.evaluate_proposal(
                tenant_id=tenant_id,
                agent_id=agent_uuid,
                action_type=body.action_type,
                target_system=body.target_system,
                payload=body.payload,
                environment="production"
                if body.policy_context.get("is_production")
                else str(body.policy_context.get("environment", "default")),
                context={
                    "risk_score": body.risk_score,
                    "environment_id": str(body.environment_id),
                    **body.policy_context,
                },
            )
            pol_span.set_attribute("proofrail.policy.effect", decision.effect.value)
        policy_summary = PolicyDecisionSummary(
            effect=decision.effect.value,
            matched_policy_id=decision.matched_policy_id,
            risk_score=decision.risk_score,
            required_approvals=decision.required_approvals,
            approver_roles=list(decision.approver_roles),
            reason=decision.reason,
        )
        POLICY_DECISIONS_TOTAL.labels(effect=decision.effect.value).inc()

        with tracer.start_as_current_span("action.propose") as prop_span:
            prop_span.set_attribute("proofrail.tenant_id", str(tenant_id))
            prop_span.set_attribute("proofrail.policy.effect", decision.effect.value)

            if decision.effect == PolicyEffect.DENY:
                ACTION_PROPOSALS_TOTAL.labels(effect=decision.effect.value, status="DENIED").inc()
                raise AuthorizationError(f"Action rejected by policy gate: {decision.reason}")

            action, _ = await exec_svc.submit_action(
                tenant_id=tenant_id,
                request=create_req,
                principal=principal,
            )
            prop_span.set_attribute("proofrail.action_id", str(action.id))

            if decision.effect == PolicyEffect.REQUIRE_APPROVAL or decision.require_approval:
                req_approvals = max(
                    decision.required_approvals,
                    body.approval_required_count or 1,
                )
                approval_svc = ApprovalService(db)
                await approval_svc.create_approval_request(
                    tenant_id=tenant_id,
                    action=action,
                    required_approvals=req_approvals,
                    approver_roles=list(decision.approver_roles) or None,
                    reason=decision.reason or "CEL policy requested HITL approval",
                )
            else:
                try:
                    actor_uuid: UUID | None = UUID(principal.principal_id)
                except ValueError:
                    actor_uuid = None
                await auto_authorize_action_from_policy(db, action=action, actor_id=actor_uuid)

            ACTION_PROPOSALS_TOTAL.labels(
                effect=decision.effect.value,
                status=action.status,
            ).inc()

        await db.flush()
        await db.refresh(action)
        enriched = await _enrich_action(
            db,
            tenant_id,
            action,
            is_replay=False,
            policy_decision=policy_summary,
        )
        await db.commit()
    finally:
        if lease is not None:
            await fast_lock.release(lease)

    if body.wait_timeout_seconds > 0 and enriched.status not in _SAFE_LIFECYCLE_TERMINALS:
        deadline = asyncio.get_running_loop().time() + min(body.wait_timeout_seconds, 5.0)
        factory = get_session_factory()
        while asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.15)
            async with factory() as poll_db:
                await poll_db.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": str(tenant_id)},
                )
                polled = (
                    await poll_db.execute(
                        select(Action).where(Action.tenant_id == tenant_id, Action.id == action.id)
                    )
                ).scalar_one_or_none()
                if polled is not None and polled.status in _SAFE_LIFECYCLE_TERMINALS:
                    enriched = await _enrich_action(
                        poll_db,
                        tenant_id,
                        polled,
                        is_replay=False,
                        policy_decision=policy_summary,
                    )
                    break

    response.status_code = (
        status.HTTP_200_OK
        if enriched.status in _SAFE_LIFECYCLE_TERMINALS
        else status.HTTP_202_ACCEPTED
    )
    return enriched


@router.get(
    "",
    response_model=list[UnifiedActionResponse],
    summary="List tenant actions with approval and quarantine status",
)
async def list_actions(
    status_filter: str | None = Query(default=None, alias="status"),
    target_system: str | None = Query(default=None),
    action_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_READ)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> list[UnifiedActionResponse]:
    del principal
    stmt = select(Action).where(Action.tenant_id == tenant_id)
    if status_filter:
        stmt = stmt.where(Action.status == status_filter)
    if target_system:
        stmt = stmt.where(Action.target_system == target_system)
    if action_type:
        stmt = stmt.where(Action.action_type == action_type)
    stmt = stmt.order_by(Action.created_at.desc()).limit(limit).offset(offset)
    actions = list((await db.execute(stmt)).scalars().all())
    return [await _enrich_action(db, tenant_id, a) for a in actions]


@router.get(
    "/{action_id}",
    response_model=UnifiedActionResponse,
    summary="Retrieve full unified view for an action",
)
async def get_unified_action(
    action_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_READ)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> UnifiedActionResponse:
    del principal
    action = await ExecutionService(db).get_action(tenant_id, action_id)
    return await _enrich_action(db, tenant_id, action)


@router.post(
    "/{action_id}/verify",
    summary="Trigger independent out-of-band target state verification probe",
)
async def verify_action_outcome(
    action_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_VERIFY)),
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    del principal
    svc = VerificationService(db)
    outcome = await svc.verify_action(tenant_id=tenant_id, action_id=action_id)
    await db.commit()
    return {
        "action_id": str(outcome.action_id),
        "verification_status": outcome.verification_status,
        "action_status": outcome.action_status,
        "probe_count": outcome.probe_count,
        "phantom_success_detected": outcome.phantom_success_detected,
        "quarantined": outcome.quarantined,
        "failure_reason": outcome.failure_reason,
    }


@router.get(
    "/{action_id}/stream",
    summary="Server-Sent Events stream tracking live action lifecycle transitions",
)
async def stream_action_events(
    action_id: UUID,
    request: Request,
    max_updates: int = Query(default=20, ge=1, le=200),
    poll_interval_ms: int = Query(default=250, ge=50, le=5000),
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_READ)),
    tenant_id: UUID = Depends(require_tenant_id),
) -> StreamingResponse:
    del principal

    async def _event_stream() -> AsyncGenerator[str, None]:
        last_key: tuple[str, int] | None = None
        emitted = 0
        factory = get_session_factory()
        while emitted < max_updates:
            if await request.is_disconnected():
                break
            async with factory() as session:
                await session.execute(
                    text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                    {"tid": str(tenant_id)},
                )
                action = (
                    await session.execute(
                        select(Action).where(Action.tenant_id == tenant_id, Action.id == action_id)
                    )
                ).scalar_one_or_none()
                if action is None:
                    err_payload = json.dumps({"event": "error", "error": "ACTION_NOT_FOUND"})
                    yield f"event: error\ndata: {err_payload}\n\n"
                    return
                enriched = await _enrich_action(session, tenant_id, action)

            key = (enriched.lifecycle_stage, enriched.version)
            if key != last_key:
                last_key = key
                emitted += 1
                data_json = json.dumps(
                    {
                        "action_id": str(enriched.id),
                        "status": enriched.status,
                        "lifecycle_stage": enriched.lifecycle_stage,
                        "version": enriched.version,
                        "updated_at": enriched.updated_at.isoformat(),
                    }
                )
                yield f"event: status\ndata: {data_json}\n\n"
                if enriched.status in _SAFE_LIFECYCLE_TERMINALS:
                    return
            await asyncio.sleep(poll_interval_ms / 1000.0)

    return StreamingResponse(_event_stream(), media_type="text/event-stream")


@system_control_router.get(
    "/ingress-freeze",
    response_model=IngressFreezeResponse,
    summary="Read emergency ingress freeze state",
)
async def get_ingress_freeze_state(
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
    redis: aioredis.Redis = Depends(get_redis),
) -> IngressFreezeResponse:
    del principal
    frozen, reason = await is_ingress_frozen(redis)
    return IngressFreezeResponse(frozen=frozen, reason=reason)


@system_control_router.post(
    "/ingress-freeze",
    response_model=IngressFreezeResponse,
    summary="Engage or lift emergency API ingress freeze (returns 503 on action proposals)",
)
async def update_ingress_freeze_state(
    body: IngressFreezeRequest,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.TENANTS_MANAGE)),
    redis: aioredis.Redis = Depends(get_redis),
) -> IngressFreezeResponse:
    del principal
    await set_ingress_frozen(
        redis,
        frozen=body.frozen,
        reason=body.reason or "Controlled primary failover Gate 1 ingress freeze",
    )
    frozen, reason = await is_ingress_frozen(redis)
    return IngressFreezeResponse(frozen=frozen, reason=reason)
