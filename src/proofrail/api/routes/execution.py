"""PROOFRAIL Execution API Routes.

Exposes REST endpoints for action execution submission, retrieval, authoritative authorization,
state transitions, worker lease coordination, outbox inspection, and dispatch outcome reporting.
"""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.api.dependencies import require_permission, require_tenant_id
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import AuthorizationError, InvalidStateTransitionError
from proofrail.execution.schemas import (
    ActionAuthorizeRequest,
    ActionCreateRequest,
    ActionResponse,
    DispatchOutboxItemResponse,
    DispatchOutcomeRequest,
    LeaseAcquireRequest,
    LeaseReleaseRequest,
    LeaseRenewRequest,
    StateTransitionRequest,
)
from proofrail.execution.service import ExecutionService
from proofrail.execution.states import ActionStatus
from proofrail.execution.worker_identity import (
    WorkerInstanceIdentityError,
    validate_worker_instance_id,
)
from proofrail.identity.permissions import Permission, check_permission
from proofrail.infrastructure.database.session import get_db_session

router = APIRouter(prefix="/executions", tags=["Execution Control"])


def _resolve_worker_instance_id(
    header_instance_id: str | None = None,
    payload_instance_id: str | None = None,
    required: bool = True,
) -> str | None:
    """Resolve and validate the unique worker process instance identity.

    Precedence:
    1. Explicit X-Worker-Instance-ID header
    2. Explicit worker_instance_id in request payload or query parameter

    Security rules:
    - Never fall back to default-{principal_id} or principal_id.
    - Never fall back to legacy request worker_id.
    - Missing or empty identity fails closed (HTTP 422) when required.
    - Must be 1-128 characters matching ^[a-zA-Z0-9_\\-\\.:]+$.
    """
    candidate = None
    if header_instance_id and header_instance_id.strip():
        candidate = header_instance_id.strip()
    elif payload_instance_id and payload_instance_id.strip():
        candidate = payload_instance_id.strip()

    if not candidate:
        if required:
            raise WorkerInstanceIdentityError(
                "Worker instance identity is required. Provide 'X-Worker-Instance-ID' header or 'worker_instance_id' parameter."
            )
        return None

    return validate_worker_instance_id(candidate)


@router.post(
    "",
    response_model=ActionResponse,
    summary="Submit action execution with durable idempotency",
)
async def submit_action(
    request: ActionCreateRequest,
    response: Response,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_PROPOSE)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> ActionResponse:
    """Submit a proposed action execution.

    Enforces authenticated principal identity derivation, environment authorization,
    and tenant-scoped PostgreSQL idempotency.
    Returns 201 Created on fresh submission, 200 OK on idempotent replay with matching fingerprint.
    Rejects conflicting payloads with 409 Conflict.
    """
    if not check_permission(
        principal,
        Permission.ACTIONS_PROPOSE,
        target_tenant_id=tenant_id,
        target_environment_id=request.environment_id,
    ):
        raise AuthorizationError(
            f"Principal {principal.principal_id} lacks required permission {Permission.ACTIONS_PROPOSE} "
            f"for environment {request.environment_id}"
        )

    service = ExecutionService(db)
    action, is_replay = await service.submit_action(tenant_id, request, principal=principal)
    response.status_code = status.HTTP_200_OK if is_replay else status.HTTP_201_CREATED

    resp = ActionResponse.model_validate(action)
    resp.is_replay = is_replay
    return resp


@router.get(
    "/outbox/pending",
    response_model=list[DispatchOutboxItemResponse],
    summary="Poll pending dispatch outbox intents",
)
async def poll_outbox(
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_DISPATCH)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    limit: int = Query(default=10, ge=1, le=100),
) -> list[DispatchOutboxItemResponse]:
    """Retrieve pending transactional dispatch outbox items ready for dispatch.

    Access is strictly restricted to authenticated worker agent credentials
    possessing ACTIONS_DISPATCH permission. Human users, auditors, and non-worker
    principals are rejected with 403 Forbidden.
    """
    if principal.principal_type != "agent":
        raise AuthorizationError("Outbox polling strictly requires authenticated Agent credentials")
    service = ExecutionService(db)
    items = await service.poll_pending_outbox_items(tenant_id=tenant_id, limit=limit)
    return [DispatchOutboxItemResponse.model_validate(item) for item in items]


@router.get(
    "/{action_id}",
    response_model=ActionResponse,
    summary="Retrieve action execution by ID",
)
async def get_action(
    action_id: UUID,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    _principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_READ)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> ActionResponse:
    """Retrieve action execution details within tenant boundary."""
    service = ExecutionService(db)
    action = await service.get_action(tenant_id=tenant_id, action_id=action_id)
    return ActionResponse.model_validate(action)


@router.post(
    "/{action_id}/authorize",
    response_model=ActionResponse,
    summary="Authoritatively authorize a proposed action execution",
)
async def authorize_action(
    action_id: UUID,
    request: ActionAuthorizeRequest,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_AUTHORIZE)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> ActionResponse:
    """Authoritatively authorize an action via M1 cryptographic assertion verification.

    Only callers possessing ACTIONS_AUTHORIZE permission and a cryptographically valid,
    non-expired, non-replayed assertion token may transition actions to AUTHORIZED.
    """
    service = ExecutionService(db)
    action = await service.authorize_action(
        tenant_id=tenant_id,
        action_id=action_id,
        auth_token=request.auth_token,
        caller_principal=principal,
    )
    return ActionResponse.model_validate(action)


@router.post(
    "/{action_id}/transitions",
    response_model=ActionResponse,
    summary="Request action state transition",
)
async def transition_state(
    action_id: UUID,
    request: StateTransitionRequest,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    _principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_CANCEL)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> ActionResponse:
    """Apply an explicit caller-permitted state transition.

    The generic transitions endpoint strictly permits cancellation only (CANCELLED)
    for actions in cancellable states (PROPOSED, AUTHORIZED, QUEUED).
    Callers cannot forge execution outcomes or advance operational states (AUTHORIZED,
    QUEUED, DISPATCHING, DISPATCHED, AWAITING_VERIFICATION, SUCCEEDED, FAILED, UNKNOWN).
    """
    if request.target_status != ActionStatus.CANCELLED.value:
        raise InvalidStateTransitionError(
            current_status="UNKNOWN",
            target_status=request.target_status,
            action_id=str(action_id),
            detail=(
                f"Generic transitions endpoint strictly permits cancellation ('{ActionStatus.CANCELLED.value}'). "
                f"Operational transitions to '{request.target_status}' must be executed through dedicated trusted workflows."
            ),
        )

    service = ExecutionService(db)
    if request.target_status == ActionStatus.CANCELLED.value:
        action = await service.cancel_action(
            tenant_id=tenant_id,
            action_id=action_id,
            expected_version=request.expected_version,
            reason=request.reason,
            metadata=request.metadata,
        )
    else:
        action = await service.transition_action_state(
            tenant_id=tenant_id,
            action_id=action_id,
            target_status=request.target_status,
            expected_version=request.expected_version,
            reason=request.reason,
            metadata=request.metadata,
        )
    return ActionResponse.model_validate(action)


@router.post(
    "/{action_id}/lease/acquire",
    response_model=ActionResponse,
    summary="Acquire worker execution lease and monotonic fencing token",
)
async def acquire_lease(
    action_id: UUID,
    request: LeaseAcquireRequest,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_LEASE)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    x_worker_instance_id: Annotated[str | None, Header(alias="X-Worker-Instance-ID")] = None,
) -> ActionResponse:
    """Acquire exclusive execution lease on action and obtain a monotonically incremented fencing token.

    Agent identity is derived strictly from the authenticated Agent principal.
    Worker process instance identity is captured and bound to the lease.
    """
    if principal.principal_type != "agent":
        raise AuthorizationError(
            "Worker lease operations strictly require authenticated Agent credentials"
        )
    agent_id = principal.principal_id
    instance_id = _resolve_worker_instance_id(
        header_instance_id=x_worker_instance_id,
        payload_instance_id=request.worker_instance_id,
        required=True,
    )

    service = ExecutionService(db)
    action, _fencing_token = await service.acquire_worker_lease(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_id=agent_id,
        lease_duration_seconds=request.lease_duration_seconds,
        worker_instance_id=instance_id,
    )
    return ActionResponse.model_validate(action)


@router.post(
    "/{action_id}/lease/renew",
    response_model=ActionResponse,
    summary="Renew active worker execution lease",
)
async def renew_lease(
    action_id: UUID,
    request: LeaseRenewRequest,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_LEASE)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    x_worker_instance_id: Annotated[str | None, Header(alias="X-Worker-Instance-ID")] = None,
) -> ActionResponse:
    """Heartbeat lease extension requiring active worker instance ownership and matching fencing token."""
    if principal.principal_type != "agent":
        raise AuthorizationError(
            "Worker lease operations strictly require authenticated Agent credentials"
        )
    agent_id = principal.principal_id
    instance_id = _resolve_worker_instance_id(
        header_instance_id=x_worker_instance_id,
        payload_instance_id=request.worker_instance_id,
        required=True,
    )

    service = ExecutionService(db)
    action = await service.renew_worker_lease(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_id=agent_id,
        fencing_token=request.fencing_token,
        lease_duration_seconds=request.lease_duration_seconds,
        worker_instance_id=instance_id,
    )
    return ActionResponse.model_validate(action)


@router.post(
    "/{action_id}/lease/release",
    response_model=ActionResponse,
    summary="Release worker execution lease",
)
async def release_lease(
    action_id: UUID,
    request: LeaseReleaseRequest,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_LEASE)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    x_worker_instance_id: Annotated[str | None, Header(alias="X-Worker-Instance-ID")] = None,
) -> ActionResponse:
    """Voluntarily surrender lease and return action to QUEUED state.

    Worker lease release strictly permits returning to QUEUED. Terminal outcomes
    (SUCCEEDED, FAILED, UNKNOWN) or cancellations must be reported through dedicated
    dispatch-outcome or authorized lifecycle endpoints.
    """
    if principal.principal_type != "agent":
        raise AuthorizationError(
            "Worker lease operations strictly require authenticated Agent credentials"
        )
    agent_id = principal.principal_id
    instance_id = _resolve_worker_instance_id(
        header_instance_id=x_worker_instance_id,
        payload_instance_id=request.worker_instance_id,
        required=True,
    )

    if request.target_status != ActionStatus.QUEUED.value:
        raise InvalidStateTransitionError(
            current_status="UNKNOWN",
            target_status=request.target_status,
            action_id=str(action_id),
            detail=(
                f"Worker lease release endpoint strictly permits returning to '{ActionStatus.QUEUED.value}'. "
                f"Terminal or operational outcomes ('{request.target_status}') must be reported via dedicated dispatch-outcome endpoints."
            ),
        )

    service = ExecutionService(db)
    action = await service.release_worker_lease(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_id=agent_id,
        fencing_token=request.fencing_token,
        target_status=request.target_status,
        reason=request.reason,
        worker_instance_id=instance_id,
    )
    return ActionResponse.model_validate(action)


@router.get(
    "/{action_id}/dispatch/gate",
    summary="Verify fail-closed dispatch gate eligibility",
)
async def check_dispatch_gate(
    action_id: UUID,
    fencing_token: int,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_DISPATCH)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    worker_instance_id: str | None = Query(default=None),
    x_worker_instance_id: Annotated[str | None, Header(alias="X-Worker-Instance-ID")] = None,
) -> dict[str, Any]:
    """Verify whether worker holds valid lease and fencing token to dispatch the action."""
    if principal.principal_type != "agent":
        raise AuthorizationError(
            "Dispatch gate inspection strictly requires authenticated Agent credentials"
        )
    agent_id = principal.principal_id
    instance_id = _resolve_worker_instance_id(
        header_instance_id=x_worker_instance_id,
        payload_instance_id=worker_instance_id,
        required=True,
    )

    service = ExecutionService(db)
    eligible, reason = await service.verify_dispatch_eligibility(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_id=agent_id,
        fencing_token=fencing_token,
        worker_instance_id=instance_id,
    )
    return {
        "action_id": str(action_id),
        "eligible": eligible,
        "reason": reason,
    }


@router.get(
    "/{action_id}/dispatch/payload",
    summary="Retrieve protected raw execution payload for dispatch",
)
async def get_dispatch_payload(
    action_id: UUID,
    fencing_token: int,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_DISPATCH)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    worker_instance_id: str | None = Query(default=None),
    x_worker_instance_id: Annotated[str | None, Header(alias="X-Worker-Instance-ID")] = None,
) -> dict[str, Any]:
    """Retrieve raw execution payload through the dedicated protected boundary.

    Strictly requires authenticated Agent credentials holding ACTIONS_DISPATCH permission,
    active DISPATCHING worker lease, and authoritative fencing token.
    """
    if principal.principal_type != "agent":
        raise AuthorizationError(
            "Protected payload retrieval strictly requires authenticated Agent credentials"
        )
    agent_id = principal.principal_id
    instance_id = _resolve_worker_instance_id(
        header_instance_id=x_worker_instance_id,
        payload_instance_id=worker_instance_id,
        required=True,
    )

    service = ExecutionService(db)
    return await service.get_protected_dispatch_payload(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_id=agent_id,
        fencing_token=fencing_token,
        worker_instance_id=instance_id,
    )


@router.post(
    "/{action_id}/dispatch/outcome",
    response_model=ActionResponse,
    summary="Record external dispatch outcome",
)
async def record_outcome(
    action_id: UUID,
    request: DispatchOutcomeRequest,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_OUTCOME)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    x_worker_instance_id: Annotated[str | None, Header(alias="X-Worker-Instance-ID")] = None,
) -> ActionResponse:
    """Record execution attempt outcome.

    Isolates ambiguous outcomes (UNKNOWN) into non-retryable state and releases worker lease.
    """
    if principal.principal_type != "agent":
        raise AuthorizationError(
            "Worker outcome reporting strictly requires authenticated Agent credentials"
        )
    agent_id = principal.principal_id
    instance_id = _resolve_worker_instance_id(
        header_instance_id=x_worker_instance_id,
        payload_instance_id=request.worker_instance_id,
        required=True,
    )

    service = ExecutionService(db)
    action = await service.record_dispatch_outcome(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_id=agent_id,
        fencing_token=request.fencing_token,
        outcome=request.outcome,
        http_status_code=request.http_status_code,
        response_payload=request.response_payload,
        error_message=request.error_message,
        latency_ms=request.latency_ms,
        wire_payload_digest=request.wire_payload_digest,
        worker_instance_id=instance_id,
    )
    return ActionResponse.model_validate(action)


@router.post(
    "/recovery/expired-leases",
    response_model=list[ActionResponse],
    summary="Recover expired DISPATCHING worker leases for tenant",
)
async def recover_leases(
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    _principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_RECOVER)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    batch_size: int = Query(default=50, ge=1, le=500),
) -> list[ActionResponse]:
    """Recover and quarantine actions stuck in DISPATCHING whose worker leases have expired."""
    service = ExecutionService(db)
    actions = await service.recover_expired_leases(tenant_id=tenant_id, batch_size=batch_size)
    return [ActionResponse.model_validate(a) for a in actions]


@router.post(
    "/{action_id}/recovery/expired-lease",
    response_model=ActionResponse,
    summary="Recover expired DISPATCHING lease for a specific action",
)
async def recover_action_lease(
    action_id: UUID,
    tenant_id: Annotated[UUID, Depends(require_tenant_id)],
    _principal: Annotated[
        AuthenticatedPrincipal,
        Depends(require_permission(Permission.ACTIONS_RECOVER)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> ActionResponse:
    """Recover and quarantine a specific action stuck in DISPATCHING whose worker lease has expired."""
    service = ExecutionService(db)
    actions = await service.recover_expired_leases(
        tenant_id=tenant_id, action_id=action_id, batch_size=1
    )
    if not actions:
        action = await service.get_action(tenant_id=tenant_id, action_id=action_id)
        return ActionResponse.model_validate(action)
    return ActionResponse.model_validate(actions[0])
