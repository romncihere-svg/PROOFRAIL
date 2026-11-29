"""PROOFRAIL Human-in-the-Loop (HITL) Multi-Party Approval Engine."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.approval.notifications import (
    ApprovalNotification,
    ApprovalNotificationDispatcher,
)
from proofrail.approval.schemas import ApprovalRequestResponse, ApprovalVoteResponse
from proofrail.core.config import get_settings
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import (
    AuthorizationError,
    InvalidStateTransitionError,
    ProofrailError,
)
from proofrail.core.logging import get_logger
from proofrail.execution.states import ActionStatus, OutboxStatus
from proofrail.identity.crypto import compute_operation_digest
from proofrail.infrastructure.database.models.approval import ApprovalRequest, ApprovalVote
from proofrail.infrastructure.database.models.evidence import PendingEvent
from proofrail.infrastructure.database.models.execution import Action, DispatchOutbox
from proofrail.observability import APPROVAL_DECISIONS_TOTAL, get_tracer

logger = get_logger(__name__)

_DEFAULT_APPROVER_ROLES = ("admin", "org_admin", "security_lead", "operator")


class ApprovalNotFoundError(ProofrailError):
    """Raised when an approval request does not exist in the caller's tenant."""

    def __init__(self, approval_id: str) -> None:
        super().__init__(
            message=f"Approval request '{approval_id}' not found",
            code="APPROVAL_NOT_FOUND",
            status_code=404,
            detail=f"No approval request with ID '{approval_id}' found for active tenant.",
        )


def _compute_fallback_vote_signature(
    *,
    approval_request_id: UUID,
    user_id: UUID,
    decision: str,
    timestamp_iso: str,
) -> str:
    cfg = get_settings()
    msg = f"{approval_request_id}:{user_id}:{decision}:{timestamp_iso}"
    return hmac.new(
        cfg.internal_auth_secret.encode("utf-8"),
        msg.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


class ApprovalService:
    """Manages HITL approval queues, multi-party quorum voting, and atomic action authorization."""

    def __init__(
        self,
        db: AsyncSession,
        notifier: ApprovalNotificationDispatcher | None = None,
    ) -> None:
        self.db = db
        self.notifier = notifier or ApprovalNotificationDispatcher()

    async def create_approval_request(
        self,
        *,
        tenant_id: UUID,
        action: Action,
        required_approvals: int = 1,
        approver_roles: list[str] | tuple[str, ...] | None = None,
        expires_in_seconds: int = 3600,
        reason: str = "Policy required human approval",
    ) -> ApprovalRequest:
        """Create a pending HITL approval request bound to a proposed action."""
        now = datetime.now(UTC)
        roles = list(approver_roles) if approver_roles else list(_DEFAULT_APPROVER_ROLES)
        req = ApprovalRequest(
            id=uuid4(),
            tenant_id=tenant_id,
            action_id=action.id,
            status="PENDING",
            required_approvals=max(1, required_approvals),
            approver_roles=roles,
            expires_at=now + timedelta(seconds=max(60, expires_in_seconds)),
            created_at=now,
        )
        self.db.add(req)
        self.db.add(
            PendingEvent(
                id=uuid4(),
                tenant_id=tenant_id,
                action_id=action.id,
                event_type="APPROVAL_REQUESTED",
                payload_hash=action.payload_hash,
                platform_signature=f"sha256:{action.request_fingerprint}",
                created_at=now,
            )
        )
        await self.db.flush()

        await self.notifier.dispatch(
            ApprovalNotification(
                approval_request_id=req.id,
                action_id=action.id,
                tenant_id=tenant_id,
                action_type=action.action_type,
                target_system=action.target_system,
                risk_score=float(action.risk_score),
                approver_roles=tuple(roles),
                reason=reason,
            )
        )
        return req

    async def get_approval_request(
        self,
        *,
        tenant_id: UUID,
        approval_id: UUID,
    ) -> tuple[ApprovalRequest, list[ApprovalVote]]:
        """Retrieve an approval request and all recorded votes for the tenant."""
        stmt = select(ApprovalRequest).where(
            ApprovalRequest.tenant_id == tenant_id,
            ApprovalRequest.id == approval_id,
        )
        req = (await self.db.execute(stmt)).scalar_one_or_none()
        if req is None:
            raise ApprovalNotFoundError(str(approval_id))

        votes_stmt = (
            select(ApprovalVote)
            .where(ApprovalVote.approval_request_id == req.id)
            .order_by(ApprovalVote.created_at.asc())
        )
        votes = list((await self.db.execute(votes_stmt)).scalars().all())
        return req, votes

    async def list_approval_requests(
        self,
        *,
        tenant_id: UUID,
        status: str | None = None,
        action_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[tuple[ApprovalRequest, list[ApprovalVote]]]:
        """List approval requests with their votes scoped to the tenant."""
        stmt = select(ApprovalRequest).where(ApprovalRequest.tenant_id == tenant_id)
        if status:
            stmt = stmt.where(ApprovalRequest.status == status)
        if action_id:
            stmt = stmt.where(ApprovalRequest.action_id == action_id)
        stmt = stmt.order_by(ApprovalRequest.created_at.desc()).limit(limit).offset(offset)

        requests = list((await self.db.execute(stmt)).scalars().all())
        if not requests:
            return []

        req_ids = [r.id for r in requests]
        votes_stmt = (
            select(ApprovalVote)
            .where(ApprovalVote.approval_request_id.in_(req_ids))
            .order_by(ApprovalVote.created_at.asc())
        )
        all_votes = list((await self.db.execute(votes_stmt)).scalars().all())
        by_req: dict[UUID, list[ApprovalVote]] = {r.id: [] for r in requests}
        for vote in all_votes:
            by_req.setdefault(vote.approval_request_id, []).append(vote)
        return [(r, by_req.get(r.id, [])) for r in requests]

    async def expire_overdue_requests(self, *, tenant_id: UUID) -> int:
        """Mark expired PENDING approval requests and their PROPOSED actions EXPIRED."""
        now = datetime.now(UTC)
        stmt = (
            select(ApprovalRequest)
            .where(
                ApprovalRequest.tenant_id == tenant_id,
                ApprovalRequest.status == "PENDING",
                ApprovalRequest.expires_at <= now,
            )
            .with_for_update()
        )
        overdue = list((await self.db.execute(stmt)).scalars().all())
        expired_count = 0
        for req in overdue:
            req.status = "EXPIRED"
            req.resolved_at = now
            action = (
                await self.db.execute(
                    select(Action)
                    .where(Action.tenant_id == tenant_id, Action.id == req.action_id)
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if action and action.status == ActionStatus.PROPOSED.value:
                action.status = ActionStatus.EXPIRED.value
                action.updated_at = now
                action.error_summary = "Approval request TTL expired before decision"
                self.db.add(
                    PendingEvent(
                        id=uuid4(),
                        tenant_id=tenant_id,
                        action_id=action.id,
                        event_type="APPROVAL_EXPIRED",
                        payload_hash=action.payload_hash,
                        platform_signature=f"sha256:{action.request_fingerprint}",
                        created_at=now,
                    )
                )
            outbox = (
                await self.db.execute(
                    select(DispatchOutbox)
                    .where(
                        DispatchOutbox.tenant_id == tenant_id,
                        DispatchOutbox.action_id == req.action_id,
                    )
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if outbox and outbox.status in ("AWAITING_AUTH", "PENDING"):
                outbox.status = OutboxStatus.FAILED.value
                outbox.error_summary = "Approval request expired"
                outbox.updated_at = now
            expired_count += 1
        if expired_count:
            await self.db.flush()
        return expired_count

    async def cast_decision(
        self,
        *,
        tenant_id: UUID,
        approval_id: UUID,
        principal: AuthenticatedPrincipal,
        decision: str,
        rationale: str | None = None,
        signature: str | None = None,
    ) -> tuple[ApprovalRequest, list[ApprovalVote], Action | None]:
        """Record an authenticated human approver's vote and resolve quorum atomically."""
        if principal.principal_type != "user":
            raise AuthorizationError(
                "AI agents are prohibited from casting HITL approval decisions."
            )

        try:
            user_uuid = UUID(principal.principal_id)
        except ValueError as err:
            raise AuthorizationError(
                f"Authenticated approver must have a valid user UUID principal: {principal.principal_id}"
            ) from err

        now = datetime.now(UTC)
        req_stmt = (
            select(ApprovalRequest)
            .where(
                ApprovalRequest.tenant_id == tenant_id,
                ApprovalRequest.id == approval_id,
            )
            .with_for_update()
        )
        req = (await self.db.execute(req_stmt)).scalar_one_or_none()
        if req is None:
            raise ApprovalNotFoundError(str(approval_id))

        action = (
            await self.db.execute(
                select(Action)
                .where(Action.tenant_id == tenant_id, Action.id == req.action_id)
                .with_for_update()
            )
        ).scalar_one_or_none()

        if req.status != "PENDING":
            raise InvalidStateTransitionError(
                current_status=req.status,
                target_status=decision,
                action_id=str(req.action_id),
                detail=f"Approval request '{approval_id}' is already resolved in state '{req.status}'.",
            )

        if req.expires_at <= now:
            req.status = "EXPIRED"
            req.resolved_at = now
            if action and action.status == ActionStatus.PROPOSED.value:
                action.status = ActionStatus.EXPIRED.value
                action.updated_at = now
                action.error_summary = "Approval request TTL expired before vote"
            await self.db.flush()
            raise InvalidStateTransitionError(
                current_status="EXPIRED",
                target_status=decision,
                action_id=str(req.action_id),
                detail=f"Approval request '{approval_id}' expired at {req.expires_at.isoformat()}.",
            )

        caller_role = principal.get_role_for_tenant(tenant_id)
        allowed_roles = set(req.approver_roles or []) | {"admin", "org_admin"}
        if caller_role not in allowed_roles:
            raise AuthorizationError(
                f"Role '{caller_role}' is not permitted to vote on approval '{approval_id}' "
                f"(allowed: {sorted(allowed_roles)})."
            )

        existing_votes = list(
            (
                await self.db.execute(
                    select(ApprovalVote).where(ApprovalVote.approval_request_id == req.id)
                )
            )
            .scalars()
            .all()
        )
        if any(v.user_id == user_uuid for v in existing_votes):
            raise InvalidStateTransitionError(
                current_status="VOTED",
                target_status=decision,
                action_id=str(req.action_id),
                detail=f"User '{user_uuid}' has already voted on approval '{approval_id}'.",
            )

        vote_sig = signature or _compute_fallback_vote_signature(
            approval_request_id=req.id,
            user_id=user_uuid,
            decision=decision,
            timestamp_iso=now.isoformat(),
        )
        vote = ApprovalVote(
            id=uuid4(),
            approval_request_id=req.id,
            user_id=user_uuid,
            decision=decision,
            rationale=rationale,
            signature=vote_sig,
            created_at=now,
        )
        self.db.add(vote)
        await self.db.flush()
        APPROVAL_DECISIONS_TOTAL.labels(decision=decision).inc()
        with get_tracer("proofrail.approval").start_as_current_span("approval.vote") as app_span:
            app_span.set_attribute("proofrail.approval_id", str(req.id))
            app_span.set_attribute("proofrail.decision", decision)

        all_votes = [*existing_votes, vote]
        outbox = (
            await self.db.execute(
                select(DispatchOutbox)
                .where(
                    DispatchOutbox.tenant_id == tenant_id,
                    DispatchOutbox.action_id == req.action_id,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()

        if decision == "REJECT":
            req.status = "REJECTED"
            req.resolved_at = now
            if action and action.status in (
                ActionStatus.PROPOSED.value,
                ActionStatus.AUTHORIZED.value,
                ActionStatus.QUEUED.value,
            ):
                action.status = ActionStatus.CANCELLED.value
                action.version += 1
                action.completed_at = now
                action.updated_at = now
                action.error_summary = (
                    f"Rejected by {principal.principal_id}: {rationale or 'No rationale'}"
                )
            if outbox and outbox.status in ("AWAITING_AUTH", "PENDING"):
                outbox.status = OutboxStatus.FAILED.value
                outbox.error_summary = "Rejected in HITL approval"
                outbox.updated_at = now
            self.db.add(
                PendingEvent(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    action_id=req.action_id,
                    event_type="APPROVAL_REJECTED",
                    payload_hash=action.payload_hash if action else "0" * 64,
                    platform_signature=vote_sig[:128],
                    created_at=now,
                )
            )
            await self.db.flush()
            return req, all_votes, action

        approve_count = sum(1 for v in all_votes if v.decision == "APPROVE")
        if approve_count >= req.required_approvals:
            if action is None:
                raise ProofrailError(
                    message=f"Target action '{req.action_id}' missing",
                    code="ACTION_NOT_FOUND",
                    status_code=404,
                )
            if action.status != ActionStatus.PROPOSED.value:
                raise InvalidStateTransitionError(
                    current_status=action.status,
                    target_status=ActionStatus.AUTHORIZED.value,
                    action_id=str(action.id),
                )

            ref_res = await self.db.execute(
                text(
                    "SELECT execution.record_hitl_approval_authorization("
                    ":tenant_id, :action_id, :approval_id, :user_id"
                    ")"
                ),
                {
                    "tenant_id": tenant_id,
                    "action_id": action.id,
                    "approval_id": req.id,
                    "user_id": user_uuid,
                },
            )
            auth_ref = str(ref_res.scalar_one())

            action.authorization_ref = auth_ref
            action.status = ActionStatus.AUTHORIZED.value
            action.version += 1
            action.updated_at = now
            await self.db.flush()

            action.status = ActionStatus.QUEUED.value
            action.version += 1
            action.updated_at = now
            if outbox:
                outbox.status = OutboxStatus.PENDING.value
                outbox.updated_at = now

            req.status = "APPROVED"
            req.resolved_at = now
            self.db.add(
                PendingEvent(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    action_id=action.id,
                    event_type="APPROVAL_GRANTED",
                    payload_hash=action.payload_hash,
                    platform_signature=f"hitl:{req.id}",
                    created_at=now,
                )
            )
            await self.db.flush()

        return req, all_votes, action


async def auto_authorize_action_from_policy(
    db: AsyncSession,
    *,
    action: Action,
    actor_id: UUID | None,
) -> Action:
    """Authoritatively transition an AUTO_ALLOW action from PROPOSED -> AUTHORIZED -> QUEUED."""
    cfg = get_settings()
    now = datetime.now(UTC)
    exp_epoch = int(now.timestamp()) + 30
    nonce = f"pauto-{secrets.token_hex(16)}"
    effective_caller = actor_id or UUID("00000000-0000-0000-0000-000000000000")

    expected_digest = compute_operation_digest(
        "policy_auto",
        {
            "action_id": action.id,
            "action_type": action.action_type,
            "request_fingerprint": action.request_fingerprint,
            "target_system": action.target_system,
            "tenant_id": action.tenant_id,
        },
    )
    payload_str = (
        f"policy-auto-v1:{cfg.internal_auth_key_id}:{str(action.tenant_id).lower()}:"
        f"{str(action.id).lower()}:{str(effective_caller).lower()}:{exp_epoch}:{nonce}:{expected_digest}"
    )
    sig = hmac.new(
        cfg.internal_auth_secret.encode("utf-8"),
        payload_str.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    ref_res = await db.execute(
        text(
            "SELECT execution.record_policy_auto_authorization("
            ":tenant_id, :action_id, :actor_id, :key_id, :exp, :nonce, :sig"
            ")"
        ),
        {
            "tenant_id": action.tenant_id,
            "action_id": action.id,
            "actor_id": effective_caller,
            "key_id": cfg.internal_auth_key_id,
            "exp": exp_epoch,
            "nonce": nonce,
            "sig": sig,
        },
    )
    auth_ref = str(ref_res.scalar_one())

    action.authorization_ref = auth_ref
    action.status = ActionStatus.AUTHORIZED.value
    action.version += 1
    action.updated_at = now
    await db.flush()

    action.status = ActionStatus.QUEUED.value
    action.version += 1
    action.updated_at = now

    outbox = (
        await db.execute(
            select(DispatchOutbox)
            .where(
                DispatchOutbox.tenant_id == action.tenant_id,
                DispatchOutbox.action_id == action.id,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if outbox:
        outbox.status = OutboxStatus.PENDING.value
        outbox.updated_at = now

    db.add(
        PendingEvent(
            id=uuid4(),
            tenant_id=action.tenant_id,
            action_id=action.id,
            event_type="ACTION_AUTO_AUTHORIZED",
            payload_hash=action.payload_hash,
            platform_signature=f"policy-auto:{cfg.internal_auth_key_id}",
            created_at=now,
        )
    )
    await db.flush()
    return action


def serialize_approval(
    req: ApprovalRequest,
    votes: list[ApprovalVote],
) -> ApprovalRequestResponse:
    """Convert ORM approval request and votes into Pydantic v2 response model."""
    return ApprovalRequestResponse(
        id=req.id,
        tenant_id=req.tenant_id,
        action_id=req.action_id,
        status=req.status,
        required_approvals=req.required_approvals,
        approver_roles=list(req.approver_roles or []),
        expires_at=req.expires_at,
        created_at=req.created_at,
        resolved_at=req.resolved_at,
        votes=[ApprovalVoteResponse.model_validate(v) for v in votes],
    )
