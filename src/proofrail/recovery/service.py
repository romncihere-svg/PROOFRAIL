"""PROOFRAIL 3-Tier Compensation & Operator Quarantine Resolution Service."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import AuthorizationError, InvalidStateTransitionError, ProofrailError
from proofrail.core.logging import get_logger
from proofrail.egress.capabilities import resolve_and_validate_destination
from proofrail.egress.reconciliation import (
    GateReleaseEvidenceBundle,
    verify_and_release_quarantined_gate,
)
from proofrail.execution.states import ActionStatus, OutboxStatus
from proofrail.infrastructure.database.models.evidence import PendingEvent
from proofrail.infrastructure.database.models.execution import Action, DispatchOutbox
from proofrail.infrastructure.database.models.recovery import QuarantinedEntity, ReconciliationJob
from proofrail.observability import QUARANTINE_EVENTS_TOTAL, get_tracer
from proofrail.recovery.schemas import (
    QuarantinedEntityResponse,
    QuarantineResolveRequest,
    QuarantineResolveResponse,
    ReconciliationJobResponse,
)
from proofrail.recovery.taxonomy import CompensationTier, classify_recovery_tier
from proofrail.verification.probes import ProbeConfig, VerificationMode
from proofrail.verification.service import VerificationService

logger = get_logger(__name__)

_ACTIVE_QUARANTINE_STATES = ("QUARANTINED", "ACTIVE")


class QuarantineNotFoundError(ProofrailError):
    """Raised when a quarantined entity does not exist for the tenant."""

    def __init__(self, quarantine_id: str) -> None:
        super().__init__(
            message=f"Quarantined entity '{quarantine_id}' not found",
            code="QUARANTINE_NOT_FOUND",
            status_code=404,
            detail=f"No quarantined entity '{quarantine_id}' exists for active tenant.",
        )


class RecoveryService:
    """Implements Tier 1/2/3 recovery workflows and fail-closed operator quarantine exits."""

    def __init__(
        self,
        db: AsyncSession,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.db = db
        self.http_client = http_client

    async def list_quarantined(
        self,
        *,
        tenant_id: UUID,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[QuarantinedEntity]:
        stmt = select(QuarantinedEntity).where(QuarantinedEntity.tenant_id == tenant_id)
        if status:
            stmt = stmt.where(QuarantinedEntity.status == status)
        stmt = stmt.order_by(QuarantinedEntity.quarantined_at.desc()).limit(limit).offset(offset)
        return list((await self.db.execute(stmt)).scalars().all())

    async def get_quarantined(
        self,
        *,
        tenant_id: UUID,
        quarantine_id: UUID,
    ) -> QuarantinedEntity:
        stmt = select(QuarantinedEntity).where(
            QuarantinedEntity.tenant_id == tenant_id,
            QuarantinedEntity.id == quarantine_id,
        )
        entity = (await self.db.execute(stmt)).scalar_one_or_none()
        if entity is None:
            raise QuarantineNotFoundError(str(quarantine_id))
        return entity

    async def list_reconciliation_jobs(
        self,
        *,
        tenant_id: UUID,
        action_id: UUID | None = None,
        limit: int = 50,
    ) -> list[ReconciliationJob]:
        stmt = (
            select(ReconciliationJob)
            .join(Action, Action.id == ReconciliationJob.action_id)
            .where(Action.tenant_id == tenant_id)
        )
        if action_id:
            stmt = stmt.where(ReconciliationJob.action_id == action_id)
        stmt = stmt.order_by(ReconciliationJob.started_at.desc()).limit(limit)
        return list((await self.db.execute(stmt)).scalars().all())

    async def quarantine_action(
        self,
        *,
        tenant_id: UUID,
        action_id: UUID,
        reason: str,
        entity_urn: str | None = None,
        trigger_reason: str = "AMBIGUOUS_OUTCOME",
    ) -> tuple[QuarantinedEntity, ReconciliationJob]:
        """Tier-3 fail-closed quarantine with zero automatic compensation."""
        now = datetime.now(UTC)
        action = (
            await self.db.execute(
                select(Action)
                .where(Action.tenant_id == tenant_id, Action.id == action_id)
                .with_for_update()
            )
        ).scalar_one_or_none()
        if action is None:
            raise ProofrailError(
                message=f"Action '{action_id}' not found",
                code="ACTION_NOT_FOUND",
                status_code=404,
            )

        existing = (
            await self.db.execute(
                select(QuarantinedEntity).where(
                    QuarantinedEntity.tenant_id == tenant_id,
                    QuarantinedEntity.action_id == action_id,
                    QuarantinedEntity.status.in_(_ACTIVE_QUARANTINE_STATES),
                )
            )
        ).scalar_one_or_none()
        urn = entity_urn or f"urn:proofrail:action:{action_id}:{action.target_system}"
        if existing is None:
            existing = QuarantinedEntity(
                id=uuid4(),
                tenant_id=tenant_id,
                action_id=action_id,
                entity_urn=urn,
                quarantine_reason=reason,
                status="QUARANTINED",
                quarantined_at=now,
            )
            self.db.add(existing)

        job = ReconciliationJob(
            id=uuid4(),
            action_id=action_id,
            trigger_reason=trigger_reason,
            compensation_classification=CompensationTier.QUARANTINE_AND_ISOLATE.value,
            status="AWAITING_OPERATOR",
            compensation_strategy="FREEZE_AND_QUARANTINE",
            compensation_payload={"entity_urn": urn, "reason": reason},
            execution_result={"auto_compensated": False},
            started_at=now,
        )
        self.db.add(job)

        outbox = (
            await self.db.execute(
                select(DispatchOutbox)
                .where(DispatchOutbox.tenant_id == tenant_id, DispatchOutbox.action_id == action_id)
                .with_for_update()
            )
        ).scalar_one_or_none()
        if outbox and outbox.status not in (
            OutboxStatus.PROCESSED.value,
            OutboxStatus.FAILED.value,
        ):
            outbox.status = OutboxStatus.AMBIGUOUS.value
            outbox.updated_at = now

        self.db.add(
            PendingEvent(
                id=uuid4(),
                tenant_id=tenant_id,
                action_id=action_id,
                event_type="QUARANTINE_ENGAGED",
                payload_hash=action.payload_hash,
                platform_signature=f"quarantine:{reason}",
                created_at=now,
            )
        )
        await self.db.flush()
        QUARANTINE_EVENTS_TOTAL.labels(action="engage").inc()
        with get_tracer("proofrail.recovery").start_as_current_span("quarantine.engage") as qspan:
            qspan.set_attribute("proofrail.action_id", str(action_id))
            qspan.set_attribute("proofrail.quarantine.reason", reason)
        return existing, job

    async def execute_automated_tier(
        self,
        *,
        tenant_id: UUID,
        action_id: UUID,
        trigger_reason: str,
        reversible: bool = False,
        compensator_endpoint: str | None = None,
        compensation_payload: dict[str, Any] | None = None,
        transmission_started: bool = True,
    ) -> ReconciliationJob:
        """Evaluate 3-tier classification and run ONLY permitted Tier-1/Tier-2 automation."""
        classification = classify_recovery_tier(
            trigger_reason=trigger_reason,
            reversible=reversible,
            has_compensator=bool(compensator_endpoint),
            transmission_started=transmission_started,
        )
        now = datetime.now(UTC)
        action = (
            await self.db.execute(
                select(Action)
                .where(Action.tenant_id == tenant_id, Action.id == action_id)
                .with_for_update()
            )
        ).scalar_one()

        if not classification.auto_compensate_allowed or classification.quarantine_required:
            _entity, job = await self.quarantine_action(
                tenant_id=tenant_id,
                action_id=action_id,
                reason=trigger_reason,
                trigger_reason=trigger_reason,
            )
            return job

        if classification.tier == CompensationTier.SAFE_CLEANUP:
            if action.status in (
                ActionStatus.DISPATCHING.value,
                ActionStatus.QUEUED.value,
                ActionStatus.AUTHORIZED.value,
            ):
                action.worker_id = None
                action.worker_instance_id = None
                action.lease_expires_at = None
                action.status = ActionStatus.FAILED.value
                action.completed_at = now
                action.updated_at = now
                action.error_summary = f"Tier-1 safe cleanup: {trigger_reason}"
            outbox = (
                await self.db.execute(
                    select(DispatchOutbox)
                    .where(
                        DispatchOutbox.tenant_id == tenant_id,
                        DispatchOutbox.action_id == action_id,
                    )
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if outbox:
                outbox.status = OutboxStatus.FAILED.value
                outbox.updated_at = now
            job = ReconciliationJob(
                id=uuid4(),
                action_id=action_id,
                trigger_reason=trigger_reason,
                compensation_classification=classification.tier.value,
                status="COMPLETED",
                compensation_strategy=classification.strategy,
                compensation_payload=compensation_payload or {},
                execution_result={"cleanup": "pre_tx_resources_released"},
                started_at=now,
                completed_at=datetime.now(UTC),
            )
            self.db.add(job)
            await self.db.flush()
            return job

        assert compensator_endpoint is not None
        exec_res: dict[str, Any]
        try:
            resolve_and_validate_destination(compensator_endpoint)
            if self.http_client is not None:
                resp = await self.http_client.post(
                    compensator_endpoint,
                    json={
                        "action_id": str(action_id),
                        "tenant_id": str(tenant_id),
                        "operation_id": str(action.operation_id),
                        "compensation_payload": compensation_payload or {},
                    },
                )
                resp.raise_for_status()
                exec_res = {"http_status": resp.status_code, "compensated": True}
                job_status = "COMPLETED"
            else:
                exec_res = {"compensated": True, "mode": "recorded_without_http_client"}
                job_status = "COMPLETED"
        except (ProofrailError, ValueError, httpx.HTTPError) as exc:
            exec_res = {"compensated": False, "error": str(exc)}
            job_status = "FAILED"

        job = ReconciliationJob(
            id=uuid4(),
            action_id=action_id,
            trigger_reason=trigger_reason,
            compensation_classification=CompensationTier.GATED_COMPENSATION.value,
            status=job_status,
            compensation_strategy=classification.strategy,
            compensation_payload=compensation_payload or {},
            execution_result=exec_res,
            started_at=now,
            completed_at=datetime.now(UTC),
        )
        self.db.add(job)
        await self.db.flush()
        return job

    async def resolve_quarantine(
        self,
        *,
        tenant_id: UUID,
        quarantine_id: UUID,
        principal: AuthenticatedPrincipal,
        request: QuarantineResolveRequest,
    ) -> QuarantineResolveResponse:
        """Execute an explicit human-only operator exit from Tier-3 quarantine."""
        if principal.principal_type != "user":
            raise AuthorizationError("Only human operators can resolve quarantined entities.")

        try:
            resolver_uuid = UUID(principal.principal_id)
        except ValueError as err:
            raise AuthorizationError(
                f"Invalid operator principal UUID '{principal.principal_id}'"
            ) from err

        now = datetime.now(UTC)
        entity = (
            await self.db.execute(
                select(QuarantinedEntity)
                .where(
                    QuarantinedEntity.tenant_id == tenant_id,
                    QuarantinedEntity.id == quarantine_id,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if entity is None:
            raise QuarantineNotFoundError(str(quarantine_id))

        if entity.status not in _ACTIVE_QUARANTINE_STATES:
            raise InvalidStateTransitionError(
                current_status=entity.status,
                target_status="RESOLVED",
                action_id=str(entity.action_id),
                detail=f"Quarantined entity '{quarantine_id}' is already in state '{entity.status}'.",
            )

        action = (
            await self.db.execute(
                select(Action)
                .where(Action.tenant_id == tenant_id, Action.id == entity.action_id)
                .with_for_update()
            )
        ).scalar_one()
        outbox = (
            await self.db.execute(
                select(DispatchOutbox)
                .where(
                    DispatchOutbox.tenant_id == tenant_id,
                    DispatchOutbox.action_id == entity.action_id,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()

        job: ReconciliationJob | None = None
        verdict_str: str | None = None

        if request.resolution_action == "OPERATOR_REVERIFY":
            verifier = VerificationService(self.db, http_client=self.http_client)
            probe_url = (
                str(request.verification_probe_override.get("probe_url"))
                if request.verification_probe_override
                and request.verification_probe_override.get("probe_url")
                else None
            )
            mode = (
                VerificationMode(str(request.verification_probe_override["mode"]))
                if request.verification_probe_override
                and request.verification_probe_override.get("mode")
                else (
                    VerificationMode.DIRECT_QUERY
                    if probe_url
                    else VerificationMode.UNVERIFIABLE_ATTESTATION
                )
            )
            outcome = await verifier.verify_action(
                tenant_id=tenant_id,
                action_id=action.id,
                config=ProbeConfig(mode=mode, probe_url=probe_url),
            )
            verdict_str = outcome.verification_status
            if outcome.verification_status in ("VERIFIED_SUCCESS", "ATTESTED_UNVERIFIED"):
                entity.status = "RESOLVED"
                entity.resolved_by = resolver_uuid
                entity.resolution_action = request.resolution_action
                entity.resolution_audit_note = request.audit_note
                entity.resolved_at = now
                if outbox:
                    outbox.status = OutboxStatus.PROCESSED.value
                    outbox.updated_at = now
            elif outcome.verification_status == "VERIFICATION_FAILED":
                entity.status = "RESOLVED"
                entity.resolved_by = resolver_uuid
                entity.resolution_action = request.resolution_action
                entity.resolution_audit_note = f"{request.audit_note} (probe mismatch -> FAILED)"
                entity.resolved_at = now
                if outbox:
                    outbox.status = OutboxStatus.FAILED.value
                    outbox.updated_at = now

            job = ReconciliationJob(
                id=uuid4(),
                action_id=action.id,
                trigger_reason="OPERATOR_REVERIFY",
                compensation_classification=CompensationTier.SAFE_CLEANUP.value,
                status="COMPLETED" if not outcome.quarantined else "FAILED",
                compensation_strategy="OUT_OF_BAND_REVERIFICATION",
                compensation_payload=request.verification_probe_override or {},
                execution_result={
                    "verification_status": outcome.verification_status,
                    "detail": outcome.failure_reason,
                },
                started_at=now,
                completed_at=datetime.now(UTC),
            )
            self.db.add(job)

        elif request.resolution_action == "OPERATOR_COMPENSATE":
            if not request.compensator_endpoint:
                raise ProofrailError(
                    message="compensator_endpoint is required for OPERATOR_COMPENSATE",
                    code="COMPENSATOR_REQUIRED",
                    status_code=422,
                )
            resolve_and_validate_destination(request.compensator_endpoint)
            exec_res_op: dict[str, Any] = {"compensated": True, "mode": "operator_authorized"}
            if self.http_client is not None:
                resp = await self.http_client.post(
                    request.compensator_endpoint,
                    json={
                        "action_id": str(action.id),
                        "tenant_id": str(tenant_id),
                        "operation_id": str(action.operation_id),
                        "compensation_payload": request.compensation_payload,
                    },
                )
                resp.raise_for_status()
                exec_res_op["http_status"] = resp.status_code

            if action.status in (
                ActionStatus.UNKNOWN.value,
                ActionStatus.AWAITING_VERIFICATION.value,
                ActionStatus.DISPATCHED.value,
            ):
                action.status = ActionStatus.FAILED.value
                action.completed_at = now
                action.updated_at = now
                action.version += 1
                action.error_summary = (
                    f"Compensated by operator {resolver_uuid}: {request.audit_note}"
                )
            if outbox:
                outbox.status = OutboxStatus.FAILED.value
                outbox.updated_at = now

            entity.status = "RESOLVED"
            entity.resolved_by = resolver_uuid
            entity.resolution_action = request.resolution_action
            entity.resolution_audit_note = request.audit_note
            entity.resolved_at = now

            job = ReconciliationJob(
                id=uuid4(),
                action_id=action.id,
                trigger_reason="OPERATOR_COMPENSATE",
                compensation_classification=CompensationTier.GATED_COMPENSATION.value,
                status="COMPLETED",
                compensation_strategy="OPERATOR_INVOKE_COMPENSATOR",
                compensation_payload=request.compensation_payload,
                execution_result=exec_res_op,
                started_at=now,
                completed_at=datetime.now(UTC),
            )
            self.db.add(job)

        elif request.resolution_action == "OPERATOR_RECONCILE_MANUAL":
            target_outcome = request.resolved_outcome or ActionStatus.FAILED.value
            if action.status == ActionStatus.UNKNOWN.value:
                action.status = target_outcome
                action.completed_at = now
                action.updated_at = now
                action.version += 1
                action.error_summary = (
                    None
                    if target_outcome == ActionStatus.SUCCEEDED.value
                    else f"Manually reconciled FAILED by operator {resolver_uuid}: {request.audit_note}"
                )
            elif action.status not in (ActionStatus.SUCCEEDED.value, ActionStatus.FAILED.value):
                raise InvalidStateTransitionError(
                    current_status=action.status,
                    target_status=target_outcome,
                    action_id=str(action.id),
                )

            if outbox:
                outbox.status = (
                    OutboxStatus.PROCESSED.value
                    if target_outcome == ActionStatus.SUCCEEDED.value
                    else OutboxStatus.FAILED.value
                )
                outbox.updated_at = now

            entity.status = "RESOLVED"
            entity.resolved_by = resolver_uuid
            entity.resolution_action = request.resolution_action
            entity.resolution_audit_note = request.audit_note
            entity.resolved_at = now

            job = ReconciliationJob(
                id=uuid4(),
                action_id=action.id,
                trigger_reason="OPERATOR_RECONCILE_MANUAL",
                compensation_classification=CompensationTier.QUARANTINE_AND_ISOLATE.value,
                status="COMPLETED",
                compensation_strategy="MANUAL_OPERATOR_ATTESTATION",
                compensation_payload={"resolved_outcome": target_outcome},
                execution_result={"resolved_by": str(resolver_uuid), "outcome": target_outcome},
                started_at=now,
                completed_at=datetime.now(UTC),
            )
            self.db.add(job)

        elif request.resolution_action == "RELEASE_AND_REQUEUE":
            if not request.evidence_bundle:
                raise ProofrailError(
                    message="evidence_bundle (4-part verification bundle) is required for RELEASE_AND_REQUEUE",
                    code="EVIDENCE_BUNDLE_REQUIRED",
                    status_code=422,
                )
            bundle = GateReleaseEvidenceBundle.model_validate(request.evidence_bundle)
            await verify_and_release_quarantined_gate(
                self.db,
                action_id=action.id,
                tenant_id=tenant_id,
                bundle=bundle,
            )
            entity.status = "RESOLVED"
            entity.resolved_by = resolver_uuid
            entity.resolution_action = request.resolution_action
            entity.resolution_audit_note = request.audit_note
            entity.resolved_at = now

        self.db.add(
            PendingEvent(
                id=uuid4(),
                tenant_id=tenant_id,
                action_id=action.id,
                event_type=f"QUARANTINE_EXIT_{request.resolution_action}",
                payload_hash=action.payload_hash,
                platform_signature=f"operator:{resolver_uuid}",
                created_at=now,
            )
        )
        await self.db.flush()
        await self.db.refresh(action)
        QUARANTINE_EVENTS_TOTAL.labels(action="resolve").inc()
        with get_tracer("proofrail.recovery").start_as_current_span("quarantine.resolve") as qspan:
            qspan.set_attribute("proofrail.action_id", str(action.id))
            qspan.set_attribute("proofrail.resolution", request.resolution_action)
        return QuarantineResolveResponse(
            quarantine=QuarantinedEntityResponse.model_validate(entity),
            action_status=action.status,
            reconciliation_job=ReconciliationJobResponse.model_validate(job) if job else None,
            verification_verdict=verdict_str,
        )
