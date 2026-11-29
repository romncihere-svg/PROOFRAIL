"""Independent Out-of-Band Verification Service (VERIFICATION_AND_RECOVERY.md / M2).

Strict Architectural Invariants:
- Verification MISMATCH (VERIFICATION_FAILED) initiates 3-Tier Compensation.
- Verification TIMEOUT (VERIFICATION_TIMED_OUT) transitions strictly to quarantined
  UNKNOWN + recovery.quarantined_entities and NEVER initiates automatic compensation.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

import httpx
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.core.errors import ActionNotFoundError
from proofrail.core.logging import get_logger
from proofrail.infrastructure.database.models.evidence import PendingEvent
from proofrail.infrastructure.database.models.execution import Action, ActionAttempt
from proofrail.infrastructure.database.models.recovery import QuarantinedEntity
from proofrail.infrastructure.database.models.verification import VerificationProbe
from proofrail.observability import (
    QUARANTINE_EVENTS_TOTAL,
    VERIFICATION_RESULTS_TOTAL,
    get_tracer,
)
from proofrail.verification.probes import (
    ProbeConfig,
    ProbeExecutionResult,
    ProbeStatus,
    TargetStateProber,
    VerificationMode,
)

logger = get_logger(__name__)


@dataclass(frozen=True)
class VerificationOutcome:
    """High-level outcome of Phase 2 independent ground-truth verification."""

    action_id: UUID
    action_status: str
    verification_status: (
        str  # VERIFIED_SUCCESS, ATTESTED_UNVERIFIED, VERIFICATION_FAILED, VERIFICATION_TIMED_OUT
    )
    phantom_success_detected: bool
    quarantined: bool
    probe_count: int
    failure_reason: str | None = None


class VerificationService:
    """Coordinates out-of-band probing, DB probe persistence, and mismatch/timeout transitions."""

    def __init__(self, db: AsyncSession, http_client: httpx.AsyncClient | None = None) -> None:
        self.db = db
        self.prober = TargetStateProber(http_client=http_client)

    async def verify_action(
        self,
        *,
        tenant_id: UUID,
        action_id: UUID,
        config: ProbeConfig | None = None,
        fencing_token: int | None = None,
    ) -> VerificationOutcome:
        """Execute out-of-band probes for an action and commit authoritative outcome state."""
        action_stmt = (
            select(Action)
            .where(Action.tenant_id == tenant_id, Action.id == action_id)
            .with_for_update()
        )
        action = (await self.db.execute(action_stmt)).scalar_one_or_none()
        if action is None:
            raise ActionNotFoundError(str(action_id))

        if config is None:
            expected_meta = action.expected_outcome or {}
            probe_url = (
                str(expected_meta["probe_url"])
                if isinstance(expected_meta.get("probe_url"), str)
                else None
            )
            mode_val = (
                VerificationMode(str(expected_meta["verification_mode"]))
                if isinstance(expected_meta.get("verification_mode"), str)
                else (
                    VerificationMode.DIRECT_QUERY
                    if probe_url
                    else VerificationMode.UNVERIFIABLE_ATTESTATION
                )
            )
            config = ProbeConfig(mode=mode_val, probe_url=probe_url)

        if fencing_token is not None and action.last_fencing_token != fencing_token:
            raise ValueError(
                f"Fencing token mismatch during verification: expected {fencing_token}, "
                f"active {action.last_fencing_token}."
            )

        # Ensure intermediate transition into AWAITING_VERIFICATION when dispatched
        if action.status == "DISPATCHED":
            action.status = "AWAITING_VERIFICATION"
            await self.db.flush()

        # Check latest HTTP status from attempts to flag HTTP 200 Phantom Successes
        attempts_res = await self.db.execute(
            select(ActionAttempt)
            .where(ActionAttempt.tenant_id == tenant_id, ActionAttempt.action_id == action_id)
            .order_by(ActionAttempt.attempt_number.desc())
        )
        latest_attempt = attempts_res.scalars().first()
        prior_2xx = bool(
            latest_attempt is not None
            and latest_attempt.http_status_code is not None
            and 200 <= latest_attempt.http_status_code < 300
        )

        # Determine next probe_number
        max_probe_res = await self.db.execute(
            text(
                "SELECT COALESCE(MAX(probe_number), 0) FROM verification.verification_probes "
                "WHERE action_id = :aid"
            ),
            {"aid": action_id},
        )
        base_probe_num = int(max_probe_res.scalar() or 0)

        probe_res: ProbeExecutionResult = await self.prober.execute_probe(
            expected_outcome=action.expected_outcome or {},
            config=config,
        )

        now = datetime.now(UTC)
        for attempt in probe_res.attempts:
            self.db.add(
                VerificationProbe(
                    id=uuid4(),
                    action_id=action_id,
                    probe_number=base_probe_num + attempt.probe_number,
                    verification_mode=probe_res.mode.value,
                    status=attempt.status.value,
                    probe_query={
                        "probe_url": config.probe_url,
                        "method": config.probe_method,
                    },
                    observed_state=attempt.observed_state,
                    assertion_passed=attempt.assertion_passed,
                    failure_reason=attempt.failure_reason,
                    probed_at=now,
                    latency_ms=attempt.latency_ms,
                )
            )

        if probe_res.final_status == ProbeStatus.MATCHED:
            VERIFICATION_RESULTS_TOTAL.labels(
                verification_status="VERIFIED_SUCCESS"
                if not probe_res.attested_unverified
                else "ATTESTED_UNVERIFIED",
                phantom="false",
            ).inc()
            with get_tracer("proofrail.verification").start_as_current_span("verification.matched"):
                pass
            action.status = "SUCCEEDED"
            action.completed_at = now
            action.version += 1
            verif_tag = (
                "ATTESTED_UNVERIFIED" if probe_res.attested_unverified else "VERIFIED_SUCCESS"
            )
            meta = dict(action.failure_metadata or {})
            meta["verification_status"] = verif_tag
            meta["observed_state"] = probe_res.observed_state
            if probe_res.attested_unverified:
                meta["caveat"] = "UNVERIFIABLE_ATTESTATION"
            action.failure_metadata = meta

            self.db.add(
                PendingEvent(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    action_id=action_id,
                    event_type=verif_tag,
                    payload_hash=action.payload_hash,
                    platform_signature=f"sha256:{action.request_fingerprint or action.payload_hash}",
                )
            )
            await self.db.flush()
            return VerificationOutcome(
                action_id=action_id,
                action_status=action.status,
                verification_status=verif_tag,
                phantom_success_detected=False,
                quarantined=False,
                probe_count=len(probe_res.attempts),
                failure_reason=probe_res.failure_reason,
            )

        if probe_res.final_status == ProbeStatus.TIMEOUT:
            VERIFICATION_RESULTS_TOTAL.labels(
                verification_status="VERIFICATION_TIMED_OUT",
                phantom="false",
            ).inc()
            QUARANTINE_EVENTS_TOTAL.labels(action="engage").inc()
            # STRICT INVARIANT (DEC-07 / FR-07.3): Timeout MUST NOT trigger auto-compensation!
            # Transitions strictly to quarantined UNKNOWN + QuarantinedEntity(VERIFICATION_TIMED_OUT).
            action.status = "UNKNOWN"
            action.version += 1
            action.error_summary = f"VERIFICATION_TIMED_OUT: {probe_res.failure_reason or 'Inconclusive polling deadline expired'}"
            meta = dict(action.failure_metadata or {})
            meta["verification_status"] = "VERIFICATION_TIMED_OUT"
            meta["quarantined"] = True
            meta["auto_compensation_prohibited"] = True
            action.failure_metadata = meta

            self.db.add(
                QuarantinedEntity(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    action_id=action_id,
                    entity_urn=f"{action.target_system}:{action.action_type}:{action_id}",
                    quarantine_reason="VERIFICATION_TIMED_OUT",
                    status="QUARANTINED",
                )
            )
            self.db.add(
                PendingEvent(
                    id=uuid4(),
                    tenant_id=tenant_id,
                    action_id=action_id,
                    event_type="VERIFICATION_TIMED_OUT_QUARANTINED",
                    payload_hash=action.payload_hash,
                    platform_signature=f"sha256:{action.request_fingerprint or action.payload_hash}",
                )
            )
            await self.db.flush()
            return VerificationOutcome(
                action_id=action_id,
                action_status=action.status,
                verification_status="VERIFICATION_TIMED_OUT",
                phantom_success_detected=False,
                quarantined=True,
                probe_count=len(probe_res.attempts),
                failure_reason=probe_res.failure_reason,
            )

        # Deterministic MISMATCH or ERROR -> VERIFICATION_FAILED
        phantom_detected = prior_2xx and probe_res.final_status == ProbeStatus.MISMATCH
        VERIFICATION_RESULTS_TOTAL.labels(
            verification_status="VERIFICATION_FAILED",
            phantom=str(phantom_detected).lower(),
        ).inc()
        action.status = "FAILED"
        action.completed_at = now
        action.version += 1
        action.error_summary = (
            f"VERIFICATION_FAILED{' (PHANTOM_SUCCESS)' if phantom_detected else ''}: "
            f"{probe_res.failure_reason or 'State mismatch'}"
        )
        meta = dict(action.failure_metadata or {})
        meta["verification_status"] = "VERIFICATION_FAILED"
        meta["phantom_success_detected"] = phantom_detected
        meta["observed_state"] = probe_res.observed_state
        action.failure_metadata = meta

        self.db.add(
            PendingEvent(
                id=uuid4(),
                tenant_id=tenant_id,
                action_id=action_id,
                event_type="PHANTOM_SUCCESS_DETECTED"
                if phantom_detected
                else "VERIFICATION_FAILED",
                payload_hash=action.payload_hash,
                platform_signature=f"sha256:{action.request_fingerprint or action.payload_hash}",
            )
        )
        await self.db.flush()
        return VerificationOutcome(
            action_id=action_id,
            action_status=action.status,
            verification_status="VERIFICATION_FAILED",
            phantom_success_detected=phantom_detected,
            quarantined=False,
            probe_count=len(probe_res.attempts),
            failure_reason=probe_res.failure_reason,
        )
