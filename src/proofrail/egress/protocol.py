"""PROOFRAIL Controlled Egress Proxy Transmission Protocol (DEC-17 / P0-04 / P0-06).

Enforces the 5-step outbound dispatch transmission sequence:
1. TX_AUTHORIZE_GATE: Lock gate, verify authorization evidence, digest, lease ownership, environment,
   active fence row, and insert journal entry (AUTHORIZED).
2. CONNECTING: Caller establishes and retains real TCP/TLS socket connection without sending mutation bytes.
3. Revalidation: Lock gate & exact journal, verify proxy_id, journal_id, action_id, tenant_id, fencing_token,
   transition to CONNECTING.
4. TX_START_TRANSMISSION: Durable WAL commit of Event 1 strictly before wire bytes hit the socket.
5. Socket write: Proxy alone writes mutation request bytes through the retained connection.
6. TX_RELEASE_GATE: Authoritatively classify target outcome (DISPATCHED vs DEFINITIVE_REJECTION vs REDIRECT vs
   RATE_LIMITED_OR_UNAVAILABLE vs AMBIGUOUS_FAILURE quarantine). Never marks an action SUCCEEDED merely because
   an HTTP response arrived.
"""

from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.core.errors import ProofrailError
from proofrail.core.logging import get_logger
from proofrail.identity.crypto import compute_operation_digest
from proofrail.infrastructure.database.models.execution import (
    Action,
    ActionAttempt,
    ActionDispatchGate,
    AuthorizationEvidence,
    DispatchOutbox,
    EgressJournal,
    FencingCoordination,
)

logger = get_logger(__name__)


# ============================================================================
# Protocol Enums & Exceptions
# ============================================================================


class GateState(StrEnum):
    """Authoritative dispatch gate states."""

    IDLE = "IDLE"
    ADMITTED = "ADMITTED"
    AUTHORIZED = "AUTHORIZED"
    CONNECTING = "CONNECTING"
    TRANSMISSION_AUTHORIZED = "TRANSMISSION_AUTHORIZED"
    TRANSMITTED_AMBIGUOUS = "TRANSMITTED_AMBIGUOUS"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"


class JournalStatus(StrEnum):
    """Authoritative egress journal entry states."""

    ADMITTED = "ADMITTED"
    AUTHORIZED = "AUTHORIZED"
    CONNECTING = "CONNECTING"
    TRANSMISSION_AUTHORIZED = "TRANSMISSION_AUTHORIZED"
    TRANSMITTED_AMBIGUOUS = "TRANSMITTED_AMBIGUOUS"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"
    RECONCILED = "RECONCILED"
    FAILED = "FAILED"


class TargetOutcomeClass(StrEnum):
    """Authoritative physical target response classification (P0-04)."""

    SUCCESS = "SUCCESS"
    DEFINITIVE_REJECTION = "DEFINITIVE_REJECTION"
    RATE_LIMITED_OR_UNAVAILABLE = "RATE_LIMITED_OR_UNAVAILABLE"
    AMBIGUOUS_FAILURE = "AMBIGUOUS_FAILURE"
    REDIRECT = "REDIRECT"


class EgressError(ProofrailError):
    """Base error for all controlled egress proxy operations."""


class DispatchGateAdmissionRejectedError(EgressError):
    """Raised when gate cannot be acquired due to active hold or state conflict."""


class DispatchGateRevokedError(EgressError):
    """Raised when gate authorization was cancelled or replaced prior to/during transmission."""


class ActiveTransmissionInProgressError(EgressError):
    """Raised when fence advancement or duplicate dispatch is blocked during transmission."""

    def __init__(self, action_id: UUID | str, active_token: int) -> None:
        super().__init__(
            f"Cannot advance fence or dispatch action '{action_id}': transmission is actively authorized "
            f"or in flight with token {active_token}."
        )
        self.action_id = str(action_id)
        self.active_token = active_token


class EgressAmbiguousOutcomeError(EgressError):
    """Raised when an outbound transmission severs, drops, times out, or fails pre-transmission."""


class ActionQuarantinedAmbiguousError(EgressError):
    """Raised when dispatch is attempted on an action quarantined in TRANSMITTED_AMBIGUOUS."""


class ProxyNetworkEnvironmentNotIsolatedError(EgressError):
    """Raised when quarantined gate release is attempted without positive execution isolation."""


class CredentialContainmentMissingError(EgressError):
    """Raised when quarantined gate release lacks revoked credential evidence."""


class TargetReconciliationStateMismatchError(EgressError):
    """Raised when target state is not confirmed unmutated during quarantine release."""


class UnauthorizedQuarantineReleaseError(EgressError):
    """Raised when gate release lacks required audit authorization or fails binding checks."""


class UnregisteredEndpointError(EgressError):
    """Raised when an outbound target is not registered in provider capabilities."""


class DisallowedRedirectError(EgressError):
    """Raised when an external target attempts to redirect outside the original provider declaration."""


class PayloadDigestMismatchError(EgressError):
    """Raised when payload SHA-256 does not match claimed or expected digest."""


class PayloadTooLargeError(EgressError):
    """Raised when outbound request body exceeds configured limit."""


class StaleFencingTokenError(EgressError):
    """Raised when caller provides a stale fencing token."""


class WorkerNotAuthorizedForActionError(EgressError):
    """Raised when worker does not hold active ownership/lease on the target action."""


class WorkerLeaseExpiredError(EgressError):
    """Raised when worker lease has expired."""


class SSRFProtectionError(EgressError):
    """Raised when an outbound target resolves to a prohibited destination IP range."""


def classify_target_outcome(
    status_code: int | None,
    is_transport_error: bool = False,
    is_timeout: bool = False,
    is_class_1: bool = True,
) -> TargetOutcomeClass:
    """Classify the physical target HTTP/transport outcome authoritatively (P0-04).

    Rules:
    - Transport drops, connection timeouts, or missing status code -> AMBIGUOUS_FAILURE (Quarantine).
    - HTTP 2xx -> SUCCESS (target accepted HTTP request; transitions action to DISPATCHED, NOT SUCCEEDED).
    - HTTP 3xx (301, 302, 303, 307, 308) -> REDIRECT (validated against original declaration).
    - HTTP 408 Request Timeout -> AMBIGUOUS_FAILURE (server/socket timed out; no blind retry).
    - HTTP 429 Too Many Requests / 503 Service Unavailable -> RATE_LIMITED_OR_UNAVAILABLE for Class 1
      (idempotency-key safe retry), or AMBIGUOUS_FAILURE for Class 2 / Class 3.
    - HTTP 4xx client rejections (400, 401, 403, 404, 405, 409, 410, 412, 413, 415, 422, etc.)
      -> DEFINITIVE_REJECTION (Target rejected request; Action FAILED).
    - HTTP 5xx (500, 502, 504, etc.) -> AMBIGUOUS_FAILURE (Uncertain state; Quarantine).
    """
    if is_transport_error or is_timeout or status_code is None:
        return TargetOutcomeClass.AMBIGUOUS_FAILURE

    if 200 <= status_code < 300:
        return TargetOutcomeClass.SUCCESS

    if status_code in (300, 301, 302, 303, 307, 308):
        return TargetOutcomeClass.REDIRECT

    if status_code == 408:
        return TargetOutcomeClass.AMBIGUOUS_FAILURE

    if status_code in (429, 503):
        if is_class_1:
            return TargetOutcomeClass.RATE_LIMITED_OR_UNAVAILABLE
        return TargetOutcomeClass.AMBIGUOUS_FAILURE

    if 400 <= status_code < 500:
        return TargetOutcomeClass.DEFINITIVE_REJECTION

    if 500 <= status_code <= 599:
        return TargetOutcomeClass.AMBIGUOUS_FAILURE

    return TargetOutcomeClass.AMBIGUOUS_FAILURE


# ============================================================================
# 5-Step Transmission Protocol Implementation (P0-06)
# ============================================================================


async def tx_authorize_gate(
    session: AsyncSession,
    action_id: UUID,
    tenant_id: UUID,
    worker_instance_id: str,
    fencing_token: int,
    target_endpoint: str,
    payload_digest: str,
    proxy_id: str,
    journal_id: UUID,
    worker_id: str | None = None,
    expected_environment_id: UUID | None = None,
    require_worker_id: bool = False,
    heartbeat_seconds: int = 10,
) -> EgressJournal:
    """Step 1: Acquire durable per-action gate transactionally (TX_AUTHORIZE_GATE)."""
    now = datetime.now(UTC)

    # 1. Authoritative Action verification under FOR UPDATE
    stmt = (
        select(Action)
        .where(Action.tenant_id == tenant_id, Action.id == action_id)
        .with_for_update()
    )
    action = (await session.execute(stmt)).scalar_one_or_none()
    if action is None:
        raise WorkerNotAuthorizedForActionError(
            f"Action '{action_id}' not found in tenant '{tenant_id}'."
        )

    # Lock gate early so quarantined TRANSMITTED_AMBIGUOUS actions fail closed with ActionQuarantinedAmbiguousError
    gate_stmt = (
        select(ActionDispatchGate)
        .where(
            ActionDispatchGate.action_id == action_id,
            ActionDispatchGate.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    gate = (await session.execute(gate_stmt)).scalar_one_or_none()
    if gate is not None and gate.gate_state == GateState.TRANSMITTED_AMBIGUOUS.value:
        raise ActionQuarantinedAmbiguousError(
            f"Action '{action_id}' is quarantined in TRANSMITTED_AMBIGUOUS. Cannot acquire gate."
        )

    # Enforce environment binding when caller carries an environment restriction
    if expected_environment_id is not None and action.environment_id != expected_environment_id:
        raise WorkerNotAuthorizedForActionError(
            f"Worker credential bound to environment '{expected_environment_id}' cannot dispatch "
            f"action '{action_id}' in environment '{action.environment_id}'."
        )

    # Validate action lifecycle eligibility (strictly AUTHORIZED, QUEUED, DISPATCHING)
    if action.status not in ("AUTHORIZED", "QUEUED", "DISPATCHING"):
        raise DispatchGateAdmissionRejectedError(
            f"Action '{action_id}' is in ineligible status '{action.status}' for dispatch."
        )

    # Reject expired action execution windows
    if action.expires_at is not None and action.expires_at <= now:
        raise DispatchGateAdmissionRejectedError(
            f"Action '{action_id}' execution window expired at '{action.expires_at}'."
        )

    # Validate authoritative authorization evidence & digest (P0-06)
    if not action.authorization_ref:
        raise DispatchGateAdmissionRejectedError(
            f"Action '{action_id}' lacks required authorization reference."
        )
    auth_ev_stmt = select(AuthorizationEvidence).where(
        AuthorizationEvidence.tenant_id == tenant_id,
        AuthorizationEvidence.action_id == action_id,
        AuthorizationEvidence.reference == action.authorization_ref,
    )
    auth_ev = (await session.execute(auth_ev_stmt)).scalar_one_or_none()
    if auth_ev is None:
        raise DispatchGateAdmissionRejectedError(
            f"Action '{action_id}' lacks verified authorization evidence in execution.authorization_evidence "
            f"for reference '{action.authorization_ref}'."
        )

    expected_auth_digest = compute_operation_digest(
        "authorize_action",
        {
            "action_id": action.id,
            "action_type": action.action_type,
            "request_fingerprint": action.request_fingerprint,
            "target_system": action.target_system,
            "tenant_id": action.tenant_id,
        },
    )
    if auth_ev.operation_digest != expected_auth_digest:
        raise DispatchGateAdmissionRejectedError(
            f"Action '{action_id}' authorization evidence digest mismatch."
        )

    # Validate worker agent and worker instance lease ownership (P0-01)
    if not action.worker_id or not action.worker_instance_id:
        raise WorkerNotAuthorizedForActionError(
            f"Action '{action_id}' lacks an active leased worker and worker_instance_id."
        )
    if require_worker_id and not worker_id:
        raise WorkerNotAuthorizedForActionError(
            f"Authenticated worker agent ID is required to dispatch action '{action_id}'."
        )
    if worker_id is not None and action.worker_id != worker_id:
        raise WorkerNotAuthorizedForActionError(
            f"Worker '{worker_id}' does not own active lease on action '{action_id}' "
            f"(owned by '{action.worker_id}')."
        )
    if action.worker_instance_id != worker_instance_id:
        raise WorkerNotAuthorizedForActionError(
            f"Worker instance '{worker_instance_id}' does not own active lease on action '{action_id}' "
            f"(owned by '{action.worker_instance_id}')."
        )
    if action.lease_expires_at is None or action.lease_expires_at <= now:
        raise WorkerLeaseExpiredError(
            f"Worker lease on action '{action_id}' expired at '{action.lease_expires_at}'."
        )
    if action.last_fencing_token != fencing_token:
        raise StaleFencingTokenError(
            f"Supplied fencing token {fencing_token} does not match active action token {action.last_fencing_token}."
        )

    # Lock active fence coordination row in SHARE mode when initialized (DEC-14 / P0-06)
    fence_stmt = (
        select(FencingCoordination.current_token)
        .where(FencingCoordination.counter_name == f"action:{action_id}")
        .with_for_update(read=True)
    )
    active_fence_token = (await session.execute(fence_stmt)).scalar_one_or_none()
    if active_fence_token is not None and active_fence_token != fencing_token:
        raise StaleFencingTokenError(
            f"Active fencing coordination token {active_fence_token} does not match supplied token {fencing_token}."
        )

    # 2. Validate locked dispatch gate state & ownership
    heartbeat_deadline = now + timedelta(seconds=heartbeat_seconds)

    if gate is not None:
        if gate.gate_state in (
            GateState.TRANSMISSION_AUTHORIZED.value,
            GateState.TRANSMITTED_AMBIGUOUS.value,
        ):
            if gate.gate_state == GateState.TRANSMITTED_AMBIGUOUS.value:
                raise ActionQuarantinedAmbiguousError(
                    f"Action '{action_id}' is quarantined in TRANSMITTED_AMBIGUOUS. Cannot acquire gate."
                )
            raise ActiveTransmissionInProgressError(action_id, gate.active_fencing_token)

        if gate.active_fencing_token > fencing_token:
            raise StaleFencingTokenError(
                f"Gate active fencing token {gate.active_fencing_token} is strictly greater than supplied token {fencing_token}."
            )

        if (
            gate.gate_state in (GateState.AUTHORIZED.value, GateState.CONNECTING.value)
            and gate.heartbeat_expires_at is not None
            and gate.heartbeat_expires_at > now
            and gate.active_proxy_id != proxy_id
        ):
            raise DispatchGateAdmissionRejectedError(
                f"Dispatch gate for action '{action_id}' is actively held by proxy '{gate.active_proxy_id}' "
                f"until '{gate.heartbeat_expires_at}'."
            )

        gate.gate_state = GateState.AUTHORIZED.value
        gate.active_fencing_token = fencing_token
        gate.active_proxy_id = proxy_id
        gate.active_journal_id = journal_id
        gate.gate_acquired_at = now
        gate.heartbeat_expires_at = heartbeat_deadline
        gate.updated_at = now
    else:
        gate = ActionDispatchGate(
            action_id=action_id,
            tenant_id=tenant_id,
            gate_state=GateState.AUTHORIZED.value,
            active_fencing_token=fencing_token,
            active_proxy_id=proxy_id,
            active_journal_id=journal_id,
            gate_acquired_at=now,
            heartbeat_expires_at=heartbeat_deadline,
            created_at=now,
            updated_at=now,
        )
        session.add(gate)

    # 3. Insert into execution.egress_journal
    journal = EgressJournal(
        id=journal_id,
        action_id=action_id,
        tenant_id=tenant_id,
        fencing_token=fencing_token,
        operation_id=action.operation_id,
        target_endpoint=target_endpoint,
        payload_digest=payload_digest,
        status=JournalStatus.AUTHORIZED.value,
        proxy_id=proxy_id,
        created_at=now,
        updated_at=now,
    )
    session.add(journal)
    await session.flush()
    return journal


async def execute_connecting_phase(
    session: AsyncSession,
    action_id: UUID,
    tenant_id: UUID,
    fencing_token: int,
    proxy_id: str,
    journal_id: UUID,
) -> None:
    """Step 3: Revalidate gate and exact journal ownership after real TCP/TLS socket connection (P0-06).

    Verifies gate remains in AUTHORIZED/CONNECTING state, matches exact proxy_id, journal_id, tenant_id,
    and fencing_token, and verifies the bound EgressJournal entry exists and matches.
    """
    now = datetime.now(UTC)

    gate_stmt = (
        select(ActionDispatchGate)
        .where(
            ActionDispatchGate.action_id == action_id,
            ActionDispatchGate.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    gate = (await session.execute(gate_stmt)).scalar_one_or_none()

    if gate is None:
        raise DispatchGateRevokedError(f"Dispatch gate for action '{action_id}' was removed.")
    if gate.gate_state not in (GateState.AUTHORIZED.value, GateState.CONNECTING.value):
        raise DispatchGateRevokedError(
            f"Dispatch gate for action '{action_id}' is in invalid state '{gate.gate_state}' during CONNECTING."
        )
    if gate.active_fencing_token != fencing_token:
        raise DispatchGateRevokedError(
            f"Gate fencing token mismatch: active={gate.active_fencing_token}, expected={fencing_token}."
        )
    if gate.active_proxy_id != proxy_id:
        raise DispatchGateRevokedError(
            f"Dispatch gate ownership was taken over by proxy '{gate.active_proxy_id}' (expected '{proxy_id}')."
        )
    if gate.active_journal_id != journal_id:
        raise DispatchGateRevokedError(
            f"Gate active journal mismatch: active={gate.active_journal_id}, expected={journal_id}."
        )

    journal_stmt = (
        select(EgressJournal)
        .where(
            EgressJournal.id == journal_id,
            EgressJournal.action_id == action_id,
            EgressJournal.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    journal = (await session.execute(journal_stmt)).scalar_one_or_none()
    if journal is None:
        raise DispatchGateRevokedError(
            f"Egress journal '{journal_id}' for action '{action_id}' was not found in database."
        )
    if journal.proxy_id != proxy_id:
        raise DispatchGateRevokedError(
            f"Journal proxy mismatch: '{journal.proxy_id}' != '{proxy_id}'."
        )
    if journal.fencing_token != fencing_token:
        raise DispatchGateRevokedError(
            f"Journal fencing token {journal.fencing_token} does not match expected {fencing_token}."
        )
    if journal.status not in (JournalStatus.AUTHORIZED.value, JournalStatus.CONNECTING.value):
        raise DispatchGateRevokedError(
            f"Journal '{journal_id}' is in unexpected status '{journal.status}'."
        )

    gate.gate_state = GateState.CONNECTING.value
    gate.updated_at = now
    journal.status = JournalStatus.CONNECTING.value
    journal.updated_at = now
    await session.flush()


async def tx_start_transmission(
    session: AsyncSession,
    action_id: UUID,
    tenant_id: UUID,
    fencing_token: int,
    proxy_id: str,
    journal_id: UUID,
    heartbeat_seconds: int = 10,
) -> None:
    """Step 4: Durable pre-write WAL authorization (TX_START_TRANSMISSION).

    Commits Event 1 strictly before any mutation request bytes are written through the retained socket.
    """
    now = datetime.now(UTC)

    gate_stmt = (
        select(ActionDispatchGate)
        .where(
            ActionDispatchGate.action_id == action_id,
            ActionDispatchGate.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    gate = (await session.execute(gate_stmt)).scalar_one_or_none()

    if (
        gate is None
        or gate.gate_state not in (GateState.AUTHORIZED.value, GateState.CONNECTING.value)
        or gate.active_fencing_token != fencing_token
        or gate.active_proxy_id != proxy_id
        or gate.active_journal_id != journal_id
    ):
        state_str = gate.gate_state if gate else "NULL"
        token_val = gate.active_fencing_token if gate else -1
        owner_val = gate.active_proxy_id if gate else "NULL"
        raise DispatchGateRevokedError(
            f"Gate revoked before transmission: gate_state='{state_str}', active_token={token_val}, "
            f"owner='{owner_val}' (expected token={fencing_token}, proxy={proxy_id}, journal={journal_id})."
        )

    journal_stmt = (
        select(EgressJournal)
        .where(
            EgressJournal.id == journal_id,
            EgressJournal.action_id == action_id,
            EgressJournal.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    journal = (await session.execute(journal_stmt)).scalar_one_or_none()
    if (
        journal is None
        or journal.fencing_token != fencing_token
        or journal.proxy_id != proxy_id
        or journal.status not in (JournalStatus.AUTHORIZED.value, JournalStatus.CONNECTING.value)
    ):
        raise DispatchGateRevokedError(
            f"Egress journal '{journal_id}' missing, revoked, or invalid before transmission."
        )

    # Confirm Action fence token did not advance before commit
    action_stmt = (
        select(Action)
        .where(Action.tenant_id == tenant_id, Action.id == action_id)
        .with_for_update()
    )
    action = (await session.execute(action_stmt)).scalar_one_or_none()
    if action is None or action.last_fencing_token != fencing_token:
        raise DispatchGateRevokedError(
            f"Action '{action_id}' fencing token changed before transmission start."
        )

    gate.gate_state = GateState.TRANSMISSION_AUTHORIZED.value
    gate.heartbeat_expires_at = now + timedelta(seconds=heartbeat_seconds)
    gate.updated_at = now

    journal.status = JournalStatus.TRANSMISSION_AUTHORIZED.value
    journal.dispatched_at = now
    journal.updated_at = now

    await session.flush()


async def tx_release_gate(
    session: AsyncSession,
    action_id: UUID,
    tenant_id: UUID,
    fencing_token: int,
    proxy_id: str,
    journal_id: UUID,
    outcome_class: TargetOutcomeClass,
    http_status_code: int | None,
    sanitized_request: dict[str, Any] | None,
    sanitized_response: dict[str, Any] | None,
    wire_payload_digest: str,
    latency_ms: int,
    error_message: str | None = None,
    sanitized_request_headers: dict[str, Any] | None = None,
    sanitized_response_headers: dict[str, Any] | None = None,
) -> int:
    """Step 6: Post-Dispatch Completion & Authoritative Outcome Classification (TX_RELEASE_GATE).

    - SUCCESS (2xx): Transitions Action to DISPATCHED (NOT SUCCEEDED! Phase 2 verification owns SUCCEEDED),
      attempt to DISPATCHED, journal and gate COMPLETED, outbox PROCESSED.
    - DEFINITIVE_REJECTION (4xx non-408/429): Transitions Action to FAILED, attempt FAILED,
      journal FAILED, gate COMPLETED, outbox FAILED.
    - REDIRECT (3xx): Transitions Action to FAILED, attempt REDIRECT, journal FAILED, gate COMPLETED, outbox FAILED.
    - RATE_LIMITED_OR_UNAVAILABLE (429/503 Class 1): Transitions Action to QUEUED, attempt RETRYABLE,
      journal FAILED, gate COMPLETED, outbox PENDING.
    - AMBIGUOUS_FAILURE (5xx / 408 / Class 2-3 429+503 / timeout / transport drop):
      Transitions Action to UNKNOWN, attempt UNKNOWN, gate & journal TRANSMITTED_AMBIGUOUS, outbox AMBIGUOUS.
    """
    now = datetime.now(UTC)

    # 1. Lock and verify gate ownership (P0-06)
    gate_stmt = (
        select(ActionDispatchGate)
        .where(
            ActionDispatchGate.action_id == action_id,
            ActionDispatchGate.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    gate = (await session.execute(gate_stmt)).scalar_one_or_none()

    if gate is None:
        raise DispatchGateRevokedError(f"Dispatch gate for action '{action_id}' was removed.")
    if gate.gate_state != GateState.TRANSMISSION_AUTHORIZED.value:
        raise DispatchGateRevokedError(
            f"Gate for action '{action_id}' is in unexpected state '{gate.gate_state}' during release."
        )
    if gate.active_proxy_id != proxy_id:
        raise DispatchGateRevokedError(
            f"Gate proxy ownership replaced by '{gate.active_proxy_id}' (expected '{proxy_id}')."
        )
    if gate.active_journal_id != journal_id:
        raise DispatchGateRevokedError(
            f"Gate active journal replaced by '{gate.active_journal_id}' (expected '{journal_id}')."
        )
    if gate.active_fencing_token != fencing_token:
        raise DispatchGateRevokedError(
            f"Gate fencing token mismatch: active={gate.active_fencing_token}, expected={fencing_token}."
        )

    # 2. Lock and verify exact journal
    journal_stmt = (
        select(EgressJournal)
        .where(
            EgressJournal.id == journal_id,
            EgressJournal.action_id == action_id,
            EgressJournal.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    journal = (await session.execute(journal_stmt)).scalar_one_or_none()
    if (
        journal is None
        or journal.proxy_id != proxy_id
        or journal.fencing_token != fencing_token
        or journal.status != JournalStatus.TRANSMISSION_AUTHORIZED.value
    ):
        raise DispatchGateRevokedError(
            f"Egress journal '{journal_id}' missing, replaced, or in invalid state during gate release."
        )

    # 3. Query Action & Outbox under FOR UPDATE
    action_stmt = (
        select(Action)
        .where(Action.tenant_id == tenant_id, Action.id == action_id)
        .with_for_update()
    )
    action = (await session.execute(action_stmt)).scalar_one_or_none()

    outbox_stmt = (
        select(DispatchOutbox)
        .where(DispatchOutbox.tenant_id == tenant_id, DispatchOutbox.action_id == action_id)
        .with_for_update()
    )
    outbox = (await session.execute(outbox_stmt)).scalar_one_or_none()

    # Calculate next attempt number
    count_stmt = text(
        "SELECT COALESCE(MAX(attempt_number), 0) + 1 FROM execution.action_attempts WHERE action_id = :action_id"
    )
    next_attempt = (await session.execute(count_stmt, {"action_id": action_id})).scalar() or 1

    attempt_status_map = {
        TargetOutcomeClass.SUCCESS: "DISPATCHED",
        TargetOutcomeClass.DEFINITIVE_REJECTION: "FAILED",
        TargetOutcomeClass.REDIRECT: "REDIRECT",
        TargetOutcomeClass.RATE_LIMITED_OR_UNAVAILABLE: "RETRYABLE",
        TargetOutcomeClass.AMBIGUOUS_FAILURE: "UNKNOWN",
    }
    attempt_status = attempt_status_map[outcome_class]

    attempt = ActionAttempt(
        id=uuid4(),
        tenant_id=tenant_id,
        action_id=action_id,
        attempt_number=next_attempt,
        worker_instance_id=action.worker_instance_id if action else None,
        fencing_token=fencing_token,
        status=attempt_status,
        http_status_code=http_status_code,
        sanitizer_version=1,
        sanitized_request_headers=sanitized_request_headers,
        sanitized_request=sanitized_request,
        sanitized_response_headers=sanitized_response_headers,
        sanitized_response=sanitized_response,
        wire_payload_digest=wire_payload_digest,
        latency_ms=latency_ms,
        error_message=error_message,
        started_at=now - timedelta(milliseconds=latency_ms),
        completed_at=now,
    )
    session.add(attempt)

    # 4. Apply State Transitions Based on Outcome Classification
    if outcome_class == TargetOutcomeClass.SUCCESS:
        # Target accepted HTTP request: transmission complete (DISPATCHED), independent verification separate!
        if action:
            action.status = "DISPATCHED"
            action.last_fencing_token = fencing_token
            action.dispatched_at = now
            action.updated_at = now
        if outbox:
            outbox.status = "PROCESSED"
            outbox.updated_at = now
        journal.status = JournalStatus.COMPLETED.value
        journal.completed_at = now
        journal.updated_at = now
        gate.gate_state = GateState.COMPLETED.value
        gate.updated_at = now

    elif outcome_class in (
        TargetOutcomeClass.DEFINITIVE_REJECTION,
        TargetOutcomeClass.REDIRECT,
    ):
        reason = error_message or (
            f"Target redirected request (HTTP {http_status_code})"
            if outcome_class == TargetOutcomeClass.REDIRECT
            else f"Target rejected mutation with HTTP {http_status_code}"
        )
        if action:
            action.status = "FAILED"
            action.error_summary = reason
            action.updated_at = now
        if outbox:
            outbox.status = "FAILED"
            outbox.error_summary = reason
            outbox.updated_at = now
        journal.status = JournalStatus.FAILED.value
        journal.completed_at = now
        journal.error_summary = reason
        journal.updated_at = now
        gate.gate_state = GateState.COMPLETED.value
        gate.updated_at = now

    elif outcome_class == TargetOutcomeClass.RATE_LIMITED_OR_UNAVAILABLE:
        reason = (
            error_message
            or f"Rate limited / unavailable by Class-1 target (HTTP {http_status_code})"
        )
        if action:
            action.status = "QUEUED"
            action.worker_id = None
            action.worker_instance_id = None
            action.lease_expires_at = None
            action.error_summary = reason
            action.updated_at = now
        if outbox:
            outbox.status = "PENDING"
            outbox.error_summary = reason
            outbox.updated_at = now
        journal.status = JournalStatus.FAILED.value
        journal.completed_at = now
        journal.error_summary = reason
        journal.updated_at = now
        gate.gate_state = GateState.COMPLETED.value
        gate.updated_at = now

    else:
        # AMBIGUOUS_FAILURE: Quarantine permanently into TRANSMITTED_AMBIGUOUS / UNKNOWN / AMBIGUOUS
        reason = error_message or (
            f"Ambiguous transmission outcome (HTTP {http_status_code})"
            if http_status_code is not None
            else "Ambiguous transmission outcome: connection dropped or timed out"
        )
        if action:
            action.status = "UNKNOWN"
            action.error_summary = reason
            action.updated_at = now
        if outbox:
            outbox.status = "AMBIGUOUS"
            outbox.error_summary = reason
            outbox.updated_at = now
        journal.status = JournalStatus.TRANSMITTED_AMBIGUOUS.value
        journal.error_summary = reason
        journal.updated_at = now
        gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate.updated_at = now

    await session.flush()
    return int(next_attempt)


async def tx_cancel_gate_pre_transmission(
    session: AsyncSession,
    action_id: UUID,
    tenant_id: UUID,
    fencing_token: int,
    proxy_id: str,
    journal_id: UUID,
    error_message: str,
) -> None:
    """Safe pre-transmission failure cancellation (P0-03).

    Called when TCP/TLS connection setup fails during the CONNECTING phase BEFORE any mutation bytes
    hit the wire. Only permitted when gate is still AUTHORIZED or CONNECTING (never after TX_START_TRANSMISSION).
    """
    now = datetime.now(UTC)

    gate_stmt = (
        select(ActionDispatchGate)
        .where(
            ActionDispatchGate.action_id == action_id,
            ActionDispatchGate.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    gate = (await session.execute(gate_stmt)).scalar_one_or_none()
    if (
        gate
        and gate.gate_state in (GateState.AUTHORIZED.value, GateState.CONNECTING.value)
        and gate.active_proxy_id == proxy_id
        and gate.active_journal_id == journal_id
        and gate.active_fencing_token == fencing_token
    ):
        gate.gate_state = GateState.CANCELLED.value
        gate.active_proxy_id = None
        gate.active_journal_id = None
        gate.updated_at = now

    journal_stmt = (
        select(EgressJournal)
        .where(
            EgressJournal.id == journal_id,
            EgressJournal.action_id == action_id,
            EgressJournal.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    journal = (await session.execute(journal_stmt)).scalar_one_or_none()
    if (
        journal
        and journal.proxy_id == proxy_id
        and journal.status in (JournalStatus.AUTHORIZED.value, JournalStatus.CONNECTING.value)
    ):
        journal.status = JournalStatus.CANCELLED.value
        journal.error_summary = f"Pre-transmission connection failure: {error_message}"
        journal.completed_at = now
        journal.updated_at = now

    action_stmt = (
        select(Action)
        .where(Action.tenant_id == tenant_id, Action.id == action_id)
        .with_for_update()
    )
    action = (await session.execute(action_stmt)).scalar_one_or_none()
    if action and action.status == "DISPATCHING":
        action.status = "QUEUED"
        action.worker_id = None
        action.worker_instance_id = None
        action.lease_expires_at = None
        action.error_summary = f"Pre-transmission connection failure: {error_message}"
        action.updated_at = now

    outbox_stmt = (
        select(DispatchOutbox)
        .where(DispatchOutbox.tenant_id == tenant_id, DispatchOutbox.action_id == action_id)
        .with_for_update()
    )
    outbox = (await session.execute(outbox_stmt)).scalar_one_or_none()
    if outbox and outbox.status == "DISPATCHING":
        outbox.status = "PENDING"
        outbox.error_summary = f"Pre-transmission connection failure: {error_message}"
        outbox.updated_at = now

    await session.flush()


async def tx_register_fence_gate_check(
    session: AsyncSession,
    action_id: UUID,
    new_fencing_token: int,
) -> None:
    """Coordinate fence advancement / lease takeover with the dispatch gate.

    - If gate is in TRANSMISSION_AUTHORIZED or TRANSMITTED_AMBIGUOUS:
      Blocks fence advancement! Raises ActiveTransmissionInProgressError.
    - If gate is in AUTHORIZED or CONNECTING:
      Safely revokes gate before wire transmission (gate_state = 'CANCELLED', journal = 'CANCELLED').
    - If gate is IDLE, CANCELLED, or COMPLETED:
      Advances gate's active_fencing_token to new_fencing_token.
    """
    now = datetime.now(UTC)
    gate_stmt = (
        select(ActionDispatchGate)
        .where(ActionDispatchGate.action_id == action_id)
        .with_for_update()
    )
    gate = (await session.execute(gate_stmt)).scalar_one_or_none()

    if gate is None:
        return

    if gate.gate_state in (
        GateState.TRANSMISSION_AUTHORIZED.value,
        GateState.TRANSMITTED_AMBIGUOUS.value,
    ):
        raise ActiveTransmissionInProgressError(action_id, gate.active_fencing_token)

    if gate.gate_state in (GateState.AUTHORIZED.value, GateState.CONNECTING.value):
        gate.gate_state = GateState.CANCELLED.value
        cancelled_journal_id = gate.active_journal_id
        gate.active_proxy_id = None
        gate.active_journal_id = None
        gate.active_fencing_token = new_fencing_token
        gate.updated_at = now

        if cancelled_journal_id:
            j_stmt = (
                select(EgressJournal)
                .where(EgressJournal.id == cancelled_journal_id)
                .with_for_update()
            )
            j = (await session.execute(j_stmt)).scalar_one_or_none()
            if j:
                j.status = JournalStatus.CANCELLED.value
                j.error_summary = f"Revoked by fence advancement to token {new_fencing_token}"
                j.updated_at = now
    else:
        gate.active_fencing_token = new_fencing_token
        gate.updated_at = now

    await session.flush()


__all__ = [
    "ActionQuarantinedAmbiguousError",
    "ActiveTransmissionInProgressError",
    "CredentialContainmentMissingError",
    "DisallowedRedirectError",
    "DispatchGateAdmissionRejectedError",
    "DispatchGateRevokedError",
    "EgressAmbiguousOutcomeError",
    "EgressError",
    "GateState",
    "JournalStatus",
    "PayloadDigestMismatchError",
    "PayloadTooLargeError",
    "ProxyNetworkEnvironmentNotIsolatedError",
    "SSRFProtectionError",
    "StaleFencingTokenError",
    "TargetOutcomeClass",
    "TargetReconciliationStateMismatchError",
    "UnauthorizedQuarantineReleaseError",
    "UnregisteredEndpointError",
    "WorkerLeaseExpiredError",
    "WorkerNotAuthorizedForActionError",
    "classify_target_outcome",
    "execute_connecting_phase",
    "tx_authorize_gate",
    "tx_cancel_gate_pre_transmission",
    "tx_register_fence_gate_check",
    "tx_release_gate",
    "tx_start_transmission",
]
