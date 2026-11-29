"""PROOFRAIL Execution Control Service.

Implements transactional action submission, durable PostgreSQL idempotency,
fencing-token-coordinated worker leases, atomic state transitions, outbox dispatching,
fail-closed dispatch authorization gate, and ambiguous outcome handling.
"""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.core.context import AuthenticatedPrincipal, get_authenticated_principal
from proofrail.core.errors import (
    ActionNotFoundError,
    AuthorizationError,
    DispatchGateError,
    IdempotencyConflictError,
    InconsistentLeaseStateError,
    InvalidStateTransitionError,
    LeaseConflictError,
    LeaseExpiredError,
    StaleWorkerError,
    TenantIsolationError,
)
from proofrail.core.logging import get_logger
from proofrail.execution.fingerprint import (
    CURRENT_FINGERPRINT_VERSION,
    FINGERPRINT_VERSION_V1,
    compute_legacy_request_fingerprint,
    compute_request_fingerprint,
    normalize_numeric,
)
from proofrail.execution.sanitizer import (
    CURRENT_SANITIZER_VERSION,
    SUPPORTED_SANITIZER_VERSIONS,
    sanitize_payload,
    sanitize_text,
)
from proofrail.execution.schemas import ActionCreateRequest
from proofrail.execution.states import ActionStatus, OutboxStatus, validate_state_transition
from proofrail.execution.worker_identity import (
    WorkerInstanceIdentityError,
    validate_worker_instance_id,
)
from proofrail.identity.crypto import compute_operation_digest
from proofrail.identity.permissions import Permission, check_permission
from proofrail.infrastructure.database.models.evidence import PendingEvent
from proofrail.infrastructure.database.models.execution import (
    Action,
    ActionAttempt,
    ActionDispatchGate,
    AuthorizationEvidence,
    DispatchOutbox,
    ProtectedDispatchPayload,
)
from proofrail.infrastructure.database.models.identity import (
    Agent,
    Environment,
    TenantMembership,
    User,
)
from proofrail.infrastructure.database.session import (
    get_dispatcher_session_factory,
    set_session_tenant_context,
)

logger = get_logger(__name__)


class ExecutionService:
    """Core transaction management service for PROOFRAIL execution subsystem."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def submit_action(
        self,
        tenant_id: UUID,
        request: ActionCreateRequest,
        principal: AuthenticatedPrincipal | None = None,
    ) -> tuple[Action, bool]:
        """Submit an action execution with durable PostgreSQL-backed idempotency.

        Enforces authenticated agent/user identity verification, environment authorization,
        and tenant isolation before idempotency checks or record creation.

        Returns (action, is_replay).
        If idempotency key already exists:
        - If request fingerprint matches: returns existing record (is_replay = True).
        - If request fingerprint differs: raises IdempotencyConflictError (409).
        """
        # 1. Authoritative principal verification
        if principal is None:
            principal = get_authenticated_principal()
        if principal is None:
            raise AuthorizationError(
                "Authentication required: no validated principal context for action submission"
            )

        # 2. Tenant isolation check on principal
        if not principal.is_authorized_for_tenant(tenant_id):
            raise TenantIsolationError(
                f"Principal {principal.principal_id} is not authorized for tenant {tenant_id}"
            )

        # 3. Environment-scoped permission check
        if not check_permission(
            principal,
            Permission.ACTIONS_PROPOSE,
            target_tenant_id=tenant_id,
            target_environment_id=request.environment_id,
        ):
            raise AuthorizationError(
                f"Principal {principal.principal_id} lacks required permission {Permission.ACTIONS_PROPOSE} "
                f"in tenant {tenant_id} for environment {request.environment_id}"
            )

        # 4. Database-backed Environment verification
        env_stmt = select(Environment).where(Environment.id == request.environment_id)
        env_res = await self.db.execute(env_stmt)
        env = env_res.scalar_one_or_none()
        if env is None:
            raise AuthorizationError(f"Target environment {request.environment_id} not found")
        if env.tenant_id != tenant_id:
            raise TenantIsolationError(
                f"Target environment {request.environment_id} belongs to tenant {env.tenant_id}, "
                f"not active tenant {tenant_id}"
            )

        # 5. Principal-specific trust boundary enforcement
        if principal.principal_type == "agent":
            try:
                authenticated_agent_id = UUID(principal.principal_id)
            except (ValueError, TypeError) as err:
                raise AuthorizationError(
                    f"Malformed agent principal identity: {principal.principal_id}"
                ) from err

            # Impersonation check: agent cannot submit under another agent's identity
            if request.agent_id is not None and request.agent_id != authenticated_agent_id:
                raise AuthorizationError(
                    f"Agent impersonation rejected: authenticated agent {authenticated_agent_id} "
                    f"cannot submit action as agent {request.agent_id}"
                )
            initiating_agent_id = authenticated_agent_id

            # Database-backed initiating Agent verification
            agent_stmt = select(Agent).where(Agent.id == initiating_agent_id)
            agent_res = await self.db.execute(agent_stmt)
            agent = agent_res.scalar_one_or_none()
            if agent is None:
                raise AuthorizationError(f"Initiating agent {initiating_agent_id} not found")
            if not agent.is_active:
                raise AuthorizationError(f"Initiating agent {initiating_agent_id} is deactivated")
            if agent.tenant_id != tenant_id:
                raise TenantIsolationError(
                    f"Initiating agent {initiating_agent_id} belongs to tenant {agent.tenant_id}, "
                    f"not active tenant {tenant_id}"
                )

            # Fail-closed unscoped agent authorization: both API key and agent scopes are NULL
            if principal.environment_id is None and agent.environment_id is None:
                raise AuthorizationError(
                    f"Unscoped agent execution rejected: authenticated agent {initiating_agent_id} "
                    f"and credential lack an authorized environment scope for {request.environment_id}. "
                    f"Tenant-wide agent execution requires explicit authorization."
                )

            # Conflicting environment scopes between API key credential and registered agent
            if (
                principal.environment_id is not None
                and agent.environment_id is not None
                and principal.environment_id != agent.environment_id
            ):
                raise AuthorizationError(
                    f"Conflicting environment scopes: authenticated API key is scoped to environment "
                    f"{principal.environment_id} while agent {initiating_agent_id} is scoped to {agent.environment_id}"
                )

            # Principal API-key environment scope check
            if (
                principal.environment_id is not None
                and principal.environment_id != request.environment_id
            ):
                raise AuthorizationError(
                    f"Authenticated agent {authenticated_agent_id} credential is scoped to environment "
                    f"{principal.environment_id} and not authorized for requested environment {request.environment_id}"
                )

            # Registered agent environment scope check
            if agent.environment_id is not None and agent.environment_id != request.environment_id:
                raise AuthorizationError(
                    f"Initiating agent {initiating_agent_id} is scoped to environment {agent.environment_id} "
                    f"and not authorized for requested environment {request.environment_id}"
                )

        elif principal.principal_type == "user":
            if request.agent_id is None:
                raise AuthorizationError("agent_id is required for human operator submissions")
            initiating_agent_id = request.agent_id

            # Database-backed selected Agent verification
            agent_stmt = select(Agent).where(Agent.id == initiating_agent_id)
            agent_res = await self.db.execute(agent_stmt)
            agent = agent_res.scalar_one_or_none()
            if agent is None:
                raise AuthorizationError(f"Selected agent {initiating_agent_id} not found")
            if not agent.is_active:
                raise AuthorizationError(f"Selected agent {initiating_agent_id} is deactivated")
            if agent.tenant_id != tenant_id:
                raise TenantIsolationError(
                    f"Selected agent {initiating_agent_id} belongs to tenant {agent.tenant_id}, "
                    f"not active tenant {tenant_id}"
                )
            if agent.environment_id is not None and agent.environment_id != request.environment_id:
                raise AuthorizationError(
                    f"Selected agent {initiating_agent_id} is scoped to environment {agent.environment_id} "
                    f"and not authorized for requested environment {request.environment_id}"
                )
        else:
            raise AuthorizationError(
                f"Unsupported principal type for action submission: {principal.principal_type}"
            )

        # 6. Idempotency check (performed strictly AFTER authorization passes)
        fingerprint = compute_request_fingerprint(
            action_type=request.action_type,
            target_system=request.target_system,
            environment_id=request.environment_id,
            agent_id=initiating_agent_id,
            invocation_id=request.invocation_id,
            payload=request.payload,
            expected_outcome=request.expected_outcome,
            risk_score=request.risk_score,
            correlation_id=request.correlation_id,
            expires_in_seconds=request.expires_in_seconds,
        )

        existing_stmt = select(Action).where(
            Action.tenant_id == tenant_id,
            Action.idempotency_key == request.idempotency_key,
        )
        res = await self.db.execute(existing_stmt)
        existing = res.scalar_one_or_none()

        if existing is not None:
            # Replay authorization: agent cannot replay another agent's action
            if principal.principal_type == "agent" and existing.agent_id != initiating_agent_id:
                raise AuthorizationError(
                    f"Idempotent replay rejected: action was created by agent {existing.agent_id}, "
                    f"cannot be replayed by agent {initiating_agent_id}"
                )
            if existing.fingerprint_version == FINGERPRINT_VERSION_V1:
                self._validate_legacy_replay(existing, request, initiating_agent_id)
            else:
                if existing.request_fingerprint != fingerprint:
                    logger.warning(
                        "Idempotency conflict for tenant %s key '%s': stored fingerprint %s != incoming %s",
                        tenant_id,
                        request.idempotency_key,
                        existing.request_fingerprint,
                        fingerprint,
                    )
                    raise IdempotencyConflictError(
                        key=request.idempotency_key,
                        detail=(
                            f"Idempotency key '{request.idempotency_key}' was previously submitted "
                            "with different parameters or payload."
                        ),
                    )
            logger.info(
                "Idempotent replay for tenant %s action %s (key: %s)",
                tenant_id,
                existing.id,
                request.idempotency_key,
            )
            return existing, True

        # 7. Compute canonical wire payload digest and payload hash
        payload_bytes = json.dumps(request.payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        payload_hash = hashlib.sha256(payload_bytes).hexdigest()
        wire_digest = payload_hash

        # Compute sanitized payload and expected outcome for audit, safe database storage, and API inspection
        sanitized_payload = sanitize_payload(request.payload)
        sanitized_expected_outcome = sanitize_payload(request.expected_outcome)

        # 8. Initial status is strictly PROPOSED; authorization requires authoritative assertion
        initial_status = ActionStatus.PROPOSED.value
        expires_at = None
        if request.expires_in_seconds:
            expires_at = datetime.now(UTC) + timedelta(seconds=request.expires_in_seconds)

        action_id = uuid4()
        operation_id = uuid4()
        invocation_id = request.invocation_id or f"inv-{uuid4().hex[:12]}"
        correlation_id = request.correlation_id or f"corr-{uuid4().hex[:16]}"

        action = Action(
            id=action_id,
            tenant_id=tenant_id,
            environment_id=request.environment_id,
            agent_id=initiating_agent_id,
            idempotency_key=request.idempotency_key,
            invocation_id=invocation_id,
            operation_id=operation_id,
            action_type=request.action_type,
            target_system=request.target_system,
            status=initial_status,
            version=1,
            last_fencing_token=0,
            payload_hash=payload_hash,
            sanitized_payload=sanitized_payload,
            sanitized_expected_outcome=sanitized_expected_outcome,
            sanitizer_version=CURRENT_SANITIZER_VERSION,
            wire_payload_digest=wire_digest,
            expected_outcome=sanitized_expected_outcome,
            risk_score=request.risk_score,
            correlation_id=correlation_id,
            fingerprint_version=CURRENT_FINGERPRINT_VERSION,
            request_fingerprint=fingerprint,
            authorization_ref=None,
            expires_at=expires_at,
        )

        outbox = DispatchOutbox(
            id=uuid4(),
            tenant_id=tenant_id,
            action_id=action_id,
            fencing_token=0,
            status=OutboxStatus.UNAUTHORIZED.value,
            retry_count=0,
            max_retries=3,
            next_attempt_after=datetime.now(UTC),
        )

        protected_payload = ProtectedDispatchPayload(
            tenant_id=tenant_id,
            action_id=action_id,
            raw_payload=request.payload,
            raw_expected_outcome=request.expected_outcome,
        )

        dispatch_gate = ActionDispatchGate(
            action_id=action_id,
            tenant_id=tenant_id,
            gate_state="IDLE",
            active_fencing_token=0,
            active_journal_id=None,
            active_proxy_id=None,
            gate_acquired_at=None,
            heartbeat_expires_at=None,
        )

        # Append pending audit event
        audit_event = PendingEvent(
            id=uuid4(),
            tenant_id=tenant_id,
            action_id=action_id,
            event_type="ACTION_PROPOSED",
            payload_hash=payload_hash,
            platform_signature=f"sha256:{fingerprint}",
        )

        try:
            # Savepoint for concurrent insert safety
            async with self.db.begin_nested():
                self.db.add(action)
                self.db.add(outbox)
                self.db.add(protected_payload)
                self.db.add(dispatch_gate)
                self.db.add(audit_event)
                await self.db.flush()
        except IntegrityError as err:
            logger.info(
                "Concurrent insert race detected for key '%s': %s",
                request.idempotency_key,
                str(err),
            )
            # Re-query existing action after conflict
            res = await self.db.execute(existing_stmt)
            existing = res.scalar_one_or_none()
            if existing is not None:
                if existing.fingerprint_version == FINGERPRINT_VERSION_V1:
                    self._validate_legacy_replay(existing, request, initiating_agent_id)
                elif existing.request_fingerprint != fingerprint:
                    raise IdempotencyConflictError(
                        key=request.idempotency_key,
                        detail="Concurrent submission with conflicting payload",
                    ) from err
                return existing, True
            raise

        logger.info(
            "Created action %s (status: %s, tenant: %s)",
            action.id,
            action.status,
            tenant_id,
        )
        return action, False

    def _validate_legacy_replay(
        self,
        existing: Action,
        request: ActionCreateRequest,
        initiating_agent_id: UUID,
    ) -> None:
        """Validate an idempotent replay against a legacy (v1) stored action.

        Legacy actions computed fingerprints from 5 fields:
        (action_type, target_system, environment_id, payload, expected_outcome).
        To prevent semantic divergence when replaying against legacy records,
        this method verifies:
        1. The legacy 5-field fingerprint matches the incoming request.
        2. The initiating agent identity matches the persisted action's agent_id.
        3. The risk_score matches the persisted action's risk_score.
        4. The invocation_id matches:
           - If provided in the request, it must equal existing.invocation_id.
           - If omitted in the request, existing.invocation_id must be autogenerated (inv-[hex]{12}).
             If existing.invocation_id was custom, omitting it is a mismatch.
        5. The correlation_id matches:
           - If provided in the request, it must equal existing.correlation_id.
           - If omitted in the request, existing.correlation_id must be autogenerated (corr-[hex]{16}).
             If existing.correlation_id was custom, omitting it is a mismatch.
        6. The expires_in_seconds TTL matches:
           - If request specifies expires_in_seconds, existing must have expires_at, and the implied TTL
             (expires_at - created_at) must match within clock tolerance (<= 2s).
           - If request omits expires_in_seconds, existing.expires_at must be None.

        If any condition fails or exact compatibility cannot safely be established,
        raises IdempotencyConflictError (HTTP 409) requiring a fresh idempotency key.
        """
        # 1. Verify legacy 5-field fingerprint
        if existing.sanitizer_version not in SUPPORTED_SANITIZER_VERSIONS:
            raise IdempotencyConflictError(
                key=request.idempotency_key,
                detail=(
                    f"Idempotency key '{request.idempotency_key}' was stored with unsupported "
                    f"sanitizer version {existing.sanitizer_version}."
                ),
            )

        clean_req_expected = sanitize_payload(request.expected_outcome)
        if (
            existing.sanitized_expected_outcome
            and existing.sanitized_expected_outcome != {}
            and existing.sanitized_expected_outcome != clean_req_expected
        ):
            logger.warning(
                "Legacy replay expected_outcome mismatch for key '%s'",
                request.idempotency_key,
            )
            raise IdempotencyConflictError(
                key=request.idempotency_key,
                detail=(
                    f"Idempotency key '{request.idempotency_key}' was previously submitted "
                    "with different expected outcome."
                ),
            )

        legacy_fp = compute_legacy_request_fingerprint(
            action_type=request.action_type,
            target_system=request.target_system,
            environment_id=request.environment_id,
            payload=request.payload,
            expected_outcome=request.expected_outcome,
        )
        if existing.request_fingerprint != legacy_fp:
            logger.warning(
                "Legacy idempotency conflict for tenant %s key '%s': legacy fp %s != stored %s",
                existing.tenant_id,
                request.idempotency_key,
                legacy_fp,
                existing.request_fingerprint,
            )
            raise IdempotencyConflictError(
                key=request.idempotency_key,
                detail=(
                    f"Idempotency key '{request.idempotency_key}' was previously submitted "
                    "with different parameters or payload."
                ),
            )

        # 2. Verify agent_id
        if existing.agent_id != initiating_agent_id:
            logger.warning(
                "Legacy replay agent_id mismatch for key '%s': existing %s != initiating %s",
                request.idempotency_key,
                existing.agent_id,
                initiating_agent_id,
            )
            raise IdempotencyConflictError(
                key=request.idempotency_key,
                detail=(
                    f"Idempotency key '{request.idempotency_key}' was previously submitted "
                    f"with agent {existing.agent_id}, but replay specifies {initiating_agent_id}."
                ),
            )

        # 3. Verify risk_score using exact normalized numeric comparison
        req_risk = normalize_numeric(request.risk_score)
        exist_risk = normalize_numeric(existing.risk_score)
        if req_risk != exist_risk:
            logger.warning(
                "Legacy replay risk_score mismatch for key '%s': existing %s != request %s",
                request.idempotency_key,
                existing.risk_score,
                request.risk_score,
            )
            raise IdempotencyConflictError(
                key=request.idempotency_key,
                detail=(
                    f"Idempotency key '{request.idempotency_key}' was previously submitted "
                    f"with risk_score {existing.risk_score}, but replay specifies {request.risk_score}."
                ),
            )

        # 4. Verify invocation_id
        if request.invocation_id is not None:
            if request.invocation_id.strip() != existing.invocation_id.strip():
                raise IdempotencyConflictError(
                    key=request.idempotency_key,
                    detail=(
                        f"Idempotency key '{request.idempotency_key}' was previously submitted "
                        f"with invocation_id '{existing.invocation_id}', but replay specifies '{request.invocation_id}'."
                    ),
                )
        else:
            # For legacy records without reliable provenance, omitting invocation_id cannot safely be proven
            # to be compatible, even if the stored value matches an auto-generated format.
            raise IdempotencyConflictError(
                key=request.idempotency_key,
                detail=(
                    f"Idempotency key '{request.idempotency_key}' belongs to a legacy record with stored "
                    f"invocation_id '{existing.invocation_id}'. Omitting invocation_id on replay cannot be safely "
                    "proven compatible; provide the matching invocation_id or submit with a fresh idempotency key."
                ),
            )

        # 5. Verify correlation_id
        if request.correlation_id is not None:
            if request.correlation_id.strip() != existing.correlation_id.strip():
                raise IdempotencyConflictError(
                    key=request.idempotency_key,
                    detail=(
                        f"Idempotency key '{request.idempotency_key}' was previously submitted "
                        f"with correlation_id '{existing.correlation_id}', but replay specifies '{request.correlation_id}'."
                    ),
                )
        else:
            # For legacy records without reliable provenance, omitting correlation_id cannot safely be proven
            # to be compatible, even if the stored value matches an auto-generated format.
            raise IdempotencyConflictError(
                key=request.idempotency_key,
                detail=(
                    f"Idempotency key '{request.idempotency_key}' belongs to a legacy record with stored "
                    f"correlation_id '{existing.correlation_id}'. Omitting correlation_id on replay cannot be safely "
                    "proven compatible; provide the matching correlation_id or submit with a fresh idempotency key."
                ),
            )

        # 6. Verify expires_in_seconds / expires_at
        if request.expires_in_seconds is not None:
            if existing.expires_at is None or existing.created_at is None:
                raise IdempotencyConflictError(
                    key=request.idempotency_key,
                    detail=(
                        f"Idempotency key '{request.idempotency_key}' was previously submitted "
                        f"without expiration, but replay specifies expires_in_seconds={request.expires_in_seconds}."
                    ),
                )
            persisted_delta = (existing.expires_at - existing.created_at).total_seconds()
            implied_ttl = round(persisted_delta)
            if (
                abs(persisted_delta - implied_ttl) > 0.25
                or request.expires_in_seconds != implied_ttl
            ):
                raise IdempotencyConflictError(
                    key=request.idempotency_key,
                    detail=(
                        f"Idempotency key '{request.idempotency_key}' was previously submitted "
                        f"with TTL ~{implied_ttl}s, but replay specifies expires_in_seconds={request.expires_in_seconds}."
                    ),
                )
        else:
            if existing.expires_at is not None:
                raise IdempotencyConflictError(
                    key=request.idempotency_key,
                    detail=(
                        f"Idempotency key '{request.idempotency_key}' was previously submitted "
                        "with an expiration, which cannot be omitted on replay."
                    ),
                )

    async def get_action(self, tenant_id: UUID, action_id: UUID) -> Action:
        """Retrieve an action by ID scoped to tenant."""
        stmt = select(Action).where(
            Action.tenant_id == tenant_id,
            Action.id == action_id,
        )
        res = await self.db.execute(stmt)
        action = res.scalar_one_or_none()
        if action is None:
            raise ActionNotFoundError(str(action_id))
        return action

    async def authorize_action(
        self,
        tenant_id: UUID,
        action_id: UUID,
        auth_token: str,
        caller_principal: AuthenticatedPrincipal | None = None,
    ) -> Action:
        """Authoritatively authorize a proposed action execution using M1 cryptographic verification.

        Validates assertion signature, expiry, tenant boundary, operation digest, and nonce replay protection.
        Transitions action to AUTHORIZED and activates dispatch outbox item to PENDING.
        """
        now = datetime.now(UTC)
        caller_id = caller_principal.principal_id if caller_principal else "unknown"
        logger.info(
            "Authorizing action %s for tenant %s (requested by principal %s)",
            action_id,
            tenant_id,
            caller_id,
        )
        stmt = (
            select(Action)
            .where(
                Action.tenant_id == tenant_id,
                Action.id == action_id,
            )
            .with_for_update()
        )
        res = await self.db.execute(stmt)
        action = res.scalar_one_or_none()
        if action is None:
            raise ActionNotFoundError(str(action_id))

        if action.status != ActionStatus.PROPOSED.value:
            raise InvalidStateTransitionError(
                current_status=action.status,
                target_status=ActionStatus.AUTHORIZED.value,
                action_id=str(action_id),
            )

        if action.expires_at and action.expires_at <= now:
            action.status = ActionStatus.EXPIRED.value
            await self.db.flush()
            raise DispatchGateError(str(action_id), "Action execution window has expired")

        # Compute canonical operation digest matching database verifier
        operation_params = {
            "action_id": action.id,
            "action_type": action.action_type,
            "request_fingerprint": action.request_fingerprint,
            "target_system": action.target_system,
            "tenant_id": action.tenant_id,
        }
        expected_digest = compute_operation_digest("authorize_action", operation_params)

        # Authoritative PostgreSQL verification and evidence recording via trusted database function:
        # Validates HMAC cryptographic assertion, expiry, replay, tenant boundary, active admin caller,
        # recomputes canonical digest from the database row, checks identity.consumed_assertion_nonces,
        # and atomically inserts immutable evidence into execution.authorization_evidence.
        try:
            record_res = await self.db.execute(
                text(
                    "SELECT execution.record_authorization_evidence("
                    ":tenant_id, :action_id, :token, :digest"
                    ")"
                ),
                {
                    "tenant_id": tenant_id,
                    "action_id": action_id,
                    "token": auth_token,
                    "digest": expected_digest,
                },
            )
            auth_ref = str(record_res.scalar_one())
        except Exception as err:
            logger.warning(
                "Authorization assertion verification failed for action %s: %s",
                action_id,
                str(err),
            )
            raise AuthorizationError(f"Action authorization rejected: {str(err)}") from err

        action.authorization_ref = auth_ref
        action.status = ActionStatus.AUTHORIZED.value
        action.version = action.version + 1
        action.updated_at = now

        # Activate outbox record to PENDING
        outbox_stmt = (
            select(DispatchOutbox)
            .where(
                DispatchOutbox.tenant_id == tenant_id,
                DispatchOutbox.action_id == action_id,
            )
            .with_for_update()
        )
        outbox_res = await self.db.execute(outbox_stmt)
        outbox = outbox_res.scalar_one_or_none()
        if outbox:
            outbox.status = OutboxStatus.PENDING.value
            outbox.updated_at = now

        # Append audit event
        auth_event = PendingEvent(
            id=uuid4(),
            tenant_id=tenant_id,
            action_id=action_id,
            event_type="ACTION_AUTHORIZED",
            payload_hash=action.payload_hash,
            platform_signature=f"sha256:{action.request_fingerprint}",
        )
        self.db.add(auth_event)

        await self.db.flush()
        logger.info(
            "Action %s authoritatively authorized for tenant %s (auth_ref: %s)",
            action_id,
            tenant_id,
            auth_ref,
        )
        return action

    async def transition_action_state(
        self,
        tenant_id: UUID,
        action_id: UUID,
        target_status: str,
        expected_version: int,
        reason: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> Action:
        """Perform atomic optimistic-locking state transition on action.

        Callers may strictly transition an action to CANCELLED only, provided the action
        remains in a cancellable state (PROPOSED, AUTHORIZED, QUEUED).
        Transitions to operational or result states (AUTHORIZED, QUEUED, DISPATCHING,
        DISPATCHED, AWAITING_VERIFICATION, SUCCEEDED, FAILED, UNKNOWN) are strictly rejected.
        """
        now = datetime.now(UTC)
        stmt = (
            select(Action)
            .where(
                Action.tenant_id == tenant_id,
                Action.id == action_id,
            )
            .with_for_update()
        )
        res = await self.db.execute(stmt)
        action = res.scalar_one_or_none()
        if action is None:
            raise ActionNotFoundError(str(action_id))

        if target_status != ActionStatus.CANCELLED.value:
            raise InvalidStateTransitionError(
                current_status=action.status,
                target_status=target_status,
                action_id=str(action_id),
                detail=(
                    f"Generic transitions endpoint strictly permits cancellation ('{ActionStatus.CANCELLED.value}'). "
                    f"Setting operational or execution-result states ('{target_status}') is prohibited."
                ),
            )

        if action.status not in (
            ActionStatus.PROPOSED.value,
            ActionStatus.AUTHORIZED.value,
            ActionStatus.QUEUED.value,
        ):
            raise InvalidStateTransitionError(
                current_status=action.status,
                target_status=target_status,
                action_id=str(action_id),
                detail=f"Action in state '{action.status}' cannot be cancelled.",
            )

        if action.version != expected_version:
            raise InvalidStateTransitionError(
                current_status=action.status,
                target_status=target_status,
                action_id=str(action_id),
            )

        validate_state_transition(
            current=action.status,
            target=target_status,
            action_id=str(action_id),
        )

        action.status = target_status
        action.version = action.version + 1
        action.updated_at = now
        if metadata:
            curr = dict(action.failure_metadata or {})
            curr.update(sanitize_payload(metadata))
            action.failure_metadata = curr
        if reason:
            action.error_summary = sanitize_text(reason)

        # Keep outbox synchronized
        outbox_stmt = (
            select(DispatchOutbox)
            .where(
                DispatchOutbox.tenant_id == tenant_id,
                DispatchOutbox.action_id == action_id,
            )
            .with_for_update()
        )
        outbox_res = await self.db.execute(outbox_stmt)
        outbox = outbox_res.scalar_one_or_none()
        if outbox:
            outbox.status = OutboxStatus.FAILED.value
            clean_reason = sanitize_text(reason) if reason else None
            outbox.error_summary = (
                f"Action cancelled: {clean_reason}" if clean_reason else "Action cancelled"
            )
            outbox.updated_at = now

        await self.db.flush()
        return action

    async def cancel_action(
        self,
        tenant_id: UUID,
        action_id: UUID,
        expected_version: int,
        reason: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> Action:
        """Cancel an action in a cancellable state with sanitized reason and metadata."""
        return await self.transition_action_state(
            tenant_id=tenant_id,
            action_id=action_id,
            target_status=ActionStatus.CANCELLED.value,
            expected_version=expected_version,
            reason=reason,
            metadata=metadata,
        )

    async def acquire_worker_lease(
        self,
        tenant_id: UUID,
        action_id: UUID,
        worker_id: str,
        lease_duration_seconds: int = 30,
        worker_instance_id: str | None = None,
    ) -> tuple[Action, int]:
        """Acquire or take over worker lease using monotonic fencing tokens.

        Records both authenticated agent identity (worker_id) and unique worker process
        instance identity (worker_instance_id).
        A different worker instance belonging to the same agent cannot acquire an active lease.
        Expired leases follow safe takeover policy requiring monotonic fencing advancement.

        Returns (action, fencing_token).
        """
        now = datetime.now(UTC)
        stmt = (
            select(Action)
            .where(
                Action.tenant_id == tenant_id,
                Action.id == action_id,
            )
            .with_for_update()
        )
        res = await self.db.execute(stmt)
        action = res.scalar_one_or_none()
        if action is None:
            raise ActionNotFoundError(str(action_id))

        # Check action expiration
        if action.expires_at and action.expires_at <= now:
            action.status = ActionStatus.EXPIRED.value
            await self.db.flush()
            raise DispatchGateError(str(action_id), "Action execution window has expired")

        # Lease eligibility check
        eligible_statuses = {
            ActionStatus.AUTHORIZED.value,
            ActionStatus.QUEUED.value,
            ActionStatus.DISPATCHING.value,
        }
        if action.status not in eligible_statuses:
            raise InvalidStateTransitionError(
                current_status=action.status,
                target_status=ActionStatus.DISPATCHING.value,
                action_id=str(action_id),
            )

        resolved_instance_id = validate_worker_instance_id(worker_instance_id)
        is_takeover = False
        prev_worker_instance = action.worker_instance_id
        prev_worker_agent = action.worker_id

        # Check existing active lease
        if action.status == ActionStatus.DISPATCHING.value:
            if action.lease_expires_at is None:
                # Missing lease expiry in DISPATCHING:
                # An action in DISPATCHING without an authoritative lease expiry represents
                # an inconsistent lease state. It cannot be acquired, taken over, or renewed
                # without verified expiration, and must be resolved through recovery quarantine.
                logger.warning(
                    "Rejected lease acquisition on action %s: action is DISPATCHING but has NULL lease_expires_at",
                    action_id,
                )
                raise InconsistentLeaseStateError(
                    action_id=str(action_id),
                    detail=(
                        f"Action '{action_id}' is in DISPATCHING with missing (NULL) lease expiry; "
                        "cannot acquire or take over lease without verified expiration. "
                        "Action must be quarantined through recovery reconciliation."
                    ),
                )
            elif action.lease_expires_at > now:
                # Active lease: reject if legacy NULL instance, or if different agent, or if different instance
                if action.worker_instance_id is None:
                    raise LeaseConflictError(
                        action_id=str(action_id),
                        active_worker_id=f"agent '{action.worker_id}' (legacy unassigned instance)",
                    )
                if (
                    action.worker_id != worker_id
                    or action.worker_instance_id != resolved_instance_id
                ):
                    raise LeaseConflictError(
                        action_id=str(action_id),
                        active_worker_id=f"worker instance '{action.worker_instance_id}' (agent '{action.worker_id}')",
                    )
            else:
                # action.lease_expires_at <= now:
                # Safe takeover policy for expired leases:
                # When lease is expired (including legacy NULL instance leases),
                # an authorized worker instance can take over the lease.
                # Must advance monotonic fencing token to fence out the previous holder.
                is_takeover = True

        # Monotonically increment fencing token
        token_res = await self.db.execute(
            text("SELECT execution.next_fencing_token(:counter_name)"),
            {"counter_name": f"action:{action_id}"},
        )
        new_token = token_res.scalar_one()

        # Coordinate fence advancement with durable dispatch gate (DEC-17)
        from proofrail.egress.protocol import tx_register_fence_gate_check

        await tx_register_fence_gate_check(self.db, action_id, new_token)

        lease_until = now + timedelta(seconds=lease_duration_seconds)
        action.worker_id = worker_id
        action.worker_instance_id = resolved_instance_id
        action.lease_expires_at = lease_until
        action.last_fencing_token = new_token
        action.status = ActionStatus.DISPATCHING.value
        action.version = action.version + 1

        # Synchronize outbox
        outbox_stmt = select(DispatchOutbox).where(
            DispatchOutbox.tenant_id == tenant_id,
            DispatchOutbox.action_id == action_id,
        )
        outbox_res = await self.db.execute(outbox_stmt)
        outbox = outbox_res.scalar_one_or_none()
        if outbox:
            outbox.status = OutboxStatus.DISPATCHING.value
            outbox.fencing_token = new_token

        if is_takeover:
            takeover_event = PendingEvent(
                id=uuid4(),
                tenant_id=tenant_id,
                action_id=action_id,
                event_type="LEASE_EXPIRED_TAKEOVER",
                payload_hash=action.payload_hash,
                platform_signature=f"fencing:{new_token}:prev:{action.last_fencing_token}",
            )
            self.db.add(takeover_event)
            logger.info(
                "Worker instance %s (agent %s) took over expired lease on action %s "
                "(previous instance %s, previous agent %s) with new fencing token %d",
                resolved_instance_id,
                worker_id,
                action_id,
                prev_worker_instance,
                prev_worker_agent,
                new_token,
            )
        else:
            logger.info(
                "Worker instance %s (agent %s) acquired lease on action %s with fencing token %d until %s",
                resolved_instance_id,
                worker_id,
                action_id,
                new_token,
                lease_until,
            )

        await self.db.flush()
        return action, new_token

    async def renew_worker_lease(
        self,
        tenant_id: UUID,
        action_id: UUID,
        worker_id: str,
        fencing_token: int,
        lease_duration_seconds: int = 30,
        worker_instance_id: str | None = None,
    ) -> Action:
        """Renew active worker lease (heartbeat)."""
        now = datetime.now(UTC)
        stmt = (
            select(Action)
            .where(
                Action.tenant_id == tenant_id,
                Action.id == action_id,
            )
            .with_for_update()
        )
        res = await self.db.execute(stmt)
        action = res.scalar_one_or_none()
        if action is None:
            raise ActionNotFoundError(str(action_id))

        resolved_instance_id = validate_worker_instance_id(worker_instance_id)

        if action.worker_id != worker_id:
            raise StaleWorkerError(
                worker_id=worker_id,
                action_id=str(action_id),
                reason=f"Lease is currently held by agent '{action.worker_id}'",
            )

        if action.worker_instance_id is None:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason="Action lease has unassigned (NULL) worker instance identity and cannot be renewed; must undergo recovery or expired takeover",
            )

        if action.worker_instance_id != resolved_instance_id:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason=f"Lease is held by worker instance '{action.worker_instance_id}', not '{resolved_instance_id}'",
            )

        if action.last_fencing_token != fencing_token:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason=f"Fencing token {fencing_token} is obsolete. Active token is {action.last_fencing_token}",
            )

        if action.lease_expires_at is None:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason="Action lease has unassigned (NULL) lease expiry; cannot renew",
            )

        if action.lease_expires_at <= now:
            raise LeaseExpiredError(
                action_id=str(action_id),
                worker_id=resolved_instance_id,
            )

        action.lease_expires_at = now + timedelta(seconds=lease_duration_seconds)
        action.version = action.version + 1
        await self.db.flush()
        return action

    async def release_worker_lease(
        self,
        tenant_id: UUID,
        action_id: UUID,
        worker_id: str,
        fencing_token: int,
        target_status: str = ActionStatus.QUEUED.value,
        reason: str | None = None,
        worker_instance_id: str | None = None,
    ) -> Action:
        """Voluntarily release worker lease and return action to QUEUED status.

        Worker lease release strictly permits returning to QUEUED only.
        Terminal outcomes (SUCCEEDED, FAILED, UNKNOWN) or cancellations must be reported
        through dedicated dispatch-outcome or authorized lifecycle endpoints.
        """
        stmt = (
            select(Action)
            .where(
                Action.tenant_id == tenant_id,
                Action.id == action_id,
            )
            .with_for_update()
        )
        res = await self.db.execute(stmt)
        action = res.scalar_one_or_none()
        if action is None:
            raise ActionNotFoundError(str(action_id))

        if target_status != ActionStatus.QUEUED.value:
            raise InvalidStateTransitionError(
                current_status=action.status,
                target_status=target_status,
                action_id=str(action_id),
                detail=(
                    f"Worker lease release strictly permits returning to '{ActionStatus.QUEUED.value}'. "
                    f"Terminal or operational outcomes ('{target_status}') must be reported via dedicated dispatch-outcome endpoints."
                ),
            )

        resolved_instance_id = validate_worker_instance_id(worker_instance_id)

        if action.worker_id != worker_id:
            raise StaleWorkerError(
                worker_id=worker_id,
                action_id=str(action_id),
                reason=f"Cannot release lease owned by agent '{action.worker_id}'",
            )

        if action.worker_instance_id is None:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason="Cannot release lease with unassigned (NULL) worker instance identity",
            )

        if action.worker_instance_id != resolved_instance_id:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason=f"Cannot release lease owned by worker instance '{action.worker_instance_id}'",
            )

        if action.last_fencing_token != fencing_token:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason=f"Cannot release lease with obsolete token {fencing_token}",
            )

        validate_state_transition(
            current=action.status,
            target=ActionStatus.QUEUED.value,
            action_id=str(action_id),
        )

        now = datetime.now(UTC)
        action.worker_id = None
        action.worker_instance_id = None
        action.lease_expires_at = None
        action.status = ActionStatus.QUEUED.value
        action.version = action.version + 1
        action.updated_at = now
        if reason:
            action.error_summary = sanitize_text(reason)

        outbox_stmt = (
            select(DispatchOutbox)
            .where(
                DispatchOutbox.tenant_id == tenant_id,
                DispatchOutbox.action_id == action_id,
            )
            .with_for_update()
        )
        outbox_res = await self.db.execute(outbox_stmt)
        outbox = outbox_res.scalar_one_or_none()
        if outbox:
            outbox.status = OutboxStatus.PENDING.value
            outbox.updated_at = now

        await self.db.flush()
        return action

    async def verify_dispatch_eligibility(
        self,
        tenant_id: UUID,
        action_id: UUID,
        worker_id: str,
        fencing_token: int,
        worker_instance_id: str | None = None,
    ) -> tuple[bool, str]:
        """Central fail-closed gate validating action eligibility for outbound dispatch.

        Enforces all 12 authoritative database boundary conditions with pessimistic row locking.
        NOTE: This gate validates database dispatch authorization and fencing invariants.
        It does not itself execute network side-effects; the Milestone 3 Egress Boundary
        enforces immutable wire validation at the physical transmission point.

        Returns (is_eligible, reason).
        """
        now = datetime.now(UTC)

        # 1. Action exists in authenticated tenant (locked with FOR UPDATE)
        stmt = (
            select(Action)
            .where(
                Action.tenant_id == tenant_id,
                Action.id == action_id,
            )
            .with_for_update()
        )
        res = await self.db.execute(stmt)
        action = res.scalar_one_or_none()
        if action is None:
            return False, f"Action {action_id} not found in tenant boundary"

        # 2. Action has valid authoritative authorization reference
        if not action.authorization_ref or not action.authorization_ref.strip():
            return False, f"Action {action_id} lacks authoritative authorization reference"

        # Re-compute canonical operation digest for authorize_action on this action
        operation_params = {
            "action_id": action.id,
            "action_type": action.action_type,
            "request_fingerprint": action.request_fingerprint,
            "target_system": action.target_system,
            "tenant_id": action.tenant_id,
        }
        expected_digest = compute_operation_digest("authorize_action", operation_params)

        # Authoritatively verify authorization evidence
        evidence_stmt = select(AuthorizationEvidence).where(
            AuthorizationEvidence.reference == action.authorization_ref,
            AuthorizationEvidence.tenant_id == tenant_id,
            AuthorizationEvidence.action_id == action_id,
        )
        ev_res = await self.db.execute(evidence_stmt)
        auth_ev = ev_res.scalar_one_or_none()
        if auth_ev is None:
            return (
                False,
                f"Action {action_id} authorization reference '{action.authorization_ref}' "
                "has no valid authorization evidence in tenant boundary",
            )

        if auth_ev.operation_digest != expected_digest:
            return (
                False,
                f"Action {action_id} authorization reference digest mismatch: "
                f"expected {expected_digest}, recorded {auth_ev.operation_digest}",
            )

        # Verify authorizer principal remains active with admin role
        user_stmt = (
            select(User)
            .join(TenantMembership, TenantMembership.user_id == User.id)
            .where(
                User.id == auth_ev.caller_id,
                User.is_active.is_(True),
                TenantMembership.tenant_id == tenant_id,
                TenantMembership.status == "active",
                TenantMembership.role.in_(["admin", "org_admin"]),
            )
        )
        user_res = await self.db.execute(user_stmt)
        caller_admin = user_res.scalar_one_or_none()
        if not caller_admin:
            org_stmt = select(User).where(
                User.id == auth_ev.caller_id,
                User.is_active.is_(True),
                User.role == "org_admin",
            )
            org_res = await self.db.execute(org_stmt)
            if not org_res.scalar_one_or_none():
                return (
                    False,
                    f"Action {action_id} authorizer principal {auth_ev.caller_id} "
                    "is no longer an active administrator",
                )

        # 3. Action is in an eligible lifecycle state (AUTHORIZED, QUEUED, DISPATCHING)
        if action.status not in (
            ActionStatus.AUTHORIZED.value,
            ActionStatus.QUEUED.value,
            ActionStatus.DISPATCHING.value,
        ):
            return (
                False,
                f"Action {action_id} lifecycle state '{action.status}' is ineligible for dispatch",
            )

        # 4. Action is not expired
        if action.expires_at is not None and action.expires_at <= now:
            return (
                False,
                f"Action {action_id} execution window expired at {action.expires_at.isoformat()}",
            )

        # 5. Authenticated worker owns active lease and valid instance identity
        try:
            validated_instance_id = validate_worker_instance_id(worker_instance_id)
        except WorkerInstanceIdentityError as err:
            return False, f"Invalid worker instance identity: {err.message}"

        if action.worker_id != worker_id:
            return (
                False,
                f"Worker agent '{worker_id}' does not hold active lease (currently held by '{action.worker_id}')",
            )
        if action.worker_instance_id is None:
            return (
                False,
                f"Action {action_id} lease has unassigned (NULL) worker instance identity; cannot pass dispatch gate",
            )
        if action.worker_instance_id != validated_instance_id:
            return (
                False,
                f"Worker instance '{validated_instance_id}' does not hold active lease (currently held by '{action.worker_instance_id}')",
            )

        # 6. Fencing token matches action
        if action.last_fencing_token != fencing_token:
            return (
                False,
                f"Fencing token {fencing_token} does not match active token {action.last_fencing_token}",
            )

        # 7. Lease has not expired
        if action.lease_expires_at is None or action.lease_expires_at <= now:
            return (
                False,
                f"Worker lease expired or unassigned (expires: {action.lease_expires_at})",
            )

        # 8. Exactly one corresponding outbox record exists (locked with FOR UPDATE)
        outbox_stmt = (
            select(DispatchOutbox)
            .where(
                DispatchOutbox.tenant_id == tenant_id,
                DispatchOutbox.action_id == action_id,
            )
            .with_for_update()
        )
        outbox_res = await self.db.execute(outbox_stmt)
        outbox_items = outbox_res.scalars().all()
        if len(outbox_items) == 0:
            return False, f"Missing dispatch outbox intent for action {action_id}"
        if len(outbox_items) > 1:
            return (
                False,
                f"Integrity violation: multiple outbox records ({len(outbox_items)}) found for action {action_id}",
            )
        outbox = outbox_items[0]

        # 9. Outbox status is eligible for dispatch (PENDING or DISPATCHING)
        if outbox.status not in (
            OutboxStatus.PENDING.value,
            OutboxStatus.DISPATCHING.value,
        ):
            return (
                False,
                f"Dispatch outbox status '{outbox.status}' is ineligible for dispatch",
            )

        # 10. Outbox tenant and action IDs match the action
        if outbox.tenant_id != action.tenant_id or outbox.action_id != action.id:
            return False, "Outbox relational keys mismatch action boundary"

        # 11. Outbox fencing token matches the current action fencing token (when leased)
        if (
            action.status == ActionStatus.DISPATCHING.value
            or outbox.status == OutboxStatus.DISPATCHING.value
        ):
            if outbox.fencing_token != action.last_fencing_token:
                return (
                    False,
                    f"Outbox fencing token {outbox.fencing_token} does not match action token {action.last_fencing_token}",
                )

        # 12. No terminal, cancelled, failed, or ambiguous condition exists
        if action.status in (
            ActionStatus.SUCCEEDED.value,
            ActionStatus.FAILED.value,
            ActionStatus.UNKNOWN.value,
            ActionStatus.CANCELLED.value,
            ActionStatus.EXPIRED.value,
        ):
            return False, f"Action {action_id} is in terminal/quarantined state '{action.status}'"

        if outbox.status in (
            OutboxStatus.PROCESSED.value,
            OutboxStatus.FAILED.value,
            OutboxStatus.AMBIGUOUS.value,
            OutboxStatus.UNAUTHORIZED.value,
        ):
            return False, f"Outbox is in terminal/ineligible state '{outbox.status}'"

        return True, "Eligible"

    async def record_dispatch_outcome(
        self,
        tenant_id: UUID,
        action_id: UUID,
        worker_id: str,
        fencing_token: int,
        outcome: str,
        http_status_code: int | None = None,
        response_payload: dict[str, Any] | None = None,
        error_message: str | None = None,
        latency_ms: int = 0,
        wire_payload_digest: str | None = None,
        worker_instance_id: str | None = None,
    ) -> Action:
        """Record external execution outcome with lease validation and ambiguous outcome isolation."""
        now = datetime.now(UTC)
        stmt = (
            select(Action)
            .where(
                Action.tenant_id == tenant_id,
                Action.id == action_id,
            )
            .with_for_update()
        )
        res = await self.db.execute(stmt)
        action = res.scalar_one_or_none()
        if action is None:
            raise ActionNotFoundError(str(action_id))

        resolved_instance_id = validate_worker_instance_id(worker_instance_id)

        if action.worker_id != worker_id:
            raise StaleWorkerError(
                worker_id=worker_id,
                action_id=str(action_id),
                reason=f"Worker agent '{worker_id}' does not own active lease (held by '{action.worker_id}')",
            )

        if action.worker_instance_id is None:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason="Cannot record outcome for action with unassigned (NULL) worker instance identity",
            )

        if action.worker_instance_id != resolved_instance_id:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason=f"Worker instance '{resolved_instance_id}' does not own active lease (held by '{action.worker_instance_id}')",
            )

        if action.last_fencing_token != fencing_token:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason=f"Fencing token {fencing_token} is obsolete",
            )

        if action.lease_expires_at is None:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason="Action lease has unassigned (NULL) lease expiry; cannot renew",
            )

        if action.lease_expires_at <= now:
            raise LeaseExpiredError(
                action_id=str(action_id),
                worker_id=resolved_instance_id,
            )

        # Count prior attempts
        attempts_stmt = select(ActionAttempt).where(
            ActionAttempt.tenant_id == tenant_id,
            ActionAttempt.action_id == action_id,
        )
        attempts_res = await self.db.execute(attempts_stmt)
        prior_attempts = attempts_res.scalars().all()
        attempt_number = len(prior_attempts) + 1

        digest = wire_payload_digest or action.wire_payload_digest

        clean_response = (
            sanitize_payload(response_payload) if response_payload is not None else None
        )
        clean_error = sanitize_text(error_message) if error_message is not None else None

        attempt = ActionAttempt(
            id=uuid4(),
            tenant_id=tenant_id,
            action_id=action_id,
            attempt_number=attempt_number,
            worker_instance_id=resolved_instance_id,
            fencing_token=fencing_token,
            status=outcome,
            http_status_code=http_status_code,
            sanitizer_version=1,
            sanitized_response=clean_response,
            error_message=clean_error,
            latency_ms=latency_ms,
            wire_payload_digest=digest,
            started_at=now,
            completed_at=now,
        )
        self.db.add(attempt)

        # Synchronize outbox
        outbox_stmt = select(DispatchOutbox).where(
            DispatchOutbox.tenant_id == tenant_id,
            DispatchOutbox.action_id == action_id,
        )
        outbox_res = await self.db.execute(outbox_stmt)
        outbox = outbox_res.scalar_one_or_none()

        if outcome == "SUCCEEDED":
            action.status = ActionStatus.SUCCEEDED.value
            action.completed_at = now
            if outbox:
                outbox.status = OutboxStatus.PROCESSED.value
                outbox.updated_at = now
        elif outcome == "FAILED":
            action.status = ActionStatus.FAILED.value
            action.completed_at = now
            action.error_summary = clean_error
            if outbox:
                outbox.status = OutboxStatus.FAILED.value
                outbox.error_summary = clean_error
                outbox.updated_at = now
        elif outcome == "UNKNOWN":
            action.status = ActionStatus.UNKNOWN.value
            action.error_summary = (
                f"Ambiguous dispatch outcome: {clean_error or 'Uncertain response/timeout'}"
            )
            if outbox:
                # Quarantined in AMBIGUOUS - NO automatic retries permitted
                outbox.status = OutboxStatus.AMBIGUOUS.value
                outbox.error_summary = clean_error
                outbox.updated_at = now

            # Emit evidence pending event for audit tracking
            ambiguous_event = PendingEvent(
                id=uuid4(),
                tenant_id=tenant_id,
                action_id=action_id,
                event_type="DISPATCH_OUTCOME_AMBIGUOUS",
                payload_hash=action.payload_hash,
                platform_signature=f"sha256:{action.request_fingerprint}",
            )
            self.db.add(ambiguous_event)
        else:
            raise InvalidStateTransitionError(action.status, outcome, str(action_id))

        # Clear active worker lease
        action.worker_id = None
        action.worker_instance_id = None
        action.lease_expires_at = None
        action.version = action.version + 1

        await self.db.flush()
        logger.info(
            "Recorded dispatch outcome '%s' for action %s (attempt #%d)",
            outcome,
            action_id,
            attempt_number,
        )
        return action

    async def poll_pending_outbox_items(
        self,
        tenant_id: UUID,
        limit: int = 10,
        for_update: bool = False,
    ) -> list[DispatchOutbox]:
        """Poll eligible pending dispatch outbox items with strict action lifecycle consistency."""
        now = datetime.now(UTC)
        stmt = (
            select(DispatchOutbox)
            .join(
                Action,
                (DispatchOutbox.tenant_id == Action.tenant_id)
                & (DispatchOutbox.action_id == Action.id),
            )
            .where(
                DispatchOutbox.tenant_id == tenant_id,
                DispatchOutbox.status == OutboxStatus.PENDING.value,
                Action.status.in_([ActionStatus.AUTHORIZED.value, ActionStatus.QUEUED.value]),
                (Action.expires_at.is_(None) | (Action.expires_at > now)),
                DispatchOutbox.next_attempt_after <= now,
            )
            .order_by(DispatchOutbox.next_attempt_after.asc())
            .limit(limit)
        )
        if for_update:
            stmt = stmt.with_for_update(of=DispatchOutbox, skip_locked=True)
        res = await self.db.execute(stmt)
        return list(res.scalars().all())

    async def recover_expired_leases(
        self,
        tenant_id: UUID | None = None,
        action_id: UUID | None = None,
        batch_size: int = 50,
    ) -> list[Action]:
        """Recover actions stranded in DISPATCHING whose worker leases have expired.

        For each expired action:
        1. Selects actions in DISPATCHING where lease_expires_at <= current database time,
           locking them transactionally with FOR UPDATE SKIP LOCKED.
        2. Locks the corresponding DispatchOutbox record with FOR UPDATE.
        3. Quarantines the action by transitioning status to UNKNOWN (never automatically to QUEUED/PENDING).
        4. Quarantines the outbox entry by transitioning status to AMBIGUOUS.
        5. Clears worker ownership (worker_id = None) and lease expiry (lease_expires_at = None).
        6. Preserves fencing history: last_fencing_token is never decremented or reset.
        7. Records error summary and structured failure metadata describing expired lease.
        8. Emits a durable PendingEvent audit record (LEASE_EXPIRED_RECOVERED).
        9. Guarantees idempotent execution.

        Returns list of recovered Action instances.
        """
        now = datetime.now(UTC)
        if tenant_id is not None:
            await set_session_tenant_context(self.db, tenant_id)

        stmt = (
            select(Action)
            .where(
                Action.status == ActionStatus.DISPATCHING.value,
                or_(
                    Action.lease_expires_at.is_(None),
                    Action.lease_expires_at <= func.clock_timestamp(),
                ),
            )
            .order_by(Action.lease_expires_at.asc().nulls_first())
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        )
        if tenant_id is not None:
            stmt = stmt.where(Action.tenant_id == tenant_id)
        if action_id is not None:
            stmt = stmt.where(Action.id == action_id)

        res = await self.db.execute(stmt)
        expired_actions = list(res.scalars().all())

        if not expired_actions and action_id is not None:
            # Idempotency check: if action already in UNKNOWN, return it
            check_stmt = select(Action).where(Action.id == action_id)
            if tenant_id is not None:
                check_stmt = check_stmt.where(Action.tenant_id == tenant_id)
            check_res = await self.db.execute(check_stmt)
            existing = check_res.scalar_one_or_none()
            if existing is not None and existing.status == ActionStatus.UNKNOWN.value:
                return [existing]
            return []

        recovered: list[Action] = []
        for action in expired_actions:
            # Lock outbox record
            outbox_stmt = (
                select(DispatchOutbox)
                .where(
                    DispatchOutbox.tenant_id == action.tenant_id,
                    DispatchOutbox.action_id == action.id,
                )
                .with_for_update()
            )
            outbox_res = await self.db.execute(outbox_stmt)
            outbox = outbox_res.scalar_one_or_none()

            previous_worker_id = action.worker_id
            previous_worker_instance_id = action.worker_instance_id
            previous_lease_expires_at = action.lease_expires_at

            validate_state_transition(
                current=action.status,
                target=ActionStatus.UNKNOWN.value,
                action_id=str(action.id),
            )

            action.status = ActionStatus.UNKNOWN.value
            action.worker_id = None
            action.worker_instance_id = None
            action.lease_expires_at = None
            action.version = action.version + 1
            action.updated_at = now

            if previous_lease_expires_at is None:
                recovery_reason = "MISSING_LEASE_EXPIRY_DISPATCHING"
                reason = (
                    f"Action stranded in DISPATCHING with missing (NULL) lease expiry "
                    f"(worker: '{previous_worker_id or 'unknown'}', "
                    f"instance: '{previous_worker_instance_id or 'unknown'}'); "
                    "quarantined in UNKNOWN for trusted reconciliation"
                )
            else:
                recovery_reason = "LEASE_EXPIRED_DISPATCHING"
                reason = (
                    f"Worker lease expired while in DISPATCHING (worker: '{previous_worker_id or 'unknown'}', "
                    f"instance: '{previous_worker_instance_id or 'unknown'}', "
                    f"expired at: '{previous_lease_expires_at}'); quarantined in UNKNOWN for reconciliation"
                )
            clean_reason = sanitize_text(reason)
            action.error_summary = clean_reason

            curr_meta = dict(action.failure_metadata or {})
            curr_meta.update(
                {
                    "recovery_reason": recovery_reason,
                    "expired_worker_id": str(previous_worker_id) if previous_worker_id else None,
                    "expired_worker_instance_id": str(previous_worker_instance_id)
                    if previous_worker_instance_id
                    else None,
                    "lease_expired_at": previous_lease_expires_at.isoformat()
                    if previous_lease_expires_at
                    else None,
                    "recovered_at": now.isoformat(),
                    "fencing_token": action.last_fencing_token,
                }
            )
            action.failure_metadata = sanitize_payload(curr_meta)

            if outbox:
                outbox.status = OutboxStatus.AMBIGUOUS.value
                outbox.error_summary = sanitize_text(
                    f"Worker lease expired during dispatch (worker: '{previous_worker_id or 'unknown'}'); "
                    f"quarantined in AMBIGUOUS"
                )
                outbox.updated_at = now

            recovery_event = PendingEvent(
                id=uuid4(),
                tenant_id=action.tenant_id,
                action_id=action.id,
                event_type="LEASE_EXPIRED_RECOVERED",
                payload_hash=action.payload_hash,
                platform_signature=f"sha256:{action.request_fingerprint}",
            )
            self.db.add(recovery_event)

            recovered.append(action)
            logger.warning(
                "Quarantined action %s in UNKNOWN (outbox AMBIGUOUS) due to expired worker lease (tenant: %s, previous worker: %s, token: %s)",
                action.id,
                action.tenant_id,
                previous_worker_id,
                action.last_fencing_token,
            )

        if recovered:
            await self.db.flush()

        return recovered

    async def get_protected_dispatch_payload(
        self,
        tenant_id: UUID,
        action_id: UUID,
        worker_id: str,
        fencing_token: int,
        worker_instance_id: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve raw execution payload through the dedicated protected storage boundary.

        Enforces lease ownership, monotonic fencing token, and tenant isolation using the
        least-privilege dispatcher database role (proofrail_dispatcher).
        """
        now = datetime.now(UTC)

        # 1. Authoritatively verify lease and fencing ownership on the action
        stmt = (
            select(Action)
            .where(
                Action.tenant_id == tenant_id,
                Action.id == action_id,
            )
            .with_for_update()
        )
        res = await self.db.execute(stmt)
        action = res.scalar_one_or_none()
        if action is None:
            raise ActionNotFoundError(str(action_id))

        resolved_instance_id = validate_worker_instance_id(worker_instance_id)

        if action.status != ActionStatus.DISPATCHING.value:
            raise DispatchGateError(
                str(action_id),
                f"Action is in status '{action.status}', must be strictly '{ActionStatus.DISPATCHING.value}' to retrieve raw dispatch payload",
            )

        if action.worker_id != worker_id:
            raise StaleWorkerError(
                worker_id=worker_id,
                action_id=str(action_id),
                reason=f"Lease is currently held by agent '{action.worker_id}', not '{worker_id}'",
            )

        if action.worker_instance_id is None:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason="Action lease has unassigned (NULL) worker instance identity",
            )

        if action.worker_instance_id != resolved_instance_id:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason=f"Lease is held by worker instance '{action.worker_instance_id}', not '{resolved_instance_id}'",
            )

        if action.last_fencing_token != fencing_token:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason=f"Fencing token {fencing_token} is obsolete. Active token is {action.last_fencing_token}",
            )

        if action.lease_expires_at is None:
            raise StaleWorkerError(
                worker_id=resolved_instance_id,
                action_id=str(action_id),
                reason="Action lease has unassigned (NULL) lease expiry",
            )

        if action.lease_expires_at <= now:
            raise LeaseExpiredError(
                action_id=str(action_id),
                worker_id=resolved_instance_id,
            )

        # 2. Retrieve raw payload and raw expected outcome via dedicated dispatcher role under tenant RLS
        dispatcher_factory = get_dispatcher_session_factory()
        async with dispatcher_factory() as disp_session:
            await set_session_tenant_context(disp_session, tenant_id)
            payload_stmt = select(ProtectedDispatchPayload).where(
                ProtectedDispatchPayload.tenant_id == tenant_id,
                ProtectedDispatchPayload.action_id == action_id,
            )
            payload_res = await disp_session.execute(payload_stmt)
            protected_row = payload_res.scalar_one_or_none()

            if protected_row is None:
                raise ActionNotFoundError(
                    f"Protected dispatch payload for action {action_id} not found in tenant boundary"
                )

            return {
                "action_id": str(action_id),
                "payload": protected_row.raw_payload,
                "expected_outcome": protected_row.raw_expected_outcome,
            }
