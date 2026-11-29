"""Temporal Activities wrapping PROOFRAIL Policy, Proxy Dispatch, Verification, and Recovery."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from uuid import UUID

from temporalio import activity
from temporalio.exceptions import ApplicationError


@dataclass
class PolicyEvalResult:
    effect: str
    reason: str


@dataclass
class DispatchActivityResult:
    status: str  # DISPATCHED | SUCCEEDED | FAILED | UNKNOWN
    http_status: int | None = None
    error: str | None = None


@dataclass
class VerificationActivityResult:
    verdict: str  # MATCHED | MISMATCH | TIMEOUT | SKIPPED
    action_status: str
    quarantined: bool = False


@dataclass
class RecoveryActivityResult:
    tier: str
    status: str


PolicyFn = Callable[[str, str, str, str], Awaitable[PolicyEvalResult]]
DispatchFn = Callable[[str, str, str, int], Awaitable[DispatchActivityResult]]
VerifyFn = Callable[[UUID, UUID], Awaitable[VerificationActivityResult]]
RecoveryFn = Callable[[UUID, UUID, str], Awaitable[RecoveryActivityResult]]


class ActionActivities:
    """Dependency-injectable Temporal activities bridging workflows to PROOFRAIL services."""

    def __init__(
        self,
        *,
        policy_fn: PolicyFn | None = None,
        dispatch_fn: DispatchFn | None = None,
        verify_fn: VerifyFn | None = None,
        recovery_fn: RecoveryFn | None = None,
    ) -> None:
        self._policy_fn = policy_fn
        self._dispatch_fn = dispatch_fn
        self._verify_fn = verify_fn
        self._recovery_fn = recovery_fn

    @activity.defn(name="evaluate_policy_activity")
    async def evaluate_policy(
        self,
        tenant_id: str,
        action_id: str,
        action_type: str,
        target_system: str,
    ) -> PolicyEvalResult:
        if self._policy_fn is not None:
            return await self._policy_fn(tenant_id, action_id, action_type, target_system)
        return PolicyEvalResult(effect="ALLOW", reason="default_allow")

    @activity.defn(name="dispatch_via_proxy_activity")
    async def dispatch_via_proxy(
        self,
        tenant_id: str,
        action_id: str,
        operation_id: str,
        fencing_token: int,
    ) -> DispatchActivityResult:
        if self._dispatch_fn is not None:
            res = await self._dispatch_fn(tenant_id, action_id, operation_id, fencing_token)
            if res.status == "UNKNOWN":
                raise ApplicationError(
                    f"Ambiguous dispatch outcome for action {action_id}: {res.error or 'UNKNOWN'}",
                    type="AMBIGUOUS_DISPATCH_OUTCOME",
                    non_retryable=True,
                )
            return res
        return DispatchActivityResult(status="SUCCEEDED", http_status=200)

    @activity.defn(name="verify_target_outcome_activity")
    async def verify_target_outcome(
        self,
        tenant_id: str,
        action_id: str,
    ) -> VerificationActivityResult:
        if self._verify_fn is not None:
            return await self._verify_fn(UUID(tenant_id), UUID(action_id))
        return VerificationActivityResult(
            verdict="MATCHED",
            action_status="SUCCEEDED",
            quarantined=False,
        )

    @activity.defn(name="execute_recovery_activity")
    async def execute_recovery(
        self,
        tenant_id: str,
        action_id: str,
        trigger_reason: str,
    ) -> RecoveryActivityResult:
        if self._recovery_fn is not None:
            return await self._recovery_fn(UUID(tenant_id), UUID(action_id), trigger_reason)
        if trigger_reason in ("AMBIGUOUS_OUTCOME", "VERIFICATION_TIMED_OUT"):
            return RecoveryActivityResult(tier="QUARANTINE_AND_ISOLATE", status="AWAITING_OPERATOR")
        return RecoveryActivityResult(tier="SAFE_CLEANUP", status="COMPLETED")
