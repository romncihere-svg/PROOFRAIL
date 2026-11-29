"""Deterministic Temporal Workflows for Action Execution and Quarantine Recovery."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError

with workflow.unsafe.imports_passed_through():
    from proofrail.orchestration.activities import (
        DispatchActivityResult,
        PolicyEvalResult,
        RecoveryActivityResult,
        VerificationActivityResult,
    )


@dataclass
class ActionWorkflowInput:
    tenant_id: str
    action_id: str
    action_type: str
    target_system: str
    fencing_token: int = 1
    approval_timeout_seconds: int = 3600
    pre_evaluated_effect: str | None = None


@dataclass
class ActionWorkflowResult:
    action_id: str
    final_status: str
    quarantined: bool = False
    detail: str | None = None


@dataclass
class RecoveryWorkflowInput:
    tenant_id: str
    action_id: str
    trigger_reason: str


@workflow.defn(name="RecoveryWorkflow")
class RecoveryWorkflow:
    """Durable workflow coordinating 3-tier recovery and operator quarantine exits."""

    def __init__(self) -> None:
        self._resolved = False
        self._resolved_status = "UNKNOWN"

    @workflow.signal
    def operator_resolved(self, final_status: str) -> None:
        self._resolved = True
        self._resolved_status = final_status

    @workflow.run
    async def run(self, params: RecoveryWorkflowInput) -> ActionWorkflowResult:
        res: RecoveryActivityResult = await workflow.execute_activity(
            "execute_recovery_activity",
            args=[params.tenant_id, params.action_id, params.trigger_reason],
            result_type=RecoveryActivityResult,
            start_to_close_timeout=timedelta(seconds=30),
            retry_policy=RetryPolicy(maximum_attempts=1),
        )
        if res.tier == "QUARANTINE_AND_ISOLATE":
            await workflow.wait_condition(lambda: self._resolved)
            return ActionWorkflowResult(
                action_id=params.action_id,
                final_status=self._resolved_status,
                quarantined=False,
                detail="Resolved by operator",
            )
        return ActionWorkflowResult(
            action_id=params.action_id,
            final_status="FAILED",
            quarantined=False,
            detail=f"Automated {res.tier} completed ({res.status})",
        )


@workflow.defn(name="ActionExecutionWorkflow")
class ActionExecutionWorkflow:
    """Durable deterministic workflow orchestrating Policy -> HITL -> Dispatch -> Verification -> Recovery."""

    def __init__(self) -> None:
        self._approval_decision: str | None = None
        self._operator_resolution: str | None = None

    @workflow.signal
    def approval_decided(self, decision: str) -> None:
        """Signal delivered by ApprovalService when HITL quorum approves or rejects."""
        self._approval_decision = decision

    @workflow.signal
    def quarantine_resolved(self, resolved_status: str) -> None:
        """Signal delivered by RecoveryService when human operator resolves quarantine."""
        self._operator_resolution = resolved_status

    @workflow.query
    def current_state(self) -> dict[str, str | None]:
        return {
            "approval_decision": self._approval_decision,
            "operator_resolution": self._operator_resolution,
        }

    @workflow.run
    async def run(self, params: ActionWorkflowInput) -> ActionWorkflowResult:
        operation_id = str(workflow.uuid4())

        # 1. Policy Gate
        if params.pre_evaluated_effect:
            policy_effect = params.pre_evaluated_effect
        else:
            policy_res: PolicyEvalResult = await workflow.execute_activity(
                "evaluate_policy_activity",
                args=[
                    params.tenant_id,
                    params.action_id,
                    params.action_type,
                    params.target_system,
                ],
                result_type=PolicyEvalResult,
                start_to_close_timeout=timedelta(seconds=15),
                retry_policy=RetryPolicy(maximum_attempts=3),
            )
            policy_effect = policy_res.effect

        if policy_effect == "DENY":
            return ActionWorkflowResult(
                action_id=params.action_id,
                final_status="CANCELLED",
                detail="Denied by policy engine",
            )

        # 2. Safe HITL Approval Suspension
        if policy_effect == "REQUIRE_APPROVAL":
            try:
                await workflow.wait_condition(
                    lambda: self._approval_decision is not None,
                    timeout=timedelta(seconds=params.approval_timeout_seconds),
                )
            except TimeoutError:
                return ActionWorkflowResult(
                    action_id=params.action_id,
                    final_status="EXPIRED",
                    detail="HITL approval window expired",
                )
            if self._approval_decision != "APPROVE":
                return ActionWorkflowResult(
                    action_id=params.action_id,
                    final_status="CANCELLED",
                    detail="Rejected in HITL approval",
                )

        # 3. Single-Shot Egress Dispatch (NO automatic retry upon AMBIGUOUS/UNKNOWN!)
        try:
            dispatch_res: DispatchActivityResult = await workflow.execute_activity(
                "dispatch_via_proxy_activity",
                args=[params.tenant_id, params.action_id, operation_id, params.fencing_token],
                result_type=DispatchActivityResult,
                start_to_close_timeout=timedelta(seconds=30),
                retry_policy=RetryPolicy(
                    maximum_attempts=1,
                    non_retryable_error_types=["AMBIGUOUS_DISPATCH_OUTCOME"],
                ),
            )
        except ActivityError as err:
            await workflow.execute_activity(
                "execute_recovery_activity",
                args=[params.tenant_id, params.action_id, "AMBIGUOUS_OUTCOME"],
                result_type=RecoveryActivityResult,
                start_to_close_timeout=timedelta(seconds=30),
                retry_policy=RetryPolicy(maximum_attempts=1),
            )
            await workflow.wait_condition(lambda: self._operator_resolution is not None)
            return ActionWorkflowResult(
                action_id=params.action_id,
                final_status=self._operator_resolution or "FAILED",
                quarantined=False,
                detail=f"Ambiguous dispatch resolved after quarantine: {err.message}",
            )

        if dispatch_res.status == "FAILED":
            await workflow.execute_activity(
                "execute_recovery_activity",
                args=[params.tenant_id, params.action_id, "PRE_DISPATCH_LEASE_EXPIRED"],
                result_type=RecoveryActivityResult,
                start_to_close_timeout=timedelta(seconds=30),
                retry_policy=RetryPolicy(maximum_attempts=1),
            )
            return ActionWorkflowResult(
                action_id=params.action_id,
                final_status="FAILED",
                detail=dispatch_res.error,
            )

        # 4. Out-of-Band Verification Probe
        verify_res: VerificationActivityResult = await workflow.execute_activity(
            "verify_target_outcome_activity",
            args=[params.tenant_id, params.action_id],
            result_type=VerificationActivityResult,
            start_to_close_timeout=timedelta(seconds=30),
            retry_policy=RetryPolicy(maximum_attempts=2),
        )
        if verify_res.verdict == "MATCHED":
            return ActionWorkflowResult(
                action_id=params.action_id,
                final_status="SUCCEEDED",
                detail="Verified against out-of-band target state",
            )

        if verify_res.verdict == "TIMEOUT":
            await workflow.execute_activity(
                "execute_recovery_activity",
                args=[params.tenant_id, params.action_id, "VERIFICATION_TIMED_OUT"],
                result_type=RecoveryActivityResult,
                start_to_close_timeout=timedelta(seconds=30),
                retry_policy=RetryPolicy(maximum_attempts=1),
            )
            await workflow.wait_condition(lambda: self._operator_resolution is not None)
            return ActionWorkflowResult(
                action_id=params.action_id,
                final_status=self._operator_resolution or "UNKNOWN",
                quarantined=False,
                detail="Verification timeout quarantined and resolved by operator",
            )

        # MISMATCH (including Phantom Success)
        recovery_res: RecoveryActivityResult = await workflow.execute_activity(
            "execute_recovery_activity",
            args=[params.tenant_id, params.action_id, "PHANTOM_SUCCESS"],
            result_type=RecoveryActivityResult,
            start_to_close_timeout=timedelta(seconds=30),
            retry_policy=RetryPolicy(maximum_attempts=1),
        )
        if recovery_res.tier == "QUARANTINE_AND_ISOLATE":
            await workflow.wait_condition(lambda: self._operator_resolution is not None)
            return ActionWorkflowResult(
                action_id=params.action_id,
                final_status=self._operator_resolution or "FAILED",
                quarantined=False,
                detail="Phantom/mismatch quarantined and resolved by operator",
            )
        return ActionWorkflowResult(
            action_id=params.action_id,
            final_status="FAILED",
            detail="Verification mismatch handled via recovery",
        )
