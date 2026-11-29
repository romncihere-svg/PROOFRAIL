"""Durable Temporal Workflow Execution & Deterministic History Replay Tests."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Replayer, Worker

from proofrail.orchestration.activities import (
    ActionActivities,
    DispatchActivityResult,
    PolicyEvalResult,
    RecoveryActivityResult,
    VerificationActivityResult,
)
from proofrail.orchestration.workflows import (
    ActionExecutionWorkflow,
    ActionWorkflowInput,
    RecoveryWorkflow,
)


@pytest.mark.asyncio
async def test_temporal_action_workflow_hitl_and_single_shot_ambiguity() -> None:
    async with await WorkflowEnvironment.start_time_skipping() as env:
        dispatch_calls = 0

        async def _policy_allow(*_: str) -> PolicyEvalResult:
            return PolicyEvalResult(effect="REQUIRE_APPROVAL", reason="High risk action")

        async def _dispatch_ok(
            _tid: str, _aid: str, _op: str, _fence: int
        ) -> DispatchActivityResult:
            nonlocal dispatch_calls
            dispatch_calls += 1
            return DispatchActivityResult(status="SUCCEEDED", http_status=200)

        activities = ActionActivities(policy_fn=_policy_allow, dispatch_fn=_dispatch_ok)

        async with Worker(
            env.client,
            task_queue="test-proofrail-q",
            workflows=[ActionExecutionWorkflow, RecoveryWorkflow],
            activities=[
                activities.evaluate_policy,
                activities.dispatch_via_proxy,
                activities.verify_target_outcome,
                activities.execute_recovery,
            ],
        ):
            handle = await env.client.start_workflow(
                ActionExecutionWorkflow.run,
                ActionWorkflowInput(
                    tenant_id=str(uuid4()),
                    action_id=str(uuid4()),
                    action_type="payments.transfer",
                    target_system="stripe",
                    approval_timeout_seconds=3600,
                ),
                id=f"wf-hitl-{uuid4()}",
                task_queue="test-proofrail-q",
            )
            await asyncio.sleep(0.05)
            state = await handle.query(ActionExecutionWorkflow.current_state)
            assert state["approval_decision"] is None
            await handle.signal(ActionExecutionWorkflow.approval_decided, "APPROVE")
            result = await handle.result()
            assert result.final_status == "SUCCEEDED"
            assert dispatch_calls == 1

            # Test deterministic Replayer against fetched Temporal event history
            history = await handle.fetch_history()
            replayer = Replayer(workflows=[ActionExecutionWorkflow, RecoveryWorkflow])
            await replayer.replay_workflow(history)


@pytest.mark.asyncio
async def test_temporal_ambiguous_dispatch_never_auto_retries_and_quarantines() -> None:
    async with await WorkflowEnvironment.start_time_skipping() as env:
        dispatch_attempts = 0
        recovery_triggers: list[str] = []

        async def _dispatch_ambig(
            _tid: str, _aid: str, _op: str, _fence: int
        ) -> DispatchActivityResult:
            nonlocal dispatch_attempts
            dispatch_attempts += 1
            return DispatchActivityResult(status="UNKNOWN", error="socket reset mid-flight")

        async def _recovery(_tid: UUID, _aid: UUID, trigger: str) -> RecoveryActivityResult:
            recovery_triggers.append(trigger)
            return RecoveryActivityResult(tier="QUARANTINE_AND_ISOLATE", status="AWAITING_OPERATOR")

        activities = ActionActivities(dispatch_fn=_dispatch_ambig, recovery_fn=_recovery)
        async with Worker(
            env.client,
            task_queue="test-proofrail-ambig-q",
            workflows=[ActionExecutionWorkflow, RecoveryWorkflow],
            activities=[
                activities.evaluate_policy,
                activities.dispatch_via_proxy,
                activities.verify_target_outcome,
                activities.execute_recovery,
            ],
        ):
            handle = await env.client.start_workflow(
                ActionExecutionWorkflow.run,
                ActionWorkflowInput(
                    tenant_id=str(uuid4()),
                    action_id=str(uuid4()),
                    action_type="payments.transfer",
                    target_system="stripe",
                    pre_evaluated_effect="ALLOW",
                ),
                id=f"wf-ambig-{uuid4()}",
                task_queue="test-proofrail-ambig-q",
            )
            for _ in range(100):
                if recovery_triggers:
                    break
                await asyncio.sleep(0.05)
            assert dispatch_attempts == 1
            assert recovery_triggers == ["AMBIGUOUS_OUTCOME"]
            await handle.signal(ActionExecutionWorkflow.quarantine_resolved, "FAILED")
            result = await handle.result()
            assert result.final_status == "FAILED"


@pytest.mark.asyncio
async def test_temporal_verification_timeout_quarantines_and_hitl_expiry() -> None:
    async with await WorkflowEnvironment.start_time_skipping() as env:
        triggers: list[str] = []

        async def _verify_timeout(_tid: UUID, _aid: UUID) -> VerificationActivityResult:
            return VerificationActivityResult(
                verdict="TIMEOUT", action_status="UNKNOWN", quarantined=True
            )

        async def _recovery(_tid: UUID, _aid: UUID, trigger: str) -> RecoveryActivityResult:
            triggers.append(trigger)
            return RecoveryActivityResult(tier="QUARANTINE_AND_ISOLATE", status="AWAITING_OPERATOR")

        activities = ActionActivities(verify_fn=_verify_timeout, recovery_fn=_recovery)
        async with Worker(
            env.client,
            task_queue="test-proofrail-vto-q",
            workflows=[ActionExecutionWorkflow, RecoveryWorkflow],
            activities=[
                activities.evaluate_policy,
                activities.dispatch_via_proxy,
                activities.verify_target_outcome,
                activities.execute_recovery,
            ],
        ):
            wf = await env.client.start_workflow(
                ActionExecutionWorkflow.run,
                ActionWorkflowInput(
                    tenant_id=str(uuid4()),
                    action_id=str(uuid4()),
                    action_type="aws.iam",
                    target_system="aws",
                    pre_evaluated_effect="ALLOW",
                ),
                id=f"wf-vto-{uuid4()}",
                task_queue="test-proofrail-vto-q",
            )
            for _ in range(100):
                if triggers:
                    break
                await asyncio.sleep(0.05)
            assert triggers == ["VERIFICATION_TIMED_OUT"]
            await wf.signal(ActionExecutionWorkflow.quarantine_resolved, "SUCCEEDED")
            res = await wf.result()
            assert res.final_status == "SUCCEEDED"

            # Approval expiry test using time-skipping
            exp_wf = await env.client.start_workflow(
                ActionExecutionWorkflow.run,
                ActionWorkflowInput(
                    tenant_id=str(uuid4()),
                    action_id=str(uuid4()),
                    action_type="aws.iam",
                    target_system="aws",
                    approval_timeout_seconds=10,
                    pre_evaluated_effect="REQUIRE_APPROVAL",
                ),
                id=f"wf-exp-{uuid4()}",
                task_queue="test-proofrail-vto-q",
            )
            await env.sleep(timedelta(seconds=15))
            exp_res = await exp_wf.result()
            assert exp_res.final_status == "EXPIRED"
