"""Integration tests verifying strict restriction of generic state transitions.

Finding 1 Remediation:
1. Rejects transitions to AUTHORIZED, QUEUED, DISPATCHING, DISPATCHED,
   AWAITING_VERIFICATION, SUCCEEDED, FAILED, or UNKNOWN via /transitions endpoint.
2. Allows only safe caller-controlled transitions: CANCELLED, when caller has
   ACTIONS_CANCEL permission and action is in cancellable state (PROPOSED, AUTHORIZED, QUEUED).
3. Rejects cancellation when action is in non-cancellable or terminal states.
4. Rejects callers without ACTIONS_CANCEL permission.
"""

from collections.abc import AsyncGenerator
from uuid import uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient

from proofrail.execution.states import ActionStatus
from tests.integration.execution_helpers import (
    authorize_test_action,
    create_test_admin_user,
    create_test_execution_hierarchy,
    create_test_worker_agent,
)

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture(autouse=True)
async def cleanup_database() -> AsyncGenerator[None, None]:
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


async def _submit_test_action(
    client: AsyncClient, tenant_id: str, env_id: str, agent_id: str
) -> str:
    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "infra.restart_service",
            "target_system": "k8s",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"test-cancel-{uuid4()}",
            "payload": {"service": "worker-api"},
            "expected_outcome": {"restarted": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    return res.json()["id"]


async def test_generic_endpoint_rejects_operational_and_result_states(
    client: AsyncClient,
) -> None:
    """Generic /transitions endpoint rejects transitions to any state other than CANCELLED."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, _ = await create_test_admin_user(tenant_id)
    action_id = await _submit_test_action(client, tenant_id, env_id, agent_id)

    prohibited_states = [
        ActionStatus.AUTHORIZED.value,
        ActionStatus.QUEUED.value,
        ActionStatus.DISPATCHING.value,
        ActionStatus.DISPATCHED.value,
        ActionStatus.AWAITING_VERIFICATION.value,
        ActionStatus.SUCCEEDED.value,
        ActionStatus.FAILED.value,
        ActionStatus.UNKNOWN.value,
    ]

    for prohibited_status in prohibited_states:
        res = await client.post(
            f"/api/v1/executions/{action_id}/transitions",
            json={
                "target_status": prohibited_status,
                "expected_version": 1,
                "reason": f"Testing forbidden transition to {prohibited_status}",
            },
            headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
        )
        assert res.status_code == 409, f"Transition to {prohibited_status} was not rejected!"
        data = res.json()
        assert data["code"] == "INVALID_STATE_TRANSITION"
        assert "cancellation" in data["detail"].lower()


async def test_caller_can_cancel_cancellable_states(client: AsyncClient) -> None:
    """Callers with ACTIONS_CANCEL can cancel actions in PROPOSED, AUTHORIZED, and QUEUED states."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, _ = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    # 1. Cancel PROPOSED action
    action_1_id = await _submit_test_action(client, tenant_id, env_id, agent_id)
    res_1 = await client.post(
        f"/api/v1/executions/{action_1_id}/transitions",
        json={"target_status": "CANCELLED", "expected_version": 1, "reason": "User cancelled"},
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert res_1.status_code == 200
    assert res_1.json()["status"] == "CANCELLED"

    # 2. Cancel AUTHORIZED action
    action_2_id = await _submit_test_action(client, tenant_id, env_id, agent_id)
    auth_res = await authorize_test_action(client, tenant_id, action_2_id)
    assert auth_res.status_code == 200
    version_2 = auth_res.json()["version"]

    res_2 = await client.post(
        f"/api/v1/executions/{action_2_id}/transitions",
        json={
            "target_status": "CANCELLED",
            "expected_version": version_2,
            "reason": "Operator cancelled",
        },
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert res_2.status_code == 200
    assert res_2.json()["status"] == "CANCELLED"

    # 3. Cancel QUEUED action
    action_3_id = await _submit_test_action(client, tenant_id, env_id, agent_id)
    auth_res_3 = await authorize_test_action(client, tenant_id, action_3_id)
    assert auth_res_3.status_code == 200
    # Worker acquires lease then releases to QUEUED
    res_acq = await client.post(
        f"/api/v1/executions/{action_3_id}/lease/acquire",
        json={"lease_duration_seconds": 30},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    token = res_acq.json()["last_fencing_token"]
    res_rel = await client.post(
        f"/api/v1/executions/{action_3_id}/lease/release",
        json={
            "fencing_token": token,
            "target_status": "QUEUED",
            "reason": "Re-queuing for worker maintenance",
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_rel.status_code == 200
    assert res_rel.json()["status"] == "QUEUED"
    version_3 = res_rel.json()["version"]

    # Now caller cancels the QUEUED action
    res_3 = await client.post(
        f"/api/v1/executions/{action_3_id}/transitions",
        json={
            "target_status": "CANCELLED",
            "expected_version": version_3,
            "reason": "Canceled while queued",
        },
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert res_3.status_code == 200
    assert res_3.json()["status"] == "CANCELLED"


async def test_caller_cannot_cancel_active_or_terminal_action(client: AsyncClient) -> None:
    """Actions in DISPATCHING or terminal status cannot be cancelled via generic transition."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, _ = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id = await _submit_test_action(client, tenant_id, env_id, agent_id)
    await authorize_test_action(client, tenant_id, action_id)

    # Worker leases action -> DISPATCHING
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    version = res_acq.json()["version"]

    # Caller attempts to cancel in-flight DISPATCHING action -> rejected
    res_cancel_dispatching = await client.post(
        f"/api/v1/executions/{action_id}/transitions",
        json={
            "target_status": "CANCELLED",
            "expected_version": version,
            "reason": "Cancel during dispatch",
        },
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert res_cancel_dispatching.status_code == 409
    assert res_cancel_dispatching.json()["code"] == "INVALID_STATE_TRANSITION"

    # Worker releases lease so action does not linger in DISPATCHING
    await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": res_acq.json()["last_fencing_token"]},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )


async def test_caller_without_actions_cancel_is_rejected(client: AsyncClient) -> None:
    """Caller without ACTIONS_CANCEL permission receives 403 Forbidden."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    # Agent with propose and read only (no cancel)
    key_no_cancel, _ = await create_test_worker_agent(
        tenant_id, env_id, scopes=["actions:propose", "actions:read"]
    )
    action_id = await _submit_test_action(client, tenant_id, env_id, agent_id)

    res = await client.post(
        f"/api/v1/executions/{action_id}/transitions",
        json={"target_status": "CANCELLED", "expected_version": 1},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_no_cancel},
    )
    assert res.status_code == 403
