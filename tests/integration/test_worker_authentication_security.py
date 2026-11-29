"""Integration tests for worker authentication, lease identity binding, and anti-impersonation.

Verifies:
1. Human users cannot acquire leases or perform worker operations (HTTP 403).
2. Worker lease is bound strictly to authenticated Agent principal (body worker_id cannot impersonate).
3. Cross-worker lease renewal is rejected with STALE_WORKER (HTTP 409).
4. Cross-worker lease release is rejected with STALE_WORKER (HTTP 409).
5. Cross-worker outcome reporting is rejected with STALE_WORKER (HTTP 409).
6. Agent lacking ACTIONS_LEASE or ACTIONS_DISPATCH permission is rejected (HTTP 403).
"""

from collections.abc import AsyncGenerator
from uuid import uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient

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


async def _create_authorized_action(
    client: AsyncClient, tenant_id: str, env_id: str, agent_id: str
) -> str:
    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "infra.provision_rds",
            "target_system": "aws_rds",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"worker-test-{uuid4()}",
            "payload": {"db_name": "prod_db", "allocated_storage": 100},
            "expected_outcome": {"status": "available"},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = str(res.json()["id"])
    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200
    return action_id


async def test_human_user_blocked_from_acquiring_worker_lease(client: AsyncClient) -> None:
    """Human users cannot acquire worker leases (fail closed with 403)."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, _ = await create_test_admin_user(tenant_id)

    action_id = await _create_authorized_action(client, tenant_id, env_id, agent_id)

    res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert res.status_code == 403


async def test_lease_bound_to_authenticated_agent_principal(client: AsyncClient) -> None:
    """Worker identity is derived strictly from authenticated Agent principal."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, worker_id = await create_test_worker_agent(tenant_id, env_id)

    action_id = await _create_authorized_action(client, tenant_id, env_id, agent_id)

    # Worker attempts to supply a spoofed worker_id in body
    res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"worker_id": "spoofed-worker-name", "lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "DISPATCHING"
    # The recorded worker_id MUST be the authenticated agent ID, not the spoofed body string
    assert data["worker_id"] == worker_id
    assert data["worker_id"] != "spoofed-worker-name"


async def test_cross_worker_lease_renewal_rejected(client: AsyncClient) -> None:
    """Worker B cannot renew a lease held by Worker A."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_a_key, worker_a_id = await create_test_worker_agent(tenant_id, env_id, name="WorkerA")
    worker_b_key, worker_b_id = await create_test_worker_agent(tenant_id, env_id, name="WorkerB")

    action_id = await _create_authorized_action(client, tenant_id, env_id, agent_id)

    # Worker A acquires lease
    res_a = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_a_key},
    )
    assert res_a.status_code == 200
    token = res_a.json()["last_fencing_token"]

    # Worker B attempts to renew Worker A's lease
    res_b = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={"fencing_token": token, "lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_b_key},
    )
    assert res_b.status_code == 409
    err = res_b.json()
    assert err["code"] == "STALE_WORKER"


async def test_cross_worker_lease_release_rejected(client: AsyncClient) -> None:
    """Worker B cannot release a lease held by Worker A."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_a_key, worker_a_id = await create_test_worker_agent(tenant_id, env_id, name="WorkerA")
    worker_b_key, worker_b_id = await create_test_worker_agent(tenant_id, env_id, name="WorkerB")

    action_id = await _create_authorized_action(client, tenant_id, env_id, agent_id)

    # Worker A acquires lease
    res_a = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_a_key},
    )
    assert res_a.status_code == 200
    token = res_a.json()["last_fencing_token"]

    # Worker B attempts to release Worker A's lease
    res_b = await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": token, "target_status": "QUEUED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_b_key},
    )
    assert res_b.status_code == 409
    err = res_b.json()
    assert err["code"] == "STALE_WORKER"


async def test_cross_worker_outcome_reporting_rejected(client: AsyncClient) -> None:
    """Worker B cannot report dispatch outcome for action leased to Worker A."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_a_key, worker_a_id = await create_test_worker_agent(tenant_id, env_id, name="WorkerA")
    worker_b_key, worker_b_id = await create_test_worker_agent(tenant_id, env_id, name="WorkerB")

    action_id = await _create_authorized_action(client, tenant_id, env_id, agent_id)

    # Worker A acquires lease
    res_a = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_a_key},
    )
    assert res_a.status_code == 200
    token = res_a.json()["last_fencing_token"]

    # Worker B attempts to report outcome
    res_b = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={"fencing_token": token, "outcome": "SUCCEEDED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_b_key},
    )
    assert res_b.status_code == 409
    err = res_b.json()
    assert err["code"] == "STALE_WORKER"


async def test_agent_lacking_lease_permission_rejected(client: AsyncClient) -> None:
    """Agent without actions:lease scope is rejected with 403."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    # Agent with propose and read only, NO lease permission
    limited_key, _ = await create_test_worker_agent(
        tenant_id, env_id, name="LimitedAgent", scopes=["actions:propose", "actions:read"]
    )

    action_id = await _create_authorized_action(client, tenant_id, env_id, agent_id)

    res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": limited_key},
    )
    assert res.status_code == 403
