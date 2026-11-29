"""Integration tests for worker execution leases, monotonic fencing tokens, and stale worker rejection."""

import asyncio
from collections.abc import AsyncGenerator
from uuid import uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient

from tests.integration.execution_helpers import (
    authorize_test_action,
    create_test_execution_hierarchy,
    create_test_worker_agent,
)

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture(autouse=True)
async def cleanup_database() -> AsyncGenerator[None, None]:
    """Ensure engine is disposed after each test to prevent event-loop pollution."""
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


async def _create_authorized_action(
    client: AsyncClient, tenant_id: str
) -> tuple[str, str, str, str]:
    """Helper to create an action in AUTHORIZED state ready for lease acquisition.

    Returns tuple (action_id, env_id, worker_key, worker_id).
    """
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, worker_id = await create_test_worker_agent(tenant_id, env_id, name="DefaultWorker")

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "db.migrate",
            "target_system": "rds",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"lease-test-{uuid4()}",
            "payload": {"version": 42},
            "expected_outcome": {"migrated": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = str(res.json()["id"])

    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200

    return action_id, env_id, worker_key, worker_id


async def test_worker_lease_acquisition_and_fencing_token(client: AsyncClient) -> None:
    """Verify worker lease acquisition transitions to DISPATCHING and yields a monotonic fencing token."""
    tenant_id = str(uuid4())
    action_id, env_id, worker_key, worker_id = await _create_authorized_action(client, tenant_id)

    res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "DISPATCHING"
    assert data["worker_id"] == worker_id
    assert data["last_fencing_token"] >= 1
    assert data["lease_expires_at"] is not None

    # Clean up lease
    await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": data["last_fencing_token"]},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )


async def test_competing_worker_blocked_by_active_lease(client: AsyncClient) -> None:
    """Verify second worker cannot acquire lease while actively held by first worker."""
    tenant_id = str(uuid4())
    action_id, env_id, worker_a_key, worker_a_id = await _create_authorized_action(
        client, tenant_id
    )
    worker_b_key, worker_b_id = await create_test_worker_agent(
        tenant_id, env_id, name="WorkerSecondary"
    )

    # Worker A acquires lease for 60 seconds
    res_a = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_a_key},
    )
    assert res_a.status_code == 200
    token_a = res_a.json()["last_fencing_token"]

    # Worker B attempts to acquire before expiration
    res_b = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_b_key},
    )
    assert res_b.status_code == 409
    err = res_b.json()
    assert err["code"] == "LEASE_CONFLICT"
    error_text = err.get("detail") or err.get("title") or ""
    assert worker_a_id in error_text

    # Worker A releases lease
    await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": token_a},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_a_key},
    )


async def test_worker_lease_heartbeat_renewal(client: AsyncClient) -> None:
    """Verify active worker can extend lease expiration with valid fencing token."""
    tenant_id = str(uuid4())
    action_id, env_id, worker_key, worker_id = await _create_authorized_action(client, tenant_id)

    # Acquire lease
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 10},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    token = res_acq.json()["last_fencing_token"]
    initial_exp = res_acq.json()["lease_expires_at"]
    initial_version = res_acq.json()["version"]

    # Renew lease for 120 seconds
    res_renew = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={"fencing_token": token, "lease_duration_seconds": 120},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_renew.status_code == 200
    renew_data = res_renew.json()
    assert renew_data["lease_expires_at"] > initial_exp
    assert renew_data["version"] > initial_version

    # Worker releases lease
    await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )


async def test_stale_worker_rejected_on_obsolete_token(client: AsyncClient) -> None:
    """Verify renewal or mutation with an obsolete fencing token is rejected with 409."""
    tenant_id = str(uuid4())
    action_id, env_id, worker_key, worker_id = await _create_authorized_action(client, tenant_id)

    # Acquire lease
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    real_token = res_acq.json()["last_fencing_token"]

    # Attempt renewal with obsolete / wrong token
    res_stale = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={
            "fencing_token": real_token - 1 if real_token > 1 else 999,
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_stale.status_code == 409
    assert res_stale.json()["code"] == "STALE_WORKER"

    # Worker releases lease
    await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": real_token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )


async def test_expired_lease_takeover_and_monotonic_fencing(client: AsyncClient) -> None:
    """Verify that once a lease expires, a new worker can take it over with a higher fencing token."""
    tenant_id = str(uuid4())
    action_id, env_id, worker_a_key, worker_a_id = await _create_authorized_action(
        client, tenant_id
    )
    worker_b_key, worker_b_id = await create_test_worker_agent(tenant_id, env_id, name="WorkerNew")

    # Worker A acquires short 1-second lease
    res_a = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 1},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_a_key},
    )
    token_a = res_a.json()["last_fencing_token"]

    # Wait for lease to expire
    await asyncio.sleep(1.2)

    # Worker B takes over
    res_b = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 30},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_b_key},
    )
    assert res_b.status_code == 200
    data_b = res_b.json()
    assert data_b["worker_id"] == worker_b_id
    token_b = data_b["last_fencing_token"]
    assert token_b > token_a

    # Worker A now attempts operation with stale token -> must be rejected
    res_a_stale = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={"fencing_token": token_a, "lease_duration_seconds": 30},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_a_key},
    )
    assert res_a_stale.status_code == 409
    assert res_a_stale.json()["code"] == "STALE_WORKER"

    # Worker B releases lease cleanly
    await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": token_b},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_b_key},
    )


async def test_voluntary_lease_release(client: AsyncClient) -> None:
    """Verify worker can voluntarily release lease back to QUEUED status."""
    tenant_id = str(uuid4())
    action_id, env_id, worker_key, worker_id = await _create_authorized_action(client, tenant_id)

    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    token = res_acq.json()["last_fencing_token"]

    res_rel = await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={
            "fencing_token": token,
            "target_status": "QUEUED",
            "reason": "Worker shutting down",
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_rel.status_code == 200
    data = res_rel.json()
    assert data["status"] == "QUEUED"
    assert data["worker_id"] is None
    assert data["lease_expires_at"] is None
