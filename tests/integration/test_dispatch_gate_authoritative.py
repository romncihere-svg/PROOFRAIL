"""Integration tests validating the 12 authoritative database conditions of the Central Dispatch Gate.

Finding 2 Remediation:
1. Action exists in authenticated tenant.
2. Valid authoritative authorization reference (authorization_ref IS NOT NULL).
3. Eligible lifecycle state (AUTHORIZED, QUEUED, DISPATCHING).
4. Action not expired.
5. Authenticated worker owns active lease.
6. Fencing token matches action.
7. Lease has not expired.
8. Exactly one corresponding outbox record exists.
9. Outbox status is eligible for dispatch (PENDING or DISPATCHING).
10. Outbox tenant and action IDs match the action.
11. Outbox fencing token matches the current action fencing token (when leased).
12. No terminal, cancelled, failed, or ambiguous condition exists.
"""

from collections.abc import AsyncGenerator
from uuid import uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from tests.integration.execution_helpers import (
    authorize_test_action,
    create_test_execution_hierarchy,
    create_test_worker_agent,
)

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture(autouse=True)
async def cleanup_database() -> AsyncGenerator[None, None]:
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


def _get_test_engine():
    settings = get_settings()
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")
    return create_async_engine(url, echo=False)


async def _setup_authorized_action(
    client: AsyncClient, tenant_id: str, env_id: str, agent_id: str
) -> str:
    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"gate-test-{uuid4()}",
            "payload": {"rule_id": "rule-123"},
            "expected_outcome": {"applied": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]
    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200
    return action_id


async def test_dispatch_gate_all_12_conditions_succeed(client: AsyncClient) -> None:
    """When all 12 conditions are met, gate returns eligible=True."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, worker_id = await create_test_worker_agent(tenant_id, env_id)

    action_id = await _setup_authorized_action(client, tenant_id, env_id, agent_id)

    # Acquire lease
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_acq.status_code == 200
    token = res_acq.json()["last_fencing_token"]

    # Verify gate eligibility
    res_gate = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_gate.status_code == 200
    data = res_gate.json()
    assert data["eligible"] is True
    assert data["reason"] == "Eligible"

    # Clean up lease so it does not linger into other tests
    await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )


async def test_dispatch_gate_rejects_missing_authorization_ref(client: AsyncClient) -> None:
    """Condition 2: Rejects action lacking authoritative authorization_ref."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    # Create PROPOSED action (unauthorized)
    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"gate-unauth-{uuid4()}",
            "payload": {"rule_id": "rule-unauth"},
            "expected_outcome": {"applied": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    action_id = res.json()["id"]

    res_gate = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": 0},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_gate.status_code == 200
    data = res_gate.json()
    assert data["eligible"] is False
    assert "authorization reference" in data["reason"].lower()


async def test_dispatch_gate_rejects_expired_lease(client: AsyncClient) -> None:
    """Condition 7: Rejects action whose worker lease has expired."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id = await _setup_authorized_action(client, tenant_id, env_id, agent_id)

    # Acquire lease
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    token = res_acq.json()["last_fencing_token"]

    # Directly expire lease in database
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        await session.execute(
            text(
                "UPDATE execution.actions SET lease_expires_at = now() - interval '1 second' WHERE id = :id"
            ),
            {"id": action_id},
        )
        await session.commit()
    await engine.dispose()

    res_gate = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_gate.status_code == 200
    data = res_gate.json()
    assert data["eligible"] is False
    assert "lease expired" in data["reason"].lower()

    # Clean up expired action
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        await session.execute(
            text("UPDATE execution.actions SET status = 'CANCELLED' WHERE id = :id"),
            {"id": action_id},
        )
        await session.commit()
    await engine.dispose()


async def test_dispatch_gate_rejects_obsolete_fencing_token(client: AsyncClient) -> None:
    """Condition 6: Rejects request with obsolete fencing token."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id = await _setup_authorized_action(client, tenant_id, env_id, agent_id)

    # Acquire lease
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    token = res_acq.json()["last_fencing_token"]

    # Check with stale token
    res_gate = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": token - 1},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_gate.status_code == 200
    data = res_gate.json()
    assert data["eligible"] is False
    assert "fencing token" in data["reason"].lower()

    # Clean up lease
    await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )


async def test_dispatch_gate_rejects_wrong_worker(client: AsyncClient) -> None:
    """Condition 5: Rejects check from worker that does not hold the active lease."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_1_key, _ = await create_test_worker_agent(tenant_id, env_id, name="Worker1")
    worker_2_key, _ = await create_test_worker_agent(tenant_id, env_id, name="Worker2")

    action_id = await _setup_authorized_action(client, tenant_id, env_id, agent_id)

    # Worker 1 acquires lease
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_1_key},
    )
    token = res_acq.json()["last_fencing_token"]

    # Worker 2 probes gate
    res_gate = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_2_key},
    )
    assert res_gate.status_code == 200
    data = res_gate.json()
    assert data["eligible"] is False
    assert "does not hold active lease" in data["reason"].lower()

    # Worker 1 releases lease
    await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_1_key},
    )


async def test_dispatch_gate_rejects_missing_or_corrupt_outbox(client: AsyncClient) -> None:
    """Condition 8: Rejects if outbox record is missing."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id = await _setup_authorized_action(client, tenant_id, env_id, agent_id)
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    token = res_acq.json()["last_fencing_token"]

    # Delete outbox record in database
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        await session.execute(
            text("DELETE FROM execution.dispatch_outbox WHERE action_id = :id"),
            {"id": action_id},
        )
        await session.commit()
    await engine.dispose()

    res_gate = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_gate.status_code == 200
    data = res_gate.json()
    assert data["eligible"] is False
    assert "missing dispatch outbox" in data["reason"].lower()

    # Clean up action
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        await session.execute(
            text("UPDATE execution.actions SET status = 'CANCELLED' WHERE id = :id"),
            {"id": action_id},
        )
        await session.commit()
    await engine.dispose()
