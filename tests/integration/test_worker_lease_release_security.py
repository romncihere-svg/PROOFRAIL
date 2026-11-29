"""Integration tests for P0 Security Remediation 02: Restrict worker lease release to QUEUED.

Validates:
1. Valid lease release transitions to QUEUED.
2. Valid release clears worker ownership and lease expiry.
3. Valid release returns the outbox item to PENDING.
4. Attempts to release directly to SUCCEEDED are rejected.
5. Attempts to release directly to FAILED are rejected.
6. Attempts to release directly to UNKNOWN are rejected.
7. Attempts to release directly to CANCELLED are rejected.
8. Attempts to release directly to EXPIRED are rejected.
9. Rejected requests leave action state, lease ownership and outbox state unchanged.
10. Stale fencing tokens cannot release a lease.
11. A worker cannot release another worker's lease.
12. Normal dispatch-outcome reporting continues to work through its dedicated endpoint.
"""

from collections.abc import AsyncGenerator
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from tests.integration.execution_helpers import (
    authorize_test_action,
    create_test_execution_hierarchy,
    create_test_worker_agent,
)

pytestmark = pytest.mark.asyncio


def _get_test_db_engine():
    settings = get_settings()
    url = f"postgresql+asyncpg://{settings.database_user}:{settings.database_password}@{settings.database_host}:{settings.database_port}/proofrail_test"
    return create_async_engine(url, echo=False)


@pytest_asyncio.fixture(autouse=True)
async def cleanup_database() -> AsyncGenerator[None, None]:
    """Ensure engine is disposed after each test to prevent event-loop pollution."""
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    engine = _get_test_db_engine()
    session_maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with session_maker() as session:
        yield session
    await engine.dispose()


async def _create_and_lease_action(
    client: AsyncClient, tenant_id: str, worker_name: str = "WorkerPrimary"
) -> dict[str, str | int]:
    """Helper to create an action, authorize it, and acquire a worker lease."""
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, worker_id = await create_test_worker_agent(tenant_id, env_id, name=worker_name)

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"lease-rel-{uuid4()}",
            "payload": {"ip": "10.0.0.1", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = str(res.json()["id"])

    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200

    acq_res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert acq_res.status_code == 200
    acq_data = acq_res.json()
    fencing_token = int(acq_data["last_fencing_token"])

    return {
        "tenant_id": tenant_id,
        "env_id": env_id,
        "action_id": action_id,
        "worker_key": worker_key,
        "worker_id": worker_id,
        "fencing_token": fencing_token,
        "version": acq_data["version"],
    }


async def test_01_valid_lease_release_transitions_to_queued(client: AsyncClient) -> None:
    """1. Valid lease release transitions action to QUEUED."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id)

    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/lease/release",
        json={
            "fencing_token": ctx["fencing_token"],
            "target_status": "QUEUED",
            "reason": "Voluntary yield",
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": str(ctx["worker_key"])},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "QUEUED"
    assert data["version"] > int(ctx["version"])


async def test_02_valid_release_clears_worker_ownership_and_lease_expiry(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """2. Valid release clears worker ownership and lease expiry in database."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id)

    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/lease/release",
        json={"fencing_token": ctx["fencing_token"], "target_status": "QUEUED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": str(ctx["worker_key"])},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["worker_id"] is None
    assert data["lease_expires_at"] is None

    # Verify directly in PostgreSQL
    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )
    row = (
        await db_session.execute(
            text(
                "SELECT worker_id, lease_expires_at, status FROM execution.actions WHERE id = :id;"
            ),
            {"id": UUID(str(ctx["action_id"]))},
        )
    ).fetchone()
    assert row is not None
    assert row.worker_id is None
    assert row.lease_expires_at is None
    assert row.status == "QUEUED"


async def test_03_valid_release_returns_outbox_item_to_pending(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """3. Valid release returns the outbox item to PENDING."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id)

    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/lease/release",
        json={"fencing_token": ctx["fencing_token"], "target_status": "QUEUED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": str(ctx["worker_key"])},
    )
    assert res.status_code == 200

    # Verify outbox status directly in PostgreSQL
    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )
    outbox_row = (
        await db_session.execute(
            text("SELECT status FROM execution.dispatch_outbox WHERE action_id = :id;"),
            {"id": UUID(str(ctx["action_id"]))},
        )
    ).fetchone()
    assert outbox_row is not None
    assert outbox_row.status == "PENDING"


async def test_04_release_directly_to_succeeded_rejected(client: AsyncClient) -> None:
    """4. Attempts to release directly to SUCCEEDED are rejected with 409."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id)

    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/lease/release",
        json={"fencing_token": ctx["fencing_token"], "target_status": "SUCCEEDED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": str(ctx["worker_key"])},
    )
    assert res.status_code == 409
    err = res.json()
    assert err["code"] == "INVALID_STATE_TRANSITION"
    assert "dispatch-outcome" in err["detail"].lower()


async def test_05_release_directly_to_failed_rejected(client: AsyncClient) -> None:
    """5. Attempts to release directly to FAILED are rejected with 409."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id)

    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/lease/release",
        json={"fencing_token": ctx["fencing_token"], "target_status": "FAILED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": str(ctx["worker_key"])},
    )
    assert res.status_code == 409
    err = res.json()
    assert err["code"] == "INVALID_STATE_TRANSITION"
    assert "dispatch-outcome" in err["detail"].lower()


async def test_06_release_directly_to_unknown_rejected(client: AsyncClient) -> None:
    """6. Attempts to release directly to UNKNOWN are rejected with 409."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id)

    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/lease/release",
        json={"fencing_token": ctx["fencing_token"], "target_status": "UNKNOWN"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": str(ctx["worker_key"])},
    )
    assert res.status_code == 409
    err = res.json()
    assert err["code"] == "INVALID_STATE_TRANSITION"
    assert "dispatch-outcome" in err["detail"].lower()


async def test_07_release_directly_to_cancelled_rejected(client: AsyncClient) -> None:
    """7. Attempts to release directly to CANCELLED are rejected with 409."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id)

    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/lease/release",
        json={"fencing_token": ctx["fencing_token"], "target_status": "CANCELLED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": str(ctx["worker_key"])},
    )
    assert res.status_code == 409
    err = res.json()
    assert err["code"] == "INVALID_STATE_TRANSITION"


async def test_08_release_directly_to_expired_rejected(client: AsyncClient) -> None:
    """8. Attempts to release directly to EXPIRED are rejected with 409."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id)

    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/lease/release",
        json={"fencing_token": ctx["fencing_token"], "target_status": "EXPIRED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": str(ctx["worker_key"])},
    )
    assert res.status_code == 409
    err = res.json()
    assert err["code"] == "INVALID_STATE_TRANSITION"


async def test_09_rejected_requests_leave_action_lease_and_outbox_unchanged(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """9. Rejected requests leave action state, lease ownership and outbox state unchanged."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id)
    action_id = UUID(str(ctx["action_id"]))

    # Attempt illegal release to SUCCEEDED
    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/lease/release",
        json={"fencing_token": ctx["fencing_token"], "target_status": "SUCCEEDED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": str(ctx["worker_key"])},
    )
    assert res.status_code == 409

    # Verify action remains DISPATCHING with active lease
    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )
    act_row = (
        await db_session.execute(
            text(
                "SELECT status, worker_id, lease_expires_at, last_fencing_token, version "
                "FROM execution.actions WHERE id = :id;"
            ),
            {"id": action_id},
        )
    ).fetchone()

    assert act_row is not None
    assert act_row.status == "DISPATCHING"
    assert act_row.worker_id == ctx["worker_id"]
    assert act_row.lease_expires_at is not None
    assert act_row.last_fencing_token == ctx["fencing_token"]
    assert act_row.version == ctx["version"]

    # Verify outbox remains DISPATCHING
    outbox_row = (
        await db_session.execute(
            text(
                "SELECT status, fencing_token FROM execution.dispatch_outbox WHERE action_id = :id;"
            ),
            {"id": action_id},
        )
    ).fetchone()
    assert outbox_row is not None
    assert outbox_row.status == "DISPATCHING"
    assert outbox_row.fencing_token == ctx["fencing_token"]


async def test_10_stale_fencing_token_cannot_release_lease(client: AsyncClient) -> None:
    """10. Stale fencing tokens cannot release a lease."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id)

    stale_token = int(ctx["fencing_token"]) + 999
    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/lease/release",
        json={"fencing_token": stale_token, "target_status": "QUEUED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": str(ctx["worker_key"])},
    )
    assert res.status_code == 409
    err = res.json()
    assert err["code"] == "STALE_WORKER"


async def test_11_worker_cannot_release_another_workers_lease(client: AsyncClient) -> None:
    """11. A worker cannot release another worker's lease."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id, worker_name="WorkerOwner")
    worker_b_key, _ = await create_test_worker_agent(
        tenant_id, str(ctx["env_id"]), name="WorkerAttacker"
    )

    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/lease/release",
        json={"fencing_token": ctx["fencing_token"], "target_status": "QUEUED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_b_key},
    )
    assert res.status_code == 409
    err = res.json()
    assert err["code"] == "STALE_WORKER"
    assert "owned by" in (err.get("detail") or err.get("title") or "").lower()


async def test_12_normal_dispatch_outcome_continues_to_work(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """12. Normal dispatch-outcome reporting continues to work through dedicated endpoint."""
    tenant_id = str(uuid4())
    ctx = await _create_and_lease_action(client, tenant_id)
    action_id = UUID(str(ctx["action_id"]))

    res = await client.post(
        f"/api/v1/executions/{ctx['action_id']}/dispatch/outcome",
        json={
            "fencing_token": ctx["fencing_token"],
            "outcome": "SUCCEEDED",
            "http_status_code": 200,
            "response_payload": {"applied": True},
            "latency_ms": 45,
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": str(ctx["worker_key"])},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "SUCCEEDED"
    assert data["worker_id"] is None
    assert data["lease_expires_at"] is None

    # Verify outbox is marked PROCESSED
    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )
    outbox_row = (
        await db_session.execute(
            text("SELECT status FROM execution.dispatch_outbox WHERE action_id = :id;"),
            {"id": action_id},
        )
    ).fetchone()
    assert outbox_row is not None
    assert outbox_row.status == "PROCESSED"
