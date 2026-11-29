"""Integration tests for atomic state transitions, optimistic locking, and database triggers."""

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
    """Ensure engine is disposed after each test to prevent event-loop pollution."""
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


async def test_database_trigger_enforces_permitted_state_transitions() -> None:
    """Verify that PostgreSQL trigger trg_enforce_action_state_transitions blocks illegal transitions."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    action_id = str(uuid4())

    settings = get_settings()
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")

    engine = create_async_engine(url, echo=False)
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.actions (
                    id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                    operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                    wire_payload_digest, expected_outcome, correlation_id
                ) VALUES (
                    :id, :tid, :env_id, :agent_id, :idem, :inv,
                    gen_random_uuid(), 'test', 'target', 'PROPOSED', 'hash', '{}'::jsonb,
                    'digest', '{}'::jsonb, 'corr'
                );
                """
            ),
            {
                "id": action_id,
                "tid": tenant_id,
                "env_id": env_id,
                "agent_id": agent_id,
                "idem": f"idem-{uuid4()}",
                "inv": f"inv-{uuid4()}",
            },
        )
        await session.commit()

        # Re-set tenant context for new transaction
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        # Attempt illegal transition: PROPOSED -> SUCCEEDED directly via SQL
        with pytest.raises(Exception) as exc_info:
            await session.execute(
                text("UPDATE execution.actions SET status = 'SUCCEEDED' WHERE id = :id"),
                {"id": action_id},
            )
            await session.commit()

        assert "illegal state transition from proposed to succeeded" in str(exc_info.value).lower()
    await engine.dispose()


async def test_optimistic_locking_version_check(client: AsyncClient) -> None:
    """Verify optimistic version check rejects state transition with mismatched version."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "config.update",
            "target_system": "vault",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"version-test-{uuid4()}",
            "payload": {"key": "secret"},
            "expected_outcome": {"updated": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]
    version = res.json()["version"]

    # Submit transition with wrong expected_version
    res_conflict = await client.post(
        f"/api/v1/executions/{action_id}/transitions",
        json={
            "target_status": "CANCELLED",
            "expected_version": version + 5,
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_conflict.status_code == 409
    assert res_conflict.json()["code"] == "INVALID_STATE_TRANSITION"

    # Submit with correct expected_version
    res_ok = await client.post(
        f"/api/v1/executions/{action_id}/transitions",
        json={
            "target_status": "CANCELLED",
            "expected_version": version,
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_ok.status_code == 200
    assert res_ok.json()["status"] == "CANCELLED"
    assert res_ok.json()["version"] == version + 1


async def test_terminal_state_cannot_transition(client: AsyncClient) -> None:
    """Verify an action in terminal SUCCEEDED status cannot transition to any new status."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "backup.create",
            "target_system": "s3",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"term-test-{uuid4()}",
            "payload": {"target": "cluster"},
            "expected_outcome": {"backed_up": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    action_id = res.json()["id"]

    # Authorize action
    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200

    # Acquire lease
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    token = res_acq.json()["last_fencing_token"]

    # Record SUCCEEDED outcome
    res_succ = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={"fencing_token": token, "outcome": "SUCCEEDED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_succ.status_code == 200
    curr_version = res_succ.json()["version"]

    # Attempt to transition out of SUCCEEDED
    res_illegal = await client.post(
        f"/api/v1/executions/{action_id}/transitions",
        json={"target_status": "QUEUED", "expected_version": curr_version},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_illegal.status_code == 409
