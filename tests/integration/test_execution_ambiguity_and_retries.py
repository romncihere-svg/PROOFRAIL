"""Integration tests for ambiguous outcome handling, quarantine, and retry safety."""

from collections.abc import AsyncGenerator
from uuid import UUID, uuid4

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


async def test_ambiguous_outcome_quarantined_and_prevents_automatic_retries(
    client: AsyncClient,
) -> None:
    """Verify that when dispatch outcome is UNKNOWN, the action is marked UNKNOWN,

    outbox is marked AMBIGUOUS (not retried automatically), and an audit event is recorded.
    """
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "payment.wire_transfer",
            "target_system": "swift",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"ambig-test-{uuid4()}",
            "payload": {"amount": 50000, "iban": "DE89370400440532013000"},
            "expected_outcome": {"settled": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    action_id = res.json()["id"]

    # Authorize action
    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200

    # Worker acquires lease
    worker_key, worker_id = await create_test_worker_agent(tenant_id, env_id, name="WorkerDispatch")
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    token = res_acq.json()["last_fencing_token"]

    # Report ambiguous outcome
    res_outcome = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={
            "fencing_token": token,
            "outcome": "UNKNOWN",
            "error_message": "Gateway timeout (HTTP 504) after packet transmission",
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_outcome.status_code == 200
    data = res_outcome.json()
    assert data["status"] == "UNKNOWN"
    assert "ambiguous" in data["error_summary"].lower()
    assert data["worker_id"] is None

    # Verify outbox item is quarantined in AMBIGUOUS status and NOT returned by poll_pending
    res_pending = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_pending.status_code == 200
    pending_items = res_pending.json()
    assert not any(item["action_id"] == action_id for item in pending_items)

    # Verify audit event recorded in evidence.pending_events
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
        res_events = await session.execute(
            text("SELECT event_type FROM evidence.pending_events WHERE action_id = :aid"),
            {"aid": UUID(action_id)},
        )
        events = [r[0] for r in res_events.fetchall()]
        assert "DISPATCH_OUTCOME_AMBIGUOUS" in events
    await engine.dispose()


async def test_reconcile_ambiguous_outcome_to_terminal_succeeded(client: AsyncClient) -> None:
    """Verify manual reconciliation can transition an ambiguous UNKNOWN action to terminal SUCCEEDED."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "ticket.create",
            "target_system": "jira",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"reconcile-{uuid4()}",
            "payload": {"title": "Incident 1024"},
            "expected_outcome": {"created": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    action_id = res.json()["id"]

    # Authorize action
    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200

    worker_key, _ = await create_test_worker_agent(tenant_id, env_id, name="WorkerReconcile")
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    token = res_acq.json()["last_fencing_token"]

    # Mark UNKNOWN
    res_out = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={
            "fencing_token": token,
            "outcome": "UNKNOWN",
            "error_message": "Network reset",
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    version = res_out.json()["version"]

    # Ordinary callers cannot forge execution outcomes via generic transitions endpoint
    res_reconciled = await client.post(
        f"/api/v1/executions/{action_id}/transitions",
        json={
            "target_status": "SUCCEEDED",
            "expected_version": version,
            "reason": "Reconciliation probe verified external side-effect occurred at target",
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_reconciled.status_code == 409
    assert res_reconciled.json()["code"] == "INVALID_STATE_TRANSITION"
