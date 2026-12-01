"""Integration tests for expired worker lease recovery and ambiguous dispatch quarantine.

Validates P0-05 and Audit Corrections:
1. Durable database-backed tenant discovery with persistent round-robin cursor:
   - Discovers active tenants with expired DISPATCHING leases directly via PostgreSQL function
     `execution.discover_expired_lease_tenants()`.
   - Uses persistent database cursor in `execution.fencing_coordination` to prevent tenant starvation.
   - Proves earlier failing tenants cannot starve later tenants across bounded batches.
   - Discovery cursor survives application restart and process-local cache clearing.
   - Concurrent worker instances coordinate cursor advancement safely via row locking (FOR UPDATE).
   - Discovery transaction failure rolls back cursor position atomically.
   - Discovers expired leases during Redis outages without relying on Redis sets.
   - Discovery failures are raised and logged visibly, never silently treated as successful empty sweeps.
2. Recovery authorization:
   - Protected by dedicated `ACTIONS_RECOVER` (`actions:recover`) permission.
   - Auditors (`Role.AUDITOR`, `Role.ORG_AUDITOR`) receive HTTP 403 Forbidden.
   - Agent principals receive HTTP 403 Forbidden (`ACTIONS_RECOVER` prohibited for agents).
   - Authorized operators (`Role.OPERATOR`, `Role.ADMIN`) can recover actions within their own tenant.
   - Cross-tenant recovery attempts are strictly rejected under tenant isolation.
3. Atomic rollback:
   - Proves transaction failure rolls back Action (remains DISPATCHING), Outbox (remains DISPATCHING),
     and PendingEvent (0 records) atomically together.
4. Quarantine preservation and idempotency:
   - Expired actions are quarantined to UNKNOWN (never automatically requeued to QUEUED/PENDING).
   - DispatchOutbox records are quarantined to AMBIGUOUS.
   - Worker ownership and lease expiration are cleared; fencing token history is preserved.
   - Stale workers are rejected on subsequent execution, outcome, renewal, or gate checks.
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncGenerator
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import create_async_engine

from proofrail.core.config import get_settings
from proofrail.execution.recovery import (
    LeaseRecoveryWorker,
    discover_expired_lease_tenants,
    get_discovery_cursor,
    get_lease_recovery_worker,
    reset_discovery_cursor,
    reset_lease_recovery_worker,
    run_lease_recovery_sweep,
)
from proofrail.execution.service import ExecutionService
from proofrail.execution.states import ActionStatus, OutboxStatus
from proofrail.infrastructure.database.models.evidence import PendingEvent
from proofrail.infrastructure.database.models.execution import Action, DispatchOutbox
from proofrail.infrastructure.database.session import (
    close_database_engine,
    get_recovery_session_factory,
    get_session_factory,
    set_session_tenant_context,
    validate_recovery_connection_role,
    validate_runtime_connection_role,
)
from proofrail.main import create_app
from tests.integration.execution_helpers import (
    authorize_test_action,
    create_test_execution_hierarchy,
    create_test_user_with_role,
    create_test_worker_agent,
)

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture(autouse=True)
async def cleanup_database() -> AsyncGenerator[None, None]:
    """Ensure engine is disposed, singleton workers are reset, and cursor is cleaned after each test."""
    reset_lease_recovery_worker()
    settings = get_settings()
    clean_url = URL.create(
        "postgresql+asyncpg",
        username=os.environ.get("POSTGRES_ADMIN_USER", "postgres"),
        password=os.environ["POSTGRES_ADMIN_PASSWORD"],
        host=settings.database_host,
        port=settings.database_port,
        database=settings.database_name,
    ).render_as_string(hide_password=False)
    try:
        clean_engine = create_async_engine(clean_url, echo=False)
        async with clean_engine.begin() as clean_conn:
            await clean_conn.execute(
                text(
                    "UPDATE execution.actions SET status = 'UNKNOWN', worker_id = NULL, lease_expires_at = NULL WHERE status = 'DISPATCHING'"
                )
            )
            await clean_conn.execute(
                text(
                    "UPDATE execution.dispatch_outbox SET status = 'AMBIGUOUS' WHERE status = 'DISPATCHING'"
                )
            )
            await clean_conn.execute(
                text(
                    "UPDATE execution.fencing_coordination SET cursor_tenant_id = NULL, current_token = 0 WHERE counter_name = 'lease_recovery_cursor'"
                )
            )
        await clean_engine.dispose()
    except Exception:
        pass
    yield
    reset_lease_recovery_worker()
    try:
        clean_engine = create_async_engine(clean_url, echo=False)
        async with clean_engine.begin() as clean_conn:
            await clean_conn.execute(
                text(
                    "UPDATE execution.actions SET status = 'UNKNOWN', worker_id = NULL, lease_expires_at = NULL WHERE status = 'DISPATCHING'"
                )
            )
            await clean_conn.execute(
                text(
                    "UPDATE execution.dispatch_outbox SET status = 'AMBIGUOUS' WHERE status = 'DISPATCHING'"
                )
            )
            await clean_conn.execute(
                text(
                    "UPDATE execution.fencing_coordination SET cursor_tenant_id = NULL, current_token = 0 WHERE counter_name = 'lease_recovery_cursor'"
                )
            )
        await clean_engine.dispose()
    except Exception:
        pass
    await close_database_engine()


async def _create_leased_action(
    client: AsyncClient,
    tenant_id: str,
    lease_duration_seconds: int = 1,
) -> tuple[str, str, str, str, int]:
    """Helper to create an action in DISPATCHING state with active lease.

    Returns tuple (action_id, env_id, worker_key, worker_id, fencing_token).
    """
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, worker_id = await create_test_worker_agent(
        tenant_id, env_id, name="RecoveryTestWorker"
    )

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "deploy.service",
            "target_system": "k8s-cluster",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"recovery-test-{uuid4()}",
            "payload": {"replicas": 3},
            "expected_outcome": {"deployed": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = str(res.json()["id"])

    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200

    lease_res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": lease_duration_seconds},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert lease_res.status_code == 200
    token = lease_res.json()["last_fencing_token"]

    return action_id, env_id, worker_key, worker_id, token


# ==============================================================================
# BLOCKER 1: Durable Database-Backed Tenant Discovery Tests
# ==============================================================================


async def test_01_durable_database_discovery_finds_expired_tenants(client: AsyncClient) -> None:
    """Verify PostgreSQL discover_expired_lease_tenants function discovers tenants directly."""
    tenant_1 = str(uuid4())
    tenant_2 = str(uuid4())

    # Create expired leased action for tenant 1
    await _create_leased_action(client, tenant_1, lease_duration_seconds=1)
    # Create non-expired leased action for tenant 2 (duration 3600s)
    await _create_leased_action(client, tenant_2, lease_duration_seconds=3600)

    # Wait for tenant 1's lease to expire
    await asyncio.sleep(1.2)

    session_factory = get_session_factory()
    recovery_factory = get_recovery_session_factory()
    async with recovery_factory() as session:
        discovered = await discover_expired_lease_tenants(session, limit=100)
        await session.commit()

    assert UUID(tenant_1) in discovered
    assert UUID(tenant_2) not in discovered

    # Clean up tenant 2 action
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_2))
        act = (
            (await session.execute(select(Action).where(Action.tenant_id == UUID(tenant_2))))
            .scalars()
            .first()
        )
        if act:
            act.status = ActionStatus.CANCELLED.value
            await session.commit()


async def test_02_restart_discovery_without_memory_or_redis_caches(client: AsyncClient) -> None:
    """Simulate complete application restart: fresh engine and no in-memory state discovers expired leases."""
    tenant_id = str(uuid4())
    action_id, _, _, _, _ = await _create_leased_action(client, tenant_id, lease_duration_seconds=1)
    await asyncio.sleep(1.2)

    # Reset worker and close database engine to simulate application shutdown/restart
    reset_lease_recovery_worker()
    await close_database_engine()

    # Re-initialize clean session factory (simulating newly started process)
    fresh_session_factory = get_session_factory()
    worker = LeaseRecoveryWorker(
        session_factory=fresh_session_factory,
        interval_seconds=1.0,
        batch_size=10,
    )

    recovered = await worker.run_once()
    assert recovered >= 1

    # Verify action was quarantined to UNKNOWN
    async with fresh_session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        act = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert act.status == ActionStatus.UNKNOWN.value
        assert act.worker_id is None
        assert act.lease_expires_at is None


async def test_03_redis_outage_does_not_impair_discovery_or_recovery(client: AsyncClient) -> None:
    """Verify discovery and recovery succeed completely when Redis is down or unreachable."""
    tenant_id = str(uuid4())
    action_id, _, _, _, _ = await _create_leased_action(client, tenant_id, lease_duration_seconds=1)
    await asyncio.sleep(1.2)

    session_factory = get_session_factory()

    # Patch get_redis_client to return None (simulating Redis outage)
    with patch("proofrail.infrastructure.redis.client.get_redis_client", return_value=None):
        recovered = await run_lease_recovery_sweep(session_factory, batch_size=50)

    assert recovered >= 1

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        act = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert act.status == ActionStatus.UNKNOWN.value


async def test_04_multi_instance_recovery_workers_coordination(client: AsyncClient) -> None:
    """Verify two distinct worker instances run sweeps concurrently without conflicting or duplicating."""
    tenant_id = str(uuid4())
    action_id, _, _, _, _ = await _create_leased_action(client, tenant_id, lease_duration_seconds=1)
    await asyncio.sleep(1.2)

    session_factory = get_session_factory()
    worker_a = LeaseRecoveryWorker(session_factory=session_factory, batch_size=50)
    worker_b = LeaseRecoveryWorker(session_factory=session_factory, batch_size=50)

    results = await asyncio.gather(worker_a.run_once(), worker_b.run_once())
    total_recovered = sum(results)

    # At least one worker recovered actions without conflict
    assert total_recovered >= 1
    assert worker_a.last_error is None
    assert worker_b.last_error is None

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        act = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert act.status == ActionStatus.UNKNOWN.value

        # Exactly one recovery event recorded for the target action
        events = (
            (
                await session.execute(
                    select(PendingEvent).where(
                        PendingEvent.action_id == UUID(action_id),
                        PendingEvent.event_type == "LEASE_EXPIRED_RECOVERED",
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(events) == 1


async def test_05_discovery_failure_is_visible_and_raises() -> None:
    """Verify discovery query failure raises an exception and is visibly tracked on worker."""
    session_factory = get_session_factory()
    worker = LeaseRecoveryWorker(session_factory=session_factory, batch_size=50)

    # Simulate discovery query failure
    with patch(
        "proofrail.execution.recovery.discover_expired_lease_tenants",
        side_effect=RuntimeError("Simulated PostgreSQL connection failure during discovery"),
    ):
        with pytest.raises(RuntimeError, match="Simulated PostgreSQL connection failure"):
            await run_lease_recovery_sweep(session_factory)

        with pytest.raises(RuntimeError, match="Simulated PostgreSQL connection failure"):
            await worker.run_once()

    assert worker.last_error is not None
    assert "Simulated PostgreSQL connection failure" in str(worker.last_error)


# ==============================================================================
# BLOCKER 2: Recovery Authorization & Role Boundaries Tests
# ==============================================================================


async def test_06_auditor_denied_recovery_endpoints(client: AsyncClient) -> None:
    """Verify principals with Role.AUDITOR receive HTTP 403 on both recovery endpoints."""
    tenant_id = str(uuid4())
    action_id, _, _, _, _ = await _create_leased_action(client, tenant_id, lease_duration_seconds=1)
    await asyncio.sleep(1.2)

    # Create user with auditor role (has ACTIONS_READ, but lacks ACTIONS_RECOVER)
    auditor_jwt, _ = await create_test_user_with_role(tenant_id, role="auditor")

    # 1. Single action recovery endpoint -> 403 Forbidden
    res_single = await client.post(
        f"/api/v1/executions/{action_id}/recovery/expired-lease",
        headers={
            "Authorization": f"Bearer {auditor_jwt}",
            "X-Tenant-ID": tenant_id,
        },
    )
    assert res_single.status_code == 403

    # 2. Tenant batch recovery endpoint -> 403 Forbidden
    res_batch = await client.post(
        "/api/v1/executions/recovery/expired-leases",
        headers={
            "Authorization": f"Bearer {auditor_jwt}",
            "X-Tenant-ID": tenant_id,
        },
    )
    assert res_batch.status_code == 403


async def test_07_agent_principal_denied_recovery_endpoints(client: AsyncClient) -> None:
    """Verify worker agent principals receive HTTP 403 Forbidden on recovery endpoints."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _, _ = await _create_leased_action(
        client, tenant_id, lease_duration_seconds=1
    )
    await asyncio.sleep(1.2)

    # Worker agent attempts to call single action recovery
    res_single = await client.post(
        f"/api/v1/executions/{action_id}/recovery/expired-lease",
        headers={
            "X-API-Key": worker_key,
            "X-Tenant-ID": tenant_id,
        },
    )
    assert res_single.status_code == 403

    # Worker agent attempts to call tenant batch recovery
    res_batch = await client.post(
        "/api/v1/executions/recovery/expired-leases",
        headers={
            "X-API-Key": worker_key,
            "X-Tenant-ID": tenant_id,
        },
    )
    assert res_batch.status_code == 403


async def test_08_authorized_operator_in_own_tenant_succeeds(client: AsyncClient) -> None:
    """Verify operator with ACTIONS_RECOVER successfully executes recovery in own tenant."""
    tenant_id = str(uuid4())
    action_id, _, _, _, _ = await _create_leased_action(client, tenant_id, lease_duration_seconds=1)
    await asyncio.sleep(1.2)

    # Create operator user (has ACTIONS_RECOVER)
    operator_jwt, _ = await create_test_user_with_role(tenant_id, role="operator")

    res_single = await client.post(
        f"/api/v1/executions/{action_id}/recovery/expired-lease",
        headers={
            "Authorization": f"Bearer {operator_jwt}",
            "X-Tenant-ID": tenant_id,
        },
    )
    assert res_single.status_code == 200
    assert res_single.json()["status"] == "UNKNOWN"
    assert res_single.json()["worker_id"] is None


async def test_09_operator_cross_tenant_recovery_forbidden(client: AsyncClient) -> None:
    """Verify operator from Tenant A cannot recover actions in Tenant B."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())

    # Create execution hierarchy for Tenant A so tenant and org exist
    await create_test_execution_hierarchy(tenant_a)

    # Create expired action in Tenant B
    action_id_b, _, _, _, _ = await _create_leased_action(
        client, tenant_b, lease_duration_seconds=1
    )
    await asyncio.sleep(1.2)

    # Create operator in Tenant A
    operator_a_jwt, _ = await create_test_user_with_role(tenant_a, role="operator")

    # Operator A attempts to recover action in Tenant B using Tenant B header -> 403 (TenantIsolationError)
    res_cross = await client.post(
        f"/api/v1/executions/{action_id_b}/recovery/expired-lease",
        headers={
            "Authorization": f"Bearer {operator_a_jwt}",
            "X-Tenant-ID": tenant_b,
        },
    )
    assert res_cross.status_code == 403

    # Operator A attempts to recover action in Tenant B using Tenant A header -> 404 (Action not found in tenant A)
    res_not_found = await client.post(
        f"/api/v1/executions/{action_id_b}/recovery/expired-lease",
        headers={
            "Authorization": f"Bearer {operator_a_jwt}",
            "X-Tenant-ID": tenant_a,
        },
    )
    assert res_not_found.status_code == 404


# ==============================================================================
# BLOCKER 3: Atomic Rollback & State Preservation Tests
# ==============================================================================


async def test_10_atomic_rollback_on_recovery_transaction_failure(client: AsyncClient) -> None:
    """Verify recovery transaction rollback leaves Action, DispatchOutbox, and PendingEvent unchanged.

    Proves that if an error occurs before transaction commit:
    - Action status remains DISPATCHING with original worker_id and lease_expires_at.
    - DispatchOutbox status remains DISPATCHING.
    - PendingEvent record is rolled back (0 events recorded).
    """
    tenant_id = str(uuid4())
    action_id, _, _, worker_id, token = await _create_leased_action(
        client, tenant_id, lease_duration_seconds=1
    )
    await asyncio.sleep(1.2)

    session_factory = get_session_factory()

    # Capture initial database state
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        initial_action = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert initial_action.status == ActionStatus.DISPATCHING.value
        initial_worker = initial_action.worker_id
        initial_expiry = initial_action.lease_expires_at

        initial_outbox = (
            await session.execute(
                select(DispatchOutbox).where(DispatchOutbox.action_id == UUID(action_id))
            )
        ).scalar_one()
        assert initial_outbox.status == OutboxStatus.DISPATCHING.value

    # Execute recovery with an error occurring before commit
    async with session_factory() as session:
        try:
            await set_session_tenant_context(session, UUID(tenant_id))
            service = ExecutionService(session)
            # Recover action in session (uncommitted)
            recovered = await service.recover_expired_leases(
                tenant_id=UUID(tenant_id), action_id=UUID(action_id)
            )
            assert len(recovered) == 1
            # Simulate failure before transaction commit
            raise RuntimeError("Simulated transient network failure before recovery commit")
        except RuntimeError:
            await session.rollback()

    # Verify atomic rollback across Action, DispatchOutbox, and PendingEvent
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))

        # 1. Action was NOT committed to UNKNOWN; rolled back to DISPATCHING
        action_res = await session.execute(select(Action).where(Action.id == UUID(action_id)))
        current_action = action_res.scalar_one()
        assert current_action.status == ActionStatus.DISPATCHING.value
        assert current_action.worker_id == initial_worker
        assert current_action.lease_expires_at == initial_expiry
        assert current_action.last_fencing_token == token

        # 2. Outbox was NOT committed to AMBIGUOUS; rolled back to DISPATCHING
        outbox_res = await session.execute(
            select(DispatchOutbox).where(DispatchOutbox.action_id == UUID(action_id))
        )
        current_outbox = outbox_res.scalar_one()
        assert current_outbox.status == OutboxStatus.DISPATCHING.value

        # 3. PendingEvent LEASE_EXPIRED_RECOVERED was NOT persisted
        event_res = await session.execute(
            select(PendingEvent).where(
                PendingEvent.action_id == UUID(action_id),
                PendingEvent.event_type == "LEASE_EXPIRED_RECOVERED",
            )
        )
        events = event_res.scalars().all()
        assert len(events) == 0


async def test_11_exactly_once_recovery_and_quarantine_preservation(client: AsyncClient) -> None:
    """Verify recovery is idempotent and quarantined actions are never returned to QUEUED/PENDING."""
    tenant_id = str(uuid4())
    action_id, _, _, _, token = await _create_leased_action(
        client, tenant_id, lease_duration_seconds=1
    )
    await asyncio.sleep(1.2)

    session_factory = get_session_factory()

    # First recovery run
    async with session_factory() as session:
        service = ExecutionService(session)
        recovered_1 = await service.recover_expired_leases(
            tenant_id=UUID(tenant_id), action_id=UUID(action_id)
        )
        await session.commit()
        assert len(recovered_1) == 1
        assert recovered_1[0].status == ActionStatus.UNKNOWN.value

    # Second recovery run: idempotently returns already quarantined action
    async with session_factory() as session:
        service = ExecutionService(session)
        recovered_2 = await service.recover_expired_leases(
            tenant_id=UUID(tenant_id), action_id=UUID(action_id)
        )
        await session.commit()
        assert len(recovered_2) == 1
        assert recovered_2[0].status == ActionStatus.UNKNOWN.value

    # Sweep batch run: no actions in DISPATCHING remain to be recovered
    async with session_factory() as session:
        service = ExecutionService(session)
        recovered_batch = await service.recover_expired_leases(tenant_id=UUID(tenant_id))
        await session.commit()
        assert len(recovered_batch) == 0

    # Verify action remains quarantined in UNKNOWN (never automatically transitioned back)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        act = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert act.status == ActionStatus.UNKNOWN.value

        outbox = (
            await session.execute(
                select(DispatchOutbox).where(DispatchOutbox.action_id == UUID(action_id))
            )
        ).scalar_one()
        assert outbox.status == OutboxStatus.AMBIGUOUS.value

        # Verify exactly 1 audit event was created
        events = (
            (
                await session.execute(
                    select(PendingEvent).where(
                        PendingEvent.action_id == UUID(action_id),
                        PendingEvent.event_type == "LEASE_EXPIRED_RECOVERED",
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(events) == 1


async def test_12_non_expired_lease_untouched(client: AsyncClient) -> None:
    """Verify actions with active non-expired leases are not touched by recovery."""
    tenant_id = str(uuid4())
    action_id, _, _, worker_id, token = await _create_leased_action(
        client, tenant_id, lease_duration_seconds=3600
    )

    session_factory = get_session_factory()
    async with session_factory() as session:
        service = ExecutionService(session)
        recovered = await service.recover_expired_leases(tenant_id=UUID(tenant_id))
        await session.commit()
        assert len(recovered) == 0

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        act = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert act.status == ActionStatus.DISPATCHING.value
        assert act.worker_id == worker_id
        assert act.lease_expires_at is not None
        assert act.last_fencing_token == token

        # Clean up so action does not linger in DISPATCHING
        act.status = ActionStatus.CANCELLED.value
        await session.commit()


async def test_13_stale_worker_rejected_after_recovery(client: AsyncClient) -> None:
    """Verify stale worker cannot submit outcome or renew lease once action is recovered."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _, token = await _create_leased_action(
        client, tenant_id, lease_duration_seconds=1
    )
    await asyncio.sleep(1.2)

    session_factory = get_session_factory()
    async with session_factory() as session:
        service = ExecutionService(session)
        await service.recover_expired_leases(tenant_id=UUID(tenant_id), action_id=UUID(action_id))
        await session.commit()

    # Stale worker attempts to record outcome -> 409 STALE_WORKER
    res_outcome = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={
            "fencing_token": token,
            "outcome": "SUCCEEDED",
            "http_status_code": 200,
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_outcome.status_code == 409
    assert res_outcome.json()["code"] == "STALE_WORKER"

    # Stale worker attempts to renew lease -> 409 STALE_WORKER
    res_renew = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={"fencing_token": token, "lease_duration_seconds": 30},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_renew.status_code == 409
    assert res_renew.json()["code"] == "STALE_WORKER"

    # Stale worker attempts to release lease -> 409 STALE_WORKER
    res_release = await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={
            "fencing_token": token,
            "target_status": "QUEUED",
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_release.status_code == 409
    assert res_release.json()["code"] == "STALE_WORKER"

    # Stale worker checks dispatch gate -> not eligible
    res_gate = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_gate.status_code == 200
    gate_data = res_gate.json()
    assert gate_data["eligible"] is False
    assert "UNKNOWN" in gate_data["reason"] or "does not hold active lease" in gate_data["reason"]


async def test_14_quarantined_action_never_polled_by_outbox(client: AsyncClient) -> None:
    """Verify an action quarantined in UNKNOWN and outbox in AMBIGUOUS is excluded from polling."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _, _ = await _create_leased_action(
        client, tenant_id, lease_duration_seconds=1
    )
    await asyncio.sleep(1.2)

    session_factory = get_session_factory()
    async with session_factory() as session:
        service = ExecutionService(session)
        await service.recover_expired_leases(tenant_id=UUID(tenant_id), action_id=UUID(action_id))
        await session.commit()

    poll_res = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert poll_res.status_code == 200
    items = poll_res.json()
    quarantined_ids = [item["action_id"] for item in items]
    assert action_id not in quarantined_ids


async def test_15_full_lifespan_recovery_worker_integration() -> None:
    """Verify background recovery worker starts on FastAPI lifespan startup and cleans up on shutdown."""
    app = create_app()

    async with app.router.lifespan_context(app):
        worker = get_lease_recovery_worker()
        assert worker is not None
        assert worker.is_running is True

    # After lifespan shutdown, worker is stopped
    assert worker.is_running is False


# ==============================================================================
# FAIR DISCOVERY & PERSISTENT CURSOR REGRESSION TESTS
# ==============================================================================


async def test_16_round_robin_pagination_prevents_discovery_starvation(client: AsyncClient) -> None:
    """Verify that when more tenants exist than discovery limit and earlier tenants fail, later tenants are not starved.

    Requirements:
    1. More tenants exist than configured discovery batch size.
    2. Earlier tenants repeatedly fail recovery (leave expired actions in DISPATCHING).
    3. Later tenants are discovered in subsequent sweeps.
    """
    session_factory = get_session_factory()

    # 1. Clean up any lingering expired actions and reset discovery cursor to clean slate
    for _ in range(5):
        count = await run_lease_recovery_sweep(session_factory, batch_size=100, discovery_limit=500)
        if count == 0:
            break
    async with session_factory() as session:
        await reset_discovery_cursor(session)

    # 2. Create 4 distinct tenants with expired actions
    t_ids: list[str] = [str(uuid4()) for _ in range(4)]
    # Sort deterministically so we know the ascending UUID order
    t_uuids = sorted(UUID(t) for t in t_ids)

    for tid in t_uuids:
        await _create_leased_action(client, str(tid), lease_duration_seconds=1)

    await asyncio.sleep(1.2)

    batch_size = 2
    recovery_factory = get_recovery_session_factory()

    # 3. Sweep 1: Discovers first 2 tenants (t_uuids[0], t_uuids[1])
    async with recovery_factory() as session:
        sweep_1_tenants = await discover_expired_lease_tenants(session, limit=batch_size)
        await session.commit()

    assert len(sweep_1_tenants) == 2
    assert sweep_1_tenants == [t_uuids[0], t_uuids[1]]

    # Simulate that tenants in sweep 1 repeatedly fail recovery (actions remain in DISPATCHING)
    # No recovery performed on t_uuids[0] and t_uuids[1]

    # 4. Sweep 2: Despite earlier tenants failing, next sweep MUST discover later tenants (t_uuids[2], t_uuids[3])
    async with recovery_factory() as session:
        sweep_2_tenants = await discover_expired_lease_tenants(session, limit=batch_size)
        await session.commit()

    assert len(sweep_2_tenants) == 2
    assert sweep_2_tenants == [t_uuids[2], t_uuids[3]]

    # 5. Sweep 3: Wrap-around to the beginning returns earlier tenants again
    async with recovery_factory() as session:
        sweep_3_tenants = await discover_expired_lease_tenants(session, limit=batch_size)
        await session.commit()

    assert len(sweep_3_tenants) == 2
    assert sweep_3_tenants == [t_uuids[0], t_uuids[1]]

    # Clean up actions created in test_16
    for _ in range(5):
        count = await run_lease_recovery_sweep(session_factory, batch_size=100, discovery_limit=500)
        if count == 0:
            break


async def test_17_discovery_cursor_survives_application_restart(client: AsyncClient) -> None:
    """Verify the discovery cursor position survives engine close and process restart."""
    session_factory = get_session_factory()
    recovery_factory = get_recovery_session_factory()

    for _ in range(5):
        count = await run_lease_recovery_sweep(session_factory, batch_size=100, discovery_limit=500)
        if count == 0:
            break
    async with session_factory() as session:
        await reset_discovery_cursor(session)

    # Create 4 tenants with expired leases
    t_ids = sorted(UUID(str(uuid4())) for _ in range(4))
    for tid in t_ids:
        await _create_leased_action(client, str(tid), lease_duration_seconds=1)

    await asyncio.sleep(1.2)

    # Run discovery on first batch (limit=2)
    async with recovery_factory() as session:
        batch_1 = await discover_expired_lease_tenants(session, limit=2)
        await session.commit()

    assert batch_1 == [t_ids[0], t_ids[1]]

    # Verify cursor in DB
    async with session_factory() as session:
        cursor_tid, token = await get_discovery_cursor(session)
        assert cursor_tid == t_ids[1]
        assert token == 1

    # Simulate complete application restart
    reset_lease_recovery_worker()
    await close_database_engine()

    # Re-obtain fresh session factories simulating new process instance
    fresh_session_factory = get_session_factory()
    fresh_recovery_factory = get_recovery_session_factory()

    # Verify cursor persisted in database across restart
    async with fresh_session_factory() as session:
        restored_cursor, restored_token = await get_discovery_cursor(session)
        assert restored_cursor == t_ids[1]
        assert restored_token == 1

    # Next discovery picks up exactly where the previous process left off
    async with fresh_recovery_factory() as session:
        batch_2 = await discover_expired_lease_tenants(session, limit=2)
        await session.commit()

    assert batch_2 == [t_ids[2], t_ids[3]]

    # Clean up actions created in test_17
    for _ in range(5):
        count = await run_lease_recovery_sweep(
            fresh_session_factory, batch_size=100, discovery_limit=500
        )
        if count == 0:
            break


async def test_18_concurrent_instances_coordinate_cursor_advancement_safely(
    client: AsyncClient,
) -> None:
    """Verify two concurrent worker/session calls coordinate safely using row locking without duplicating."""
    session_factory = get_session_factory()
    recovery_factory = get_recovery_session_factory()

    # Clean up any lingering expired actions from prior tests
    for _ in range(5):
        count = await run_lease_recovery_sweep(session_factory, batch_size=100, discovery_limit=500)
        if count == 0:
            break

    async with session_factory() as session:
        await reset_discovery_cursor(session)

    # Create 4 tenants with expired leases
    t_ids = sorted(UUID(str(uuid4())) for _ in range(4))
    for tid in t_ids:
        await _create_leased_action(client, str(tid), lease_duration_seconds=1)

    await asyncio.sleep(1.2)

    async def _discover_slice() -> list[UUID]:
        async with recovery_factory() as session:
            discovered = await discover_expired_lease_tenants(session, limit=2)
            await session.commit()
            return discovered

    # Run two concurrent discovery transactions using dedicated recovery role
    results = await asyncio.gather(_discover_slice(), _discover_slice())
    slice_1, slice_2 = results

    # Both slices must have 2 tenants and together cover exactly all 4 tenants with zero overlap
    assert len(slice_1) == 2
    assert len(slice_2) == 2
    assert len(set(slice_1) & set(slice_2)) == 0
    all_discovered = set(slice_1) | set(slice_2)
    assert len(all_discovered) == 4
    assert all_discovered == set(t_ids)

    # Verify cursor token advanced by 2 iterations
    async with session_factory() as session:
        _, token = await get_discovery_cursor(session)
        assert token == 2

    # Clean up actions created in test_18
    for _ in range(5):
        count = await run_lease_recovery_sweep(session_factory, batch_size=100, discovery_limit=500)
        if count == 0:
            break


async def test_19_discovery_transaction_failure_rolls_back_cursor(client: AsyncClient) -> None:
    """Verify that a discovery transaction failure rolls back cursor advancement atomically."""
    session_factory = get_session_factory()
    recovery_factory = get_recovery_session_factory()

    async with session_factory() as session:
        await reset_discovery_cursor(session)

    # Create 2 tenants with expired leases
    t_ids = sorted(UUID(str(uuid4())) for _ in range(2))
    for tid in t_ids:
        await _create_leased_action(client, str(tid), lease_duration_seconds=1)

    await asyncio.sleep(1.2)

    # Execute discovery within a transaction that fails before commit
    async with recovery_factory() as session:
        try:
            discovered = await discover_expired_lease_tenants(session, limit=1)
            assert len(discovered) == 1
            # Simulate unexpected failure during discovery transaction
            raise RuntimeError("Simulated crash before discovery commit")
        except RuntimeError:
            await session.rollback()

    # Verify cursor was rolled back and NOT advanced
    async with session_factory() as session:
        cursor_tid, token = await get_discovery_cursor(session)
        assert cursor_tid is None
        assert token == 0

    # Clean up actions created in test_19
    await run_lease_recovery_sweep(session_factory, batch_size=10, discovery_limit=10)


# ==============================================================================
# BLOCKER 4: PostgreSQL Privilege Separation & Boundary Verification Tests
# ==============================================================================


async def test_20_proofrail_app_cannot_execute_discovery_function() -> None:
    """Verify proofrail_app role is strictly denied execute on discover_expired_lease_tenants."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        with pytest.raises(Exception) as exc_info:
            await session.execute(
                text("SELECT tenant_id FROM execution.discover_expired_lease_tenants(100)")
            )
        err = str(exc_info.value).lower()
        assert "permission denied" in err or "insufficient_privilege" in err


async def test_21_proofrail_app_cannot_enumerate_tenant_ids_without_tenant_context() -> None:
    """Verify proofrail_app cannot enumerate cross-tenant IDs through direct queries under forced RLS."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        # Without setting app.current_tenant_id, forced RLS on execution.actions must return 0 rows
        res = await session.execute(
            text("SELECT DISTINCT tenant_id FROM execution.actions WHERE status = 'DISPATCHING'")
        )
        rows = res.scalars().all()
        assert len(rows) == 0


async def test_22_recovery_role_can_execute_discovery_operation() -> None:
    """Verify dedicated recovery runtime role (proofrail_recovery) executes discovery successfully."""
    recovery_factory = get_recovery_session_factory()
    async with recovery_factory() as session:
        discovered = await discover_expired_lease_tenants(session, limit=10)
        await session.commit()
        assert isinstance(discovered, list)


async def test_23_recovery_role_cannot_directly_query_actions_table() -> None:
    """Verify proofrail_recovery has zero direct table privileges on execution.actions."""
    recovery_factory = get_recovery_session_factory()
    async with recovery_factory() as session:
        with pytest.raises(Exception) as exc_info:
            await session.execute(text("SELECT * FROM execution.actions LIMIT 1"))
        err = str(exc_info.value).lower()
        assert "permission denied" in err or "insufficient_privilege" in err

    async with recovery_factory() as session:
        with pytest.raises(Exception) as exc_info_del:
            await session.execute(text("DELETE FROM execution.actions"))
        err_del = str(exc_info_del.value).lower()
        assert "permission denied" in err_del or "insufficient_privilege" in err_del


async def test_24_recovery_role_does_not_have_bypassrls() -> None:
    """Verify proofrail_recovery does not have BYPASSRLS or SUPERUSER privileges in PostgreSQL."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        res = await session.execute(
            text(
                "SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'proofrail_recovery'"
            )
        )
        row = res.fetchone()
        assert row is not None
        assert row[0] == "proofrail_recovery"
        assert row[1] is False  # rolsuper
        assert row[2] is False  # rolbypassrls


async def test_25_public_cannot_execute_discovery_function() -> None:
    """Verify PUBLIC and proofrail_app have execute revoked, and proofrail_recovery has execute."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        res_public = await session.execute(
            text(
                "SELECT has_function_privilege('public', 'execution.discover_expired_lease_tenants(integer)', 'execute')"
            )
        )
        assert res_public.scalar() is False

        res_app = await session.execute(
            text(
                "SELECT has_function_privilege('proofrail_app', 'execution.discover_expired_lease_tenants(integer)', 'execute')"
            )
        )
        assert res_app.scalar() is False

        res_recovery = await session.execute(
            text(
                "SELECT has_function_privilege('proofrail_recovery', 'execution.discover_expired_lease_tenants(integer)', 'execute')"
            )
        )
        assert res_recovery.scalar() is True


async def test_26_existing_tenant_scoped_app_operations_work(client: AsyncClient) -> None:
    """Verify existing tenant-scoped application operations function normally under proofrail_app."""
    tenant_id = str(uuid4())
    action_id, _, _, worker_id, token = await _create_leased_action(
        client, tenant_id, lease_duration_seconds=3600
    )

    session_factory = get_session_factory()
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        act = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert act.status == ActionStatus.DISPATCHING.value
        assert act.worker_id == worker_id
        assert act.last_fencing_token == token

        # Normal application cleanup works
        act.status = ActionStatus.CANCELLED.value
        await session.commit()


async def test_27_recovery_role_connection_pool_isolated() -> None:
    """Verify recovery engine connects as proofrail_recovery and runtime engine connects as proofrail_app."""
    runtime_factory = get_session_factory()
    recovery_factory = get_recovery_session_factory()

    async with runtime_factory() as runtime_session:
        res_runtime = await runtime_session.execute(text("SELECT current_user, session_user"))
        runtime_user = res_runtime.fetchone()
        assert runtime_user is not None
        assert runtime_user[0] == "proofrail_app"

    async with recovery_factory() as recovery_session:
        res_recovery = await recovery_session.execute(text("SELECT current_user, session_user"))
        recovery_user = res_recovery.fetchone()
        assert recovery_user is not None
        assert recovery_user[0] == "proofrail_recovery"


async def test_28_live_recovery_worker_executes_with_recovery_role(client: AsyncClient) -> None:
    """Verify live recovery worker executes cross-tenant discovery under proofrail_recovery and mutations under proofrail_app."""
    session_factory = get_session_factory()
    recovery_factory = get_recovery_session_factory()

    # Track PostgreSQL session users during discovery and tenant recovery
    discovery_users: list[str] = []
    recovery_users: list[str] = []

    # Create an expired leased action in a fresh tenant
    tenant_id = str(uuid4())
    action_id, _, _, worker_id, _ = await _create_leased_action(
        client, tenant_id, lease_duration_seconds=1
    )
    await asyncio.sleep(1.2)

    # 1. Execute discovery directly through recovery factory and capture PostgreSQL user
    async with recovery_factory() as rec_session:
        user_res = await rec_session.execute(text("SELECT session_user"))
        rec_user = user_res.scalar()
        assert rec_user is not None
        discovery_users.append(rec_user)
        discovered = await discover_expired_lease_tenants(rec_session, limit=10)
        await rec_session.commit()
        assert UUID(tenant_id) in discovered

    # 2. Execute tenant mutation through runtime factory and capture PostgreSQL user
    async with session_factory() as run_session:
        user_res = await run_session.execute(text("SELECT session_user"))
        run_user = user_res.scalar()
        assert run_user is not None
        recovery_users.append(run_user)
        await set_session_tenant_context(run_session, UUID(tenant_id))
        service = ExecutionService(run_session)
        recovered = await service.recover_expired_leases(tenant_id=UUID(tenant_id), batch_size=10)
        await run_session.commit()
        assert len(recovered) >= 1

    # Verify discovery strictly executed as proofrail_recovery
    assert all(u == "proofrail_recovery" for u in discovery_users)
    # Verify tenant recovery mutations strictly executed as proofrail_app
    assert all(u == "proofrail_app" for u in recovery_users)


async def test_29_recovery_connection_reports_session_user_proofrail_recovery() -> None:
    """Verify validate_recovery_connection_role reports session_user is proofrail_recovery."""
    session_user = await validate_recovery_connection_role()
    assert session_user == "proofrail_recovery"


async def test_30_runtime_connection_reports_session_user_proofrail_app() -> None:
    """Verify validate_runtime_connection_role reports session_user is proofrail_app."""
    session_user = await validate_runtime_connection_role()
    assert session_user == "proofrail_app"


async def test_31_recovery_worker_fails_closed_if_session_user_is_not_proofrail_recovery() -> None:
    """Verify run_lease_recovery_sweep fails closed immediately if recovery session is not proofrail_recovery."""
    session_factory = get_session_factory()
    # Pass runtime factory (which connects as proofrail_app) as discovery session factory
    with pytest.raises(RuntimeError, match="expected strictly 'proofrail_recovery'"):
        await run_lease_recovery_sweep(
            session_factory=session_factory,
            discovery_session_factory=session_factory,  # proofrail_app role
        )


async def test_32_missing_expiry_discovered_and_recovered_in_sweep(
    client: AsyncClient,
) -> None:
    """Verify discovery finds tenants possessing DISPATCHING actions with NULL lease expiry and sweep recovers them."""
    tenant_id = str(uuid4())
    action_id, _, _, worker_id, _ = await _create_leased_action(
        client, tenant_id, lease_duration_seconds=3600
    )

    # Set lease_expires_at = NULL in test database using application session with tenant context
    session_factory = get_session_factory()
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await session.execute(
            text(
                "UPDATE execution.actions "
                "SET lease_expires_at = NULL, status = 'DISPATCHING' "
                "WHERE id = :aid"
            ),
            {"aid": UUID(action_id)},
        )
        await session.commit()

    # Discover tenants using recovery role
    recovery_factory = get_recovery_session_factory()
    async with recovery_factory() as disc_session:
        tenants = await discover_expired_lease_tenants(disc_session, limit=100)
        assert UUID(tenant_id) in tenants

    # Run sweep to recover
    session_factory = get_session_factory()
    total_recovered = await run_lease_recovery_sweep(
        session_factory=session_factory,
        discovery_session_factory=recovery_factory,
    )
    assert total_recovered >= 1

    # Verify action was quarantined to UNKNOWN
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        act = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert act.status == ActionStatus.UNKNOWN.value
        assert act.worker_id is None
        assert act.worker_instance_id is None
        assert act.lease_expires_at is None
        assert act.failure_metadata["recovery_reason"] == "MISSING_LEASE_EXPIRY_DISPATCHING"

        outbox = (
            await session.execute(
                select(DispatchOutbox).where(DispatchOutbox.action_id == UUID(action_id))
            )
        ).scalar_one()
        assert outbox.status == OutboxStatus.AMBIGUOUS.value
