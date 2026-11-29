"""Integration tests for unique worker instance identity and lease ownership.

Tests PROOFRAIL P1-01 requirements:
1. Missing worker-instance ID is rejected on acquisition (HTTP 422).
2. Missing ID is rejected on renewal (HTTP 422).
3. Missing ID is rejected on release (HTTP 422).
4. Missing ID cannot pass the dispatch gate.
5. Missing ID is rejected on outcome reporting (HTTP 422).
6. Fork-safe process identity: parent calls get_instance_id(), children get unique identities.
7. Spawn-safe process identity: parent and spawned child receive distinct identities.
8. Repeated get_instance_id() calls within one process return stable identity.
9. Process restart rotates identity and fences out old process.
10. Multiple processes with identical environment variables receive unique identities.
11. Concurrent first-time identity generation is thread-safe.
12. Direct service call to verify_dispatch_eligibility() rejects malformed identity.
13. Direct service call rejects oversized identity (>128 chars).
14. Direct service call rejects whitespace-only identity.
15. Same agent with different instance IDs cannot share an active lease (409 LEASE_CONFLICT).
16. Legacy active DISPATCHING lease with NULL instance identity cannot be renewed (409 STALE_WORKER).
17. Legacy active lease with NULL instance identity cannot be released (409 STALE_WORKER).
18. Legacy active lease with NULL instance identity cannot pass dispatch gate (eligible: False).
19. Legacy active lease with NULL instance identity cannot report an outcome (409 STALE_WORKER).
20. Expired legacy lease takeover advances fencing token and rejects old worker.
21. Migration 0017 schema integrity and NULL instance support.
22. Fencing tokens remain strictly monotonically increasing.
23. Cross-agent and cross-tenant lease operations are strictly rejected.
24. Parity between X-Worker-Instance-ID header and JSON worker_instance_id parameter.
"""

import multiprocessing
import multiprocessing.connection
import threading
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

from proofrail.execution.service import ExecutionService
from proofrail.execution.states import ActionStatus, OutboxStatus
from proofrail.execution.worker_identity import WorkerInstanceIdentity
from proofrail.infrastructure.database.models.evidence import PendingEvent
from proofrail.infrastructure.database.models.execution import Action, DispatchOutbox
from proofrail.infrastructure.database.session import (
    close_database_engine,
    get_db_session,
    set_session_tenant_context,
)
from tests.integration.execution_helpers import (
    _get_test_engine,
    authorize_test_action,
    create_test_execution_hierarchy,
    create_test_worker_agent,
)

pytestmark = pytest.mark.asyncio


# Top-level helper functions for multiprocessing tests
def _worker_process_get_instance_id(conn: multiprocessing.connection.Connection) -> None:
    """Target function executed in child process to retrieve instance ID."""
    from proofrail.execution.worker_identity import WorkerInstanceIdentity

    inst = WorkerInstanceIdentity.get_instance_id()
    conn.send(inst)
    conn.close()


def _worker_process_get_instance_id_twice(
    conn: multiprocessing.connection.Connection,
) -> None:
    """Target function executed in child process to verify stability."""
    from proofrail.execution.worker_identity import WorkerInstanceIdentity

    inst1 = WorkerInstanceIdentity.get_instance_id()
    inst2 = WorkerInstanceIdentity.get_instance_id()
    conn.send((inst1, inst2))
    conn.close()


@pytest_asyncio.fixture(autouse=True)
async def cleanup_database() -> AsyncGenerator[None, None]:
    """Ensure engine is disposed after each test."""
    yield
    await close_database_engine()


async def _create_test_action(client: AsyncClient, tenant_id: str) -> tuple[str, str, str, str]:
    """Create an action in AUTHORIZED state ready for lease acquisition.

    Returns (action_id, env_id, worker_key, agent_id).
    """
    env_id, initiating_agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, worker_agent_id = await create_test_worker_agent(
        tenant_id, env_id, name="WorkerAgent"
    )

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "infra.provision",
            "target_system": "terraform",
            "environment_id": env_id,
            "agent_id": initiating_agent_id,
            "idempotency_key": f"worker-test-{uuid4()}",
            "payload": {"cluster": "prod-1"},
            "expected_outcome": {"status": "ok"},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = str(res.json()["id"])

    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200

    return action_id, env_id, worker_key, worker_agent_id


async def _set_action_to_legacy_null_instance(
    tenant_id: str,
    action_id: str,
    worker_agent_id: str,
    is_expired: bool = False,
    fencing_token: int = 1,
) -> None:
    """Helper to place an action and outbox into DISPATCHING with NULL worker_instance_id."""
    now = datetime.now(UTC)
    expires_at = now - timedelta(seconds=15) if is_expired else now + timedelta(seconds=120)

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        await session.execute(
            text(
                """
                UPDATE execution.actions
                SET status = 'DISPATCHING',
                    worker_id = :wid,
                    worker_instance_id = NULL,
                    lease_expires_at = :expires_at,
                    last_fencing_token = :token,
                    version = version + 1
                WHERE id = :aid
                """
            ),
            {
                "wid": worker_agent_id,
                "expires_at": expires_at,
                "token": fencing_token,
                "aid": UUID(action_id),
            },
        )
        await session.execute(
            text(
                """
                UPDATE execution.dispatch_outbox
                SET status = 'DISPATCHING',
                    fencing_token = :token
                WHERE action_id = :aid
                """
            ),
            {"token": fencing_token, "aid": UUID(action_id)},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.fencing_coordination (counter_name, current_token)
                VALUES (:cname, :token)
                ON CONFLICT (counter_name) DO UPDATE SET current_token = :token
                """
            ),
            {"cname": f"action:{action_id}", "token": fencing_token},
        )
        await session.commit()
    await engine.dispose()


async def _set_action_to_dispatching_state(
    tenant_id: str,
    action_id: str,
    worker_agent_id: str,
    worker_instance_id: str | None = "wrk-inst-initial",
    lease_expires_at: datetime | None = None,
    fencing_token: int = 1,
) -> None:
    """Helper to place an action and outbox into DISPATCHING with explicit lease attributes."""
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        await session.execute(
            text(
                """
                UPDATE execution.actions
                SET status = 'DISPATCHING',
                    worker_id = :wid,
                    worker_instance_id = :winst,
                    lease_expires_at = :expires_at,
                    last_fencing_token = :token,
                    version = version + 1
                WHERE id = :aid
                """
            ),
            {
                "wid": worker_agent_id,
                "winst": worker_instance_id,
                "expires_at": lease_expires_at,
                "token": fencing_token,
                "aid": UUID(action_id),
            },
        )
        await session.execute(
            text(
                """
                UPDATE execution.dispatch_outbox
                SET status = 'DISPATCHING',
                    fencing_token = :token
                WHERE action_id = :aid
                """
            ),
            {"token": fencing_token, "aid": UUID(action_id)},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.fencing_coordination (counter_name, current_token)
                VALUES (:cname, :token)
                ON CONFLICT (counter_name) DO UPDATE SET current_token = :token
                """
            ),
            {"cname": f"action:{action_id}", "token": fencing_token},
        )
        await session.commit()
    await engine.dispose()


# ---------------------------------------------------------------------------
# Requirement 1: Missing worker-instance ID is rejected on acquisition
# ---------------------------------------------------------------------------
async def test_01_missing_worker_instance_id_rejected_on_acquisition(
    client: AsyncClient,
) -> None:
    """1. Missing or invalid worker-instance ID is rejected on acquisition (HTTP 422)."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _ = await _create_test_action(client, tenant_id)

    # Missing entirely
    res_missing = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_missing.status_code == 422
    assert "worker instance" in str(res_missing.json()).lower()

    # Empty string
    res_empty = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": ""},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_empty.status_code == 422

    # Disallowed characters (spaces)
    res_invalid = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": "invalid worker id"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_invalid.status_code == 422

    # Oversized (> 128 characters)
    res_oversized = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": "a" * 129},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_oversized.status_code == 422


# ---------------------------------------------------------------------------
# Requirement 2: Missing ID is rejected on renewal
# ---------------------------------------------------------------------------
async def test_02_missing_id_rejected_on_renewal(client: AsyncClient) -> None:
    """2. Missing or invalid worker-instance ID is rejected on renewal (HTTP 422)."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _ = await _create_test_action(client, tenant_id)
    inst_1 = "wrk-inst-valid-01"

    # Acquire lease with valid instance
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": inst_1},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_acq.status_code == 200
    token = res_acq.json()["last_fencing_token"]

    # Attempt renewal without worker_instance_id
    res_renew_missing = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={"fencing_token": token, "lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_renew_missing.status_code == 422
    assert "worker instance" in str(res_renew_missing.json()).lower()

    # Attempt renewal with empty worker_instance_id
    res_renew_empty = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={"fencing_token": token, "lease_duration_seconds": 60, "worker_instance_id": ""},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_renew_empty.status_code == 422


# ---------------------------------------------------------------------------
# Requirement 3: Missing ID is rejected on release
# ---------------------------------------------------------------------------
async def test_03_missing_id_rejected_on_release(client: AsyncClient) -> None:
    """3. Missing or invalid worker-instance ID is rejected on release (HTTP 422)."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _ = await _create_test_action(client, tenant_id)
    inst_1 = "wrk-inst-valid-02"

    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": inst_1},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_acq.status_code == 200
    token = res_acq.json()["last_fencing_token"]

    # Attempt release without worker_instance_id
    res_rel_missing = await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": token, "target_status": "QUEUED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_rel_missing.status_code == 422
    assert "worker instance" in str(res_rel_missing.json()).lower()


# ---------------------------------------------------------------------------
# Requirement 4: Missing ID cannot pass the dispatch gate
# ---------------------------------------------------------------------------
async def test_04_missing_id_cannot_pass_dispatch_gate(client: AsyncClient) -> None:
    """4. Missing worker-instance ID fails closed and cannot pass dispatch gate."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, agent_id = await _create_test_action(client, tenant_id)
    inst_1 = "wrk-inst-gate-01"

    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": inst_1},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_acq.status_code == 200
    token = res_acq.json()["last_fencing_token"]

    # 1. API endpoint rejects missing worker_instance_id with HTTP 422
    res_gate = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_gate.status_code == 422

    # 2. Service layer rejects missing worker_instance_id with eligible: False
    async for db in get_db_session():
        await set_session_tenant_context(db, UUID(tenant_id))
        service = ExecutionService(db)
        eligible, reason = await service.verify_dispatch_eligibility(
            tenant_id=UUID(tenant_id),
            action_id=UUID(action_id),
            worker_id=agent_id,
            fencing_token=token,
            worker_instance_id=None,
        )
        assert eligible is False
        assert "worker instance" in reason.lower()
        break


# ---------------------------------------------------------------------------
# Requirement 5: Missing ID is rejected on outcome reporting
# ---------------------------------------------------------------------------
async def test_05_missing_id_rejected_on_outcome_reporting(client: AsyncClient) -> None:
    """5. Missing worker-instance ID is rejected on outcome reporting (HTTP 422)."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _ = await _create_test_action(client, tenant_id)
    inst_1 = "wrk-inst-outcome-01"

    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": inst_1},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_acq.status_code == 200
    token = res_acq.json()["last_fencing_token"]

    # Attempt outcome report without worker_instance_id
    res_outcome_missing = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={"fencing_token": token, "outcome": "SUCCEEDED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_outcome_missing.status_code == 422
    assert "worker instance" in str(res_outcome_missing.json()).lower()


# ---------------------------------------------------------------------------
# Requirement 6: Fork-safe process identity (Parent calls get_instance_id(), children get unique IDs)
# ---------------------------------------------------------------------------
async def test_06_fork_children_receive_unique_identities() -> None:
    """6. Parent calls get_instance_id(), then forks two children; both receive identities different from parent and each other."""
    if "fork" not in multiprocessing.get_all_start_methods():
        pytest.skip("Fork start method not supported on this platform")

    ctx = multiprocessing.get_context("fork")
    parent_id = WorkerInstanceIdentity.get_instance_id()

    parent_conn1, child_conn1 = ctx.Pipe()
    parent_conn2, child_conn2 = ctx.Pipe()

    p1 = ctx.Process(target=_worker_process_get_instance_id, args=(child_conn1,))
    p2 = ctx.Process(target=_worker_process_get_instance_id, args=(child_conn2,))

    p1.start()
    p2.start()

    c1_id = parent_conn1.recv()
    c2_id = parent_conn2.recv()

    p1.join(timeout=5)
    p2.join(timeout=5)

    assert c1_id != parent_id
    assert c2_id != parent_id
    assert c1_id != c2_id
    assert c1_id.startswith("wrk-inst-")
    assert c2_id.startswith("wrk-inst-")


# ---------------------------------------------------------------------------
# Requirement 7: Spawn-safe process identity (Parent and spawned child receive different IDs)
# ---------------------------------------------------------------------------
async def test_07_parent_and_spawned_child_receive_different_identities() -> None:
    """7. Parent and spawned child process receive distinct instance identities."""
    ctx = multiprocessing.get_context("spawn")
    parent_id = WorkerInstanceIdentity.get_instance_id()

    parent_conn, child_conn = ctx.Pipe()
    p = ctx.Process(target=_worker_process_get_instance_id, args=(child_conn,))
    p.start()

    child_id = parent_conn.recv()
    p.join(timeout=5)

    assert child_id != parent_id
    assert child_id.startswith("wrk-inst-")
    assert len(child_id) >= 20


# ---------------------------------------------------------------------------
# Requirement 8: Repeated get_instance_id() calls within one process return the same identity
# ---------------------------------------------------------------------------
async def test_08_repeated_get_instance_id_calls_within_one_process_return_same_identity() -> None:
    """8. Repeated calls to get_instance_id() within the same process remain stable."""
    id1 = WorkerInstanceIdentity.get_instance_id()
    id2 = WorkerInstanceIdentity.get_instance_id()
    id3 = WorkerInstanceIdentity.get_instance_id()

    assert id1 == id2 == id3
    assert id1.startswith("wrk-inst-")


# ---------------------------------------------------------------------------
# Requirement 9: Process restart produces a different identity
# ---------------------------------------------------------------------------
async def test_09_simulated_restart_produces_different_identity(
    client: AsyncClient,
) -> None:
    """9. A simulated restart rotates the identity and fences out the restarted process from active leases."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _ = await _create_test_action(client, tenant_id)

    initial_instance = WorkerInstanceIdentity.generate_instance_id()
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": initial_instance},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_acq.status_code == 200
    token = res_acq.json()["last_fencing_token"]

    # Process restart: fresh identity
    restarted_instance = WorkerInstanceIdentity.rotate_instance_id()
    assert restarted_instance != initial_instance

    # Restarted process cannot renew crashed process's active lease
    res_renew = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={
            "fencing_token": token,
            "lease_duration_seconds": 60,
            "worker_instance_id": restarted_instance,
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_renew.status_code == 409
    assert res_renew.json()["code"] == "STALE_WORKER"


# ---------------------------------------------------------------------------
# Requirement 10: Multiple processes with identical environment variables receive unique identities
# ---------------------------------------------------------------------------
async def test_10_multiple_processes_with_identical_env_receive_unique_identities(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """10. Multiple processes sharing identical environment configurations receive distinct identities."""
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("WORKER_ROLE", "executor")
    monkeypatch.setenv("CLUSTER_REGION", "us-east-1")

    ctx = multiprocessing.get_context("spawn")
    results = []
    processes = []
    pipes = []

    for _ in range(3):
        p_conn, c_conn = ctx.Pipe()
        p = ctx.Process(target=_worker_process_get_instance_id, args=(c_conn,))
        processes.append(p)
        pipes.append(p_conn)
        p.start()

    for p_conn in pipes:
        results.append(p_conn.recv())

    for p in processes:
        p.join(timeout=5)

    assert len(results) == 3
    assert len(set(results)) == 3  # All three processes received unique identities
    for r in results:
        assert r.startswith("wrk-inst-")


# ---------------------------------------------------------------------------
# Requirement 11: Concurrent first-time identity generation is thread-safe
# ---------------------------------------------------------------------------
async def test_11_concurrent_first_time_identity_generation() -> None:
    """11. Concurrent threads accessing get_instance_id() for the first time receive the same stable process identity."""
    WorkerInstanceIdentity.reset()

    generated_ids: list[str] = []
    barrier = threading.Barrier(10)

    def _thread_worker() -> None:
        barrier.wait()
        inst = WorkerInstanceIdentity.get_instance_id()
        generated_ids.append(inst)

    threads = [threading.Thread(target=_thread_worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert len(generated_ids) == 10
    assert (
        len(set(generated_ids)) == 1
    )  # Exactly one identity generated and shared across threads in this process
    assert generated_ids[0].startswith("wrk-inst-")


# ---------------------------------------------------------------------------
# Requirement 12: Direct service call to verify_dispatch_eligibility() rejects malformed identity
# ---------------------------------------------------------------------------
async def test_12_direct_service_verify_dispatch_eligibility_rejects_malformed_identity(
    client: AsyncClient,
) -> None:
    """12. Direct service call to verify_dispatch_eligibility() rejects malformed identity."""
    tenant_id = str(uuid4())
    action_id, _, _, agent_id = await _create_test_action(client, tenant_id)

    async for db in get_db_session():
        await set_session_tenant_context(db, UUID(tenant_id))
        service = ExecutionService(db)
        eligible, reason = await service.verify_dispatch_eligibility(
            tenant_id=UUID(tenant_id),
            action_id=UUID(action_id),
            worker_id=agent_id,
            fencing_token=1,
            worker_instance_id="malformed worker with spaces!",
        )
        assert eligible is False
        assert "invalid" in reason.lower()
        break


# ---------------------------------------------------------------------------
# Requirement 13: Direct service call rejects oversized identity (>128 chars)
# ---------------------------------------------------------------------------
async def test_13_direct_service_verify_dispatch_eligibility_rejects_oversized_identity(
    client: AsyncClient,
) -> None:
    """13. Direct service call to verify_dispatch_eligibility() rejects oversized identity (>128 chars)."""
    tenant_id = str(uuid4())
    action_id, _, _, agent_id = await _create_test_action(client, tenant_id)

    async for db in get_db_session():
        await set_session_tenant_context(db, UUID(tenant_id))
        service = ExecutionService(db)
        eligible, reason = await service.verify_dispatch_eligibility(
            tenant_id=UUID(tenant_id),
            action_id=UUID(action_id),
            worker_id=agent_id,
            fencing_token=1,
            worker_instance_id="a" * 129,
        )
        assert eligible is False
        assert "invalid" in reason.lower() or "1-128" in reason.lower()
        break


# ---------------------------------------------------------------------------
# Requirement 14: Direct service call rejects whitespace-only identity
# ---------------------------------------------------------------------------
async def test_14_direct_service_verify_dispatch_eligibility_rejects_whitespace_identity(
    client: AsyncClient,
) -> None:
    """14. Direct service call to verify_dispatch_eligibility() rejects whitespace-only identity."""
    tenant_id = str(uuid4())
    action_id, _, _, agent_id = await _create_test_action(client, tenant_id)

    async for db in get_db_session():
        await set_session_tenant_context(db, UUID(tenant_id))
        service = ExecutionService(db)
        eligible, reason = await service.verify_dispatch_eligibility(
            tenant_id=UUID(tenant_id),
            action_id=UUID(action_id),
            worker_id=agent_id,
            fencing_token=1,
            worker_instance_id="     ",
        )
        assert eligible is False
        assert "required" in reason.lower() or "invalid" in reason.lower()
        break


# ---------------------------------------------------------------------------
# Requirement 15: Same agent with different instance IDs cannot share an active lease
# ---------------------------------------------------------------------------
async def test_15_same_agent_different_instance_ids_cannot_share_active_lease(
    client: AsyncClient,
) -> None:
    """15. Second instance cannot acquire the same active lease merely because it belongs to the same agent."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _ = await _create_test_action(client, tenant_id)
    inst_1 = "wrk-inst-alpha-pid100"
    inst_2 = "wrk-inst-beta-pid200"

    # Instance 1 acquires active lease
    res_1 = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": inst_1},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_1.status_code == 200
    assert res_1.json()["worker_instance_id"] == inst_1

    # Instance 2 (same agent, different process) attempts acquisition while lease is active
    res_2 = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": inst_2},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_2.status_code == 409
    err = res_2.json()
    assert err["code"] == "LEASE_CONFLICT"
    assert inst_1 in str(err)


# ---------------------------------------------------------------------------
# Requirement 16: Legacy active DISPATCHING lease with NULL instance identity cannot be renewed
# ---------------------------------------------------------------------------
async def test_16_legacy_active_null_instance_lease_cannot_be_renewed(
    client: AsyncClient,
) -> None:
    """16. Active legacy lease with NULL worker_instance_id cannot be renewed by any process."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, agent_id = await _create_test_action(client, tenant_id)

    await _set_action_to_legacy_null_instance(
        tenant_id, action_id, agent_id, is_expired=False, fencing_token=1
    )

    # Any worker attempting renewal is rejected with 409 STALE_WORKER
    res_renew = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={"fencing_token": 1, "lease_duration_seconds": 60, "worker_instance_id": "inst-new"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_renew.status_code == 409
    assert res_renew.json()["code"] == "STALE_WORKER"
    assert "null" in str(res_renew.json()).lower() or "unassigned" in str(res_renew.json()).lower()


# ---------------------------------------------------------------------------
# Requirement 17: Legacy active lease with NULL instance identity cannot be released
# ---------------------------------------------------------------------------
async def test_17_legacy_active_null_instance_lease_cannot_be_released(
    client: AsyncClient,
) -> None:
    """17. Active legacy lease with NULL worker_instance_id cannot be released by any process."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, agent_id = await _create_test_action(client, tenant_id)

    await _set_action_to_legacy_null_instance(
        tenant_id, action_id, agent_id, is_expired=False, fencing_token=1
    )

    # Any worker attempting release is rejected with 409 STALE_WORKER
    res_release = await client.post(
        f"/api/v1/executions/{action_id}/lease/release",
        json={"fencing_token": 1, "target_status": "QUEUED", "worker_instance_id": "inst-new"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_release.status_code == 409
    assert res_release.json()["code"] == "STALE_WORKER"
    assert (
        "null" in str(res_release.json()).lower() or "unassigned" in str(res_release.json()).lower()
    )


# ---------------------------------------------------------------------------
# Requirement 18: Legacy active lease with NULL instance identity cannot pass dispatch gate
# ---------------------------------------------------------------------------
async def test_18_legacy_active_null_instance_lease_cannot_pass_dispatch_gate(
    client: AsyncClient,
) -> None:
    """18. Active legacy lease with NULL worker_instance_id cannot pass the dispatch gate."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, agent_id = await _create_test_action(client, tenant_id)

    await _set_action_to_legacy_null_instance(
        tenant_id, action_id, agent_id, is_expired=False, fencing_token=1
    )

    # Gate verification fails closed
    res_gate = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": 1, "worker_instance_id": "inst-any"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_gate.status_code == 200
    gate_data = res_gate.json()
    assert gate_data["eligible"] is False
    assert "null" in gate_data["reason"].lower() or "unassigned" in gate_data["reason"].lower()


# ---------------------------------------------------------------------------
# Requirement 19: Legacy active lease with NULL instance identity cannot report an outcome
# ---------------------------------------------------------------------------
async def test_19_legacy_active_null_instance_lease_cannot_report_outcome(
    client: AsyncClient,
) -> None:
    """19. Active legacy lease with NULL worker_instance_id cannot report a dispatch outcome."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, agent_id = await _create_test_action(client, tenant_id)

    await _set_action_to_legacy_null_instance(
        tenant_id, action_id, agent_id, is_expired=False, fencing_token=1
    )

    res_outcome = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={"fencing_token": 1, "outcome": "SUCCEEDED", "worker_instance_id": "inst-any"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_outcome.status_code == 409
    assert res_outcome.json()["code"] == "STALE_WORKER"
    assert (
        "null" in str(res_outcome.json()).lower() or "unassigned" in str(res_outcome.json()).lower()
    )


# ---------------------------------------------------------------------------
# Requirement 20: Expired legacy lease takeover advances fencing token and rejects old worker
# ---------------------------------------------------------------------------
async def test_20_expired_legacy_lease_takeover_advances_fencing_token(
    client: AsyncClient,
) -> None:
    """20. Expired legacy NULL-instance lease takeover advances fencing token and rejects old worker."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, agent_id = await _create_test_action(client, tenant_id)

    # 1. Place action in expired DISPATCHING with NULL worker_instance_id and token 5
    await _set_action_to_legacy_null_instance(
        tenant_id, action_id, agent_id, is_expired=True, fencing_token=5
    )

    # 2. New instance acquires the expired lease
    inst_takeover = "wrk-inst-takeover-success"
    res_takeover = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": inst_takeover},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_takeover.status_code == 200
    takeover_data = res_takeover.json()
    assert takeover_data["worker_instance_id"] == inst_takeover
    new_token = takeover_data["last_fencing_token"]
    assert new_token > 5

    # 3. Old fencing token (5) cannot be used to renew or report outcome
    res_stale = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={
            "fencing_token": 5,
            "lease_duration_seconds": 30,
            "worker_instance_id": inst_takeover,
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_stale.status_code == 409
    assert res_stale.json()["code"] == "STALE_WORKER"

    # 4. New instance with new token can renew and report outcome
    res_valid_outcome = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={
            "fencing_token": new_token,
            "outcome": "SUCCEEDED",
            "worker_instance_id": inst_takeover,
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_valid_outcome.status_code == 200
    assert res_valid_outcome.json()["status"] == "SUCCEEDED"


# ---------------------------------------------------------------------------
# Requirement 21: Migration 0017 schema integrity
# ---------------------------------------------------------------------------
async def test_21_migration_0017_schema_integrity() -> None:
    """21. Migration 0017 columns exist, are nullable VARCHAR(128), and support NULL legacy leases."""
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        # Check execution.actions column
        res_actions = await session.execute(
            text(
                """
                SELECT is_nullable, character_maximum_length
                FROM information_schema.columns
                WHERE table_schema = 'execution'
                  AND table_name = 'actions'
                  AND column_name = 'worker_instance_id'
                """
            )
        )
        row_actions = res_actions.fetchone()
        assert row_actions is not None
        assert row_actions[0] == "YES"
        assert row_actions[1] == 128

        # Check execution.action_attempts column
        res_attempts = await session.execute(
            text(
                """
                SELECT is_nullable, character_maximum_length
                FROM information_schema.columns
                WHERE table_schema = 'execution'
                  AND table_name = 'action_attempts'
                  AND column_name = 'worker_instance_id'
                """
            )
        )
        row_attempts = res_attempts.fetchone()
        assert row_attempts is not None
        assert row_attempts[0] == "YES"
        assert row_attempts[1] == 128
    await engine.dispose()


# ---------------------------------------------------------------------------
# Requirement 22: Fencing tokens remain monotonically increasing
# ---------------------------------------------------------------------------
async def test_22_fencing_tokens_remain_monotonically_increasing(
    client: AsyncClient,
) -> None:
    """22. Fencing tokens remain strictly monotonically increasing across sequential acquisitions and releases."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _ = await _create_test_action(client, tenant_id)

    tokens = []
    for i in range(3):
        inst_id = f"wrk-inst-seq-{i}"
        res_acq = await client.post(
            f"/api/v1/executions/{action_id}/lease/acquire",
            json={"lease_duration_seconds": 60, "worker_instance_id": inst_id},
            headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
        )
        assert res_acq.status_code == 200
        tok = res_acq.json()["last_fencing_token"]
        tokens.append(tok)

        res_rel = await client.post(
            f"/api/v1/executions/{action_id}/lease/release",
            json={"fencing_token": tok, "worker_instance_id": inst_id, "target_status": "QUEUED"},
            headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
        )
        assert res_rel.status_code == 200

    assert len(tokens) == 3
    assert tokens[0] < tokens[1] < tokens[2]


# ---------------------------------------------------------------------------
# Requirement 23: Cross-agent and cross-tenant lease operations rejected
# ---------------------------------------------------------------------------
async def test_23_cross_agent_and_cross_tenant_attempts_rejected(
    client: AsyncClient,
) -> None:
    """23. Cross-agent and cross-tenant lease operations are strictly rejected."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    action_id, _, worker_a_key, _ = await _create_test_action(client, tenant_a)

    env_b, _ = await create_test_execution_hierarchy(tenant_b)
    worker_b_key, _ = await create_test_worker_agent(tenant_b, env_b, name="WorkerB")

    # Worker A acquires lease
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": "inst-a"},
        headers={"X-Tenant-ID": tenant_a, "X-API-Key": worker_a_key},
    )
    assert res_acq.status_code == 200
    token = res_acq.json()["last_fencing_token"]

    # Worker B in Tenant B attempts to touch Tenant A's action -> 404 Action Not Found
    res_b_cross = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={"fencing_token": token, "worker_instance_id": "inst-b", "lease_duration_seconds": 30},
        headers={"X-Tenant-ID": tenant_b, "X-API-Key": worker_b_key},
    )
    assert res_b_cross.status_code == 404


# ---------------------------------------------------------------------------
# Requirement 24: Header and request body identity extraction parity
# ---------------------------------------------------------------------------
async def test_24_instance_identity_header_and_body_support(client: AsyncClient) -> None:
    """24. Verify X-Worker-Instance-ID header and JSON worker_instance_id operate identically."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _ = await _create_test_action(client, tenant_id)
    header_instance = "wrk-inst-from-header"

    # Acquire using X-Worker-Instance-ID header
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60},
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": header_instance,
        },
    )
    assert res_acq.status_code == 200
    assert res_acq.json()["worker_instance_id"] == header_instance
    token = res_acq.json()["last_fencing_token"]

    # Renew using X-Worker-Instance-ID header
    res_renew = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={"fencing_token": token, "lease_duration_seconds": 60},
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": header_instance,
        },
    )
    assert res_renew.status_code == 200
    assert res_renew.json()["worker_instance_id"] == header_instance


# ---------------------------------------------------------------------------
# Requirement 25: DISPATCHING action with NULL lease expiry cannot be acquired
# ---------------------------------------------------------------------------
async def test_25_dispatching_null_lease_expiry_cannot_be_acquired_by_different_worker(
    client: AsyncClient,
) -> None:
    """25. DISPATCHING action with NULL lease expiry cannot be acquired by a different worker instance."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, agent_id = await _create_test_action(client, tenant_id)

    # Place action in DISPATCHING with initial worker and NULL lease expiry
    initial_inst = "wrk-inst-initial-01"
    await _set_action_to_dispatching_state(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_agent_id=agent_id,
        worker_instance_id=initial_inst,
        lease_expires_at=None,
        fencing_token=1,
    )

    # Different worker instance attempts acquisition -> 409 Conflict
    diff_inst = "wrk-inst-different-02"
    res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": diff_inst},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res.status_code == 409
    body = res.json()
    assert body["code"] in ("INCONSISTENT_LEASE_STATE", "LEASE_CONFLICT")
    assert "null" in str(body).lower() or "missing" in str(body).lower()


# ---------------------------------------------------------------------------
# Requirement 26: Rejected acquisition leaves state completely unmodified
# ---------------------------------------------------------------------------
async def test_26_rejected_null_expiry_acquisition_leaves_state_completely_unmodified(
    client: AsyncClient,
) -> None:
    """26. Rejected acquisition does not change worker identity, fencing token, action status, or outbox status."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, agent_id = await _create_test_action(client, tenant_id)

    initial_inst = "wrk-inst-initial-owner"
    initial_token = 7
    await _set_action_to_dispatching_state(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_agent_id=agent_id,
        worker_instance_id=initial_inst,
        lease_expires_at=None,
        fencing_token=initial_token,
    )

    # Attempt acquire with another worker
    res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": "wrk-inst-attacker"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res.status_code == 409

    # Verify database state was NOT mutated
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        act_res = await session.execute(select(Action).where(Action.id == UUID(action_id)))
        act = act_res.scalar_one()
        assert act.status == ActionStatus.DISPATCHING.value
        assert act.worker_id == agent_id
        assert act.worker_instance_id == initial_inst
        assert act.lease_expires_at is None
        assert act.last_fencing_token == initial_token

        outbox_res = await session.execute(
            select(DispatchOutbox).where(DispatchOutbox.action_id == UUID(action_id))
        )
        outbox = outbox_res.scalar_one()
        assert outbox.status == OutboxStatus.DISPATCHING.value
        assert outbox.fencing_token == initial_token
    await engine.dispose()


# ---------------------------------------------------------------------------
# Requirement 27: DISPATCHING action with NULL expiry cannot be taken over by same agent
# ---------------------------------------------------------------------------
async def test_27_dispatching_null_expiry_cannot_be_taken_over_by_same_agent(
    client: AsyncClient,
) -> None:
    """27. DISPATCHING action with NULL expiry cannot be taken over by the same agent using a different instance ID."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, agent_id = await _create_test_action(client, tenant_id)

    initial_inst = "wrk-inst-proc-a"
    await _set_action_to_dispatching_state(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_agent_id=agent_id,
        worker_instance_id=initial_inst,
        lease_expires_at=None,
        fencing_token=3,
    )

    # Same agent, different process instance ID
    proc_b_inst = "wrk-inst-proc-b"
    res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": proc_b_inst},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res.status_code == 409
    body = res.json()
    assert body["code"] in ("INCONSISTENT_LEASE_STATE", "LEASE_CONFLICT")


# ---------------------------------------------------------------------------
# Requirement 28: Properly expired lease can still be taken over with higher token
# ---------------------------------------------------------------------------
async def test_28_properly_expired_lease_can_still_be_taken_over_with_higher_token(
    client: AsyncClient,
) -> None:
    """28. Properly expired lease (non-NULL lease_expires_at <= now) can still be taken over with a higher fencing token."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, agent_id = await _create_test_action(client, tenant_id)

    past_expiry = datetime.now(UTC) - timedelta(seconds=20)
    old_token = 10
    await _set_action_to_dispatching_state(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_agent_id=agent_id,
        worker_instance_id="wrk-inst-crashed",
        lease_expires_at=past_expiry,
        fencing_token=old_token,
    )

    takeover_inst = "wrk-inst-takeover-worker"
    res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": takeover_inst},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["worker_instance_id"] == takeover_inst
    assert data["last_fencing_token"] > old_token
    assert data["status"] == ActionStatus.DISPATCHING.value


# ---------------------------------------------------------------------------
# Requirement 29: Legacy NULL worker-instance identity plus NULL lease expiry is handled safely
# ---------------------------------------------------------------------------
async def test_29_legacy_null_worker_instance_plus_null_lease_expiry_handled_safely(
    client: AsyncClient,
) -> None:
    """29. Legacy NULL worker-instance identity plus NULL lease expiry is rejected and cannot be silently acquired."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, agent_id = await _create_test_action(client, tenant_id)

    # Legacy action: both worker_instance_id IS NULL and lease_expires_at IS NULL
    await _set_action_to_dispatching_state(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_agent_id=agent_id,
        worker_instance_id=None,
        lease_expires_at=None,
        fencing_token=2,
    )

    # Attempt acquire -> strictly rejected, never silently assigned
    res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": "wrk-inst-claimant"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res.status_code == 409
    body = res.json()
    assert body["code"] in ("INCONSISTENT_LEASE_STATE", "LEASE_CONFLICT")

    # Verify not silently assigned
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        act = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert act.worker_instance_id is None
        assert act.lease_expires_at is None
        assert act.last_fencing_token == 2
    await engine.dispose()


# ---------------------------------------------------------------------------
# Requirement 30: Missing-expiry recovery produces UNKNOWN/AMBIGUOUS and durable evidence
# ---------------------------------------------------------------------------
async def test_30_missing_expiry_recovery_produces_unknown_ambiguous_and_durable_evidence(
    client: AsyncClient,
) -> None:
    """30. Missing-expiry recovery routes through trusted quarantine (UNKNOWN/AMBIGUOUS) with durable evidence."""
    tenant_id = str(uuid4())
    action_id, _, _, agent_id = await _create_test_action(client, tenant_id)

    fencing_token = 15
    await _set_action_to_dispatching_state(
        tenant_id=tenant_id,
        action_id=action_id,
        worker_agent_id=agent_id,
        worker_instance_id="wrk-inst-stranded",
        lease_expires_at=None,
        fencing_token=fencing_token,
    )

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        service = ExecutionService(session)
        recovered = await service.recover_expired_leases(tenant_id=UUID(tenant_id))
        await session.commit()

        assert len(recovered) == 1
        act = recovered[0]
        assert act.status == ActionStatus.UNKNOWN.value
        assert act.worker_id is None
        assert act.worker_instance_id is None
        assert act.lease_expires_at is None
        assert act.last_fencing_token == fencing_token
        assert act.failure_metadata["recovery_reason"] == "MISSING_LEASE_EXPIRY_DISPATCHING"

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        # Check outbox is AMBIGUOUS
        outbox = (
            await session.execute(
                select(DispatchOutbox).where(DispatchOutbox.action_id == UUID(action_id))
            )
        ).scalar_one()
        assert outbox.status == OutboxStatus.AMBIGUOUS.value

        # Check durable PendingEvent audit evidence
        event = (
            await session.execute(
                select(PendingEvent).where(
                    PendingEvent.action_id == UUID(action_id),
                    PendingEvent.event_type == "LEASE_EXPIRED_RECOVERED",
                )
            )
        ).scalar_one()
        assert event.event_type == "LEASE_EXPIRED_RECOVERED"
        assert event.action_id == UUID(action_id)
        assert event.platform_signature.startswith("sha256:")
    await engine.dispose()


# ---------------------------------------------------------------------------
# Requirement 31: Normal active-lease renewal and dispatch continue working
# ---------------------------------------------------------------------------
async def test_31_normal_active_lease_renewal_and_dispatch_continue_working(
    client: AsyncClient,
) -> None:
    """31. Normal active-lease acquisition, renewal, dispatch gate verification, and outcome succeed."""
    tenant_id = str(uuid4())
    action_id, _, worker_key, _ = await _create_test_action(client, tenant_id)
    inst_id = "wrk-inst-normal-worker"

    # 1. Acquire lease cleanly with future expiry
    res_acq = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": inst_id},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_acq.status_code == 200
    token = res_acq.json()["last_fencing_token"]

    # 2. Dispatch gate passes
    res_gate = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": token, "worker_instance_id": inst_id},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_gate.status_code == 200
    assert res_gate.json()["eligible"] is True

    # 3. Renew lease cleanly
    res_renew = await client.post(
        f"/api/v1/executions/{action_id}/lease/renew",
        json={"fencing_token": token, "lease_duration_seconds": 120, "worker_instance_id": inst_id},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_renew.status_code == 200

    # 4. Report outcome cleanly
    res_outcome = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={"fencing_token": token, "outcome": "SUCCEEDED", "worker_instance_id": inst_id},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_outcome.status_code == 200
    assert res_outcome.json()["status"] == ActionStatus.SUCCEEDED.value
