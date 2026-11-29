"""Integration tests for durable PostgreSQL-backed idempotency and conflict detection."""

import asyncio
from collections.abc import AsyncGenerator
from uuid import uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from proofrail.execution.fingerprint import compute_legacy_request_fingerprint
from tests.integration.execution_helpers import (
    _get_test_engine,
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


async def test_fresh_action_submission_creates_record_and_outbox(client: AsyncClient) -> None:
    """Verify fresh submission returns 201 Created and persists action and pending outbox item."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    idempotency_key = f"idem-{uuid4()}"

    payload = {
        "action_type": "payment.charge",
        "target_system": "stripe",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"amount": 1500, "currency": "USD"},
        "expected_outcome": {"status": "succeeded"},
    }

    res = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["idempotency_key"] == idempotency_key
    assert data["status"] == "PROPOSED"
    assert data["version"] == 1
    assert data["is_replay"] is False
    action_id = data["id"]

    # Verify proposed action is UNAUTHORIZED and NOT eligible for dispatch polling
    outbox_res = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert outbox_res.status_code == 200
    assert not any(item["action_id"] == action_id for item in outbox_res.json())

    # Authorize action authoritatively
    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200

    # Verify outbox item is now PENDING and eligible for dispatch polling
    outbox_after = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert outbox_after.status_code == 200
    outbox_items = outbox_after.json()
    matching = [item for item in outbox_items if item["action_id"] == action_id]
    assert len(matching) == 1
    assert matching[0]["status"] == "PENDING"


async def test_idempotent_replay_returns_existing_record(client: AsyncClient) -> None:
    """Verify repeating identical submission returns HTTP 200 OK with is_replay=True."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    idempotency_key = f"idem-{uuid4()}"

    payload = {
        "action_type": "infra.provision",
        "target_system": "terraform",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"resource": "s3_bucket", "name": "data-archive"},
        "expected_outcome": {"created": True},
    }

    # First request: 201 Created
    res1 = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201
    action_id_1 = res1.json()["id"]

    # Second request with identical payload: 200 OK replay
    res2 = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["id"] == action_id_1
    assert data2["is_replay"] is True


async def test_idempotency_conflict_on_payload_mismatch(client: AsyncClient) -> None:
    """Verify reusing idempotency key with different payload returns HTTP 409 Conflict."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    idempotency_key = f"idem-{uuid4()}"

    payload1 = {
        "action_type": "user.grant_role",
        "target_system": "iam",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"user": "alice", "role": "viewer"},
        "expected_outcome": {"assigned": True},
    }

    # Initial submission
    res1 = await client.post(
        "/api/v1/executions",
        json=payload1,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201

    # Conflict submission: same key, different payload
    payload2 = dict(payload1)
    payload2["payload"] = {"user": "alice", "role": "admin"}

    res2 = await client.post(
        "/api/v1/executions",
        json=payload2,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 409
    err = res2.json()
    assert err["code"] == "IDEMPOTENCY_CONFLICT"


async def test_cross_tenant_idempotency_isolation(client: AsyncClient) -> None:
    """Verify identical idempotency key in two different tenants creates separate actions."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)
    shared_key = f"shared-key-{uuid4()}"

    res_a = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "data.sync",
            "target_system": "warehouse",
            "environment_id": env_a,
            "agent_id": agent_a,
            "idempotency_key": shared_key,
            "payload": {"table": "users"},
            "expected_outcome": {"synced": True},
        },
        headers={"X-Tenant-ID": tenant_a},
    )
    assert res_a.status_code == 201
    action_a_id = res_a.json()["id"]

    res_b = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "data.sync",
            "target_system": "warehouse",
            "environment_id": env_b,
            "agent_id": agent_b,
            "idempotency_key": shared_key,
            "payload": {"table": "users"},
            "expected_outcome": {"synced": True},
        },
        headers={"X-Tenant-ID": tenant_b},
    )
    assert res_b.status_code == 201
    action_b_id = res_b.json()["id"]

    assert action_a_id != action_b_id


async def test_concurrent_identical_submissions(client: AsyncClient) -> None:
    """Verify concurrent duplicate submissions resolve gracefully without constraint errors."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"concurrent-{uuid4()}"

    payload = {
        "action_type": "message.broadcast",
        "target_system": "slack",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"channel": "#general", "text": "Deployment complete"},
        "expected_outcome": {"sent": True},
    }

    tasks = [
        client.post(
            "/api/v1/executions",
            json=payload,
            headers={"X-Tenant-ID": tenant_id},
        )
        for _ in range(5)
    ]
    responses = await asyncio.gather(*tasks)

    status_codes = [r.status_code for r in responses]
    assert 201 in status_codes
    assert all(code in (200, 201) for code in status_codes)

    action_ids = {r.json()["id"] for r in responses}
    assert len(action_ids) == 1


async def test_idempotency_conflict_on_risk_score_mismatch(client: AsyncClient) -> None:
    """Replaying an idempotency key with a changed risk_score must return HTTP 409 Conflict."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-risk-{uuid4()}"

    payload_base = {
        "action_type": "security.scan",
        "target_system": "nessus",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"target": "10.0.0.5"},
        "risk_score": 0.1,
    }

    res1 = await client.post(
        "/api/v1/executions",
        json=payload_base,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201

    # Replay with changed risk_score
    res2 = await client.post(
        "/api/v1/executions",
        json={**payload_base, "risk_score": 0.9},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 409
    assert res2.json()["code"] == "IDEMPOTENCY_CONFLICT"


async def test_idempotency_conflict_on_expires_in_seconds_mismatch(client: AsyncClient) -> None:
    """Replaying an idempotency key with a changed expires_in_seconds TTL must return HTTP 409 Conflict."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-ttl-{uuid4()}"

    payload_base = {
        "action_type": "infra.patch",
        "target_system": "ansible",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"playbook": "patch.yml"},
        "expires_in_seconds": 3600,
    }

    res1 = await client.post(
        "/api/v1/executions",
        json=payload_base,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201

    # Replay with changed expires_in_seconds
    res2 = await client.post(
        "/api/v1/executions",
        json={**payload_base, "expires_in_seconds": 7200},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 409
    assert res2.json()["code"] == "IDEMPOTENCY_CONFLICT"


async def test_idempotency_conflict_on_invocation_id_mismatch(client: AsyncClient) -> None:
    """Replaying an idempotency key with a changed invocation_id must return HTTP 409 Conflict."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-inv-{uuid4()}"

    payload_base = {
        "action_type": "deploy.container",
        "target_system": "docker",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "invocation_id": "inv-alpha-001",
        "payload": {"image": "nginx:latest"},
    }

    res1 = await client.post(
        "/api/v1/executions",
        json=payload_base,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201

    # Replay with changed invocation_id
    res2 = await client.post(
        "/api/v1/executions",
        json={**payload_base, "invocation_id": "inv-beta-002"},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 409
    assert res2.json()["code"] == "IDEMPOTENCY_CONFLICT"


async def test_idempotency_conflict_on_correlation_id_mismatch(client: AsyncClient) -> None:
    """Replaying an idempotency key with a changed correlation_id must return HTTP 409 Conflict."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-corr-{uuid4()}"

    payload_base = {
        "action_type": "data.export",
        "target_system": "snowflake",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "correlation_id": "corr-batch-001",
        "payload": {"query": "SELECT 1;"},
    }

    res1 = await client.post(
        "/api/v1/executions",
        json=payload_base,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201

    # Replay with changed correlation_id
    res2 = await client.post(
        "/api/v1/executions",
        json={**payload_base, "correlation_id": "corr-batch-002"},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 409
    assert res2.json()["code"] == "IDEMPOTENCY_CONFLICT"


async def test_idempotency_conflict_on_expected_outcome_mismatch(client: AsyncClient) -> None:
    """Replaying an idempotency key with a changed expected_outcome must return HTTP 409 Conflict."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-outcome-{uuid4()}"

    payload_base = {
        "action_type": "config.apply",
        "target_system": "consul",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"key": "max_connections", "val": "100"},
        "expected_outcome": {"applied": True, "reloaded": True},
    }

    res1 = await client.post(
        "/api/v1/executions",
        json=payload_base,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201

    # Replay with changed expected_outcome
    res2 = await client.post(
        "/api/v1/executions",
        json={
            **payload_base,
            "expected_outcome": {"applied": True, "reloaded": False},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 409
    assert res2.json()["code"] == "IDEMPOTENCY_CONFLICT"


async def test_idempotency_conflict_on_action_type_or_target_system_mismatch(
    client: AsyncClient,
) -> None:
    """Replaying an idempotency key with a changed action_type or target_system must return HTTP 409 Conflict."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-action-target-{uuid4()}"

    payload_base = {
        "action_type": "user.grant_role",
        "target_system": "iam",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"user": "bob"},
    }

    res1 = await client.post(
        "/api/v1/executions",
        json=payload_base,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201

    # Replay with changed target_system
    res2 = await client.post(
        "/api/v1/executions",
        json={**payload_base, "target_system": "okta"},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 409
    assert res2.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # Replay with changed action_type
    res3 = await client.post(
        "/api/v1/executions",
        json={**payload_base, "action_type": "user.revoke_role"},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res3.status_code == 409
    assert res3.json()["code"] == "IDEMPOTENCY_CONFLICT"


async def test_idempotency_conflict_on_agent_id_mismatch(client: AsyncClient) -> None:
    """Replaying an idempotency key under a different agent_id must return HTTP 409 Conflict."""
    tenant_id = str(uuid4())
    env_id, agent_1 = await create_test_execution_hierarchy(tenant_id)
    _, agent_2 = await create_test_worker_agent(tenant_id, env_id, name="SecondAgent")
    idempotency_key = f"idem-agent-mismatch-{uuid4()}"

    payload_base = {
        "action_type": "report.generate",
        "target_system": "bi_engine",
        "environment_id": env_id,
        "agent_id": agent_1,
        "idempotency_key": idempotency_key,
        "payload": {"period": "Q1"},
    }

    res1 = await client.post(
        "/api/v1/executions",
        json=payload_base,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201

    # Replay with different agent_id (human operator changing agent)
    res2 = await client.post(
        "/api/v1/executions",
        json={**payload_base, "agent_id": agent_2},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 409
    assert res2.json()["code"] == "IDEMPOTENCY_CONFLICT"


async def test_idempotent_replay_with_reordered_payload_and_numeric_equivalents_succeeds(
    client: AsyncClient,
) -> None:
    """Replaying an action with shuffled dictionary keys and numeric equivalents (0 vs 0.0, 100 vs 100.0) succeeds as a replay."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-reorder-{uuid4()}"

    p1 = {
        "action_type": "payment.process",
        "target_system": "stripe",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "invocation_id": "inv-ord-1",
        "correlation_id": "corr-ord-1",
        "risk_score": 0.0,
        "expires_in_seconds": 3600,
        "payload": {"amount": 100, "meta": {"k1": "v1", "k2": "v2"}},
        "expected_outcome": {"settled": True, "fee": 2.5},
    }

    res1 = await client.post(
        "/api/v1/executions",
        json=p1,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201
    action_id = res1.json()["id"]

    # Replay with shuffled keys and numeric equivalents
    p2 = {
        "idempotency_key": idempotency_key,
        "correlation_id": "corr-ord-1",
        "target_system": "stripe",
        "action_type": "payment.process",
        "environment_id": env_id,
        "agent_id": agent_id,
        "risk_score": 0,  # 0 instead of 0.0
        "expires_in_seconds": 3600,
        "invocation_id": "inv-ord-1",
        "payload": {"meta": {"k2": "v2", "k1": "v1"}, "amount": 100.0},  # Shuffled + 100.0
        "expected_outcome": {"fee": 2.50, "settled": True},  # Shuffled + 2.50
    }

    res2 = await client.post(
        "/api/v1/executions",
        json=p2,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["id"] == action_id
    assert data2["is_replay"] is True


async def test_unauthorized_replay_remains_rejected(client: AsyncClient) -> None:
    """An unauthorized agent cannot replay another agent's action and is rejected before idempotency."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    key_a, id_a = await create_test_worker_agent(tenant_id, env_id, name="OriginA")
    key_b, id_b = await create_test_worker_agent(tenant_id, env_id, name="AttackerB")

    idem_key = f"unauth-replay-{uuid4()}"
    common = {
        "action_type": "security.firewall_rule_update",
        "target_system": "aws_waf",
        "environment_id": env_id,
        "idempotency_key": idem_key,
        "payload": {"rule": "allow_internal"},
    }

    # 1. Agent A creates legitimate action
    res1 = await client.post(
        "/api/v1/executions",
        json=common,
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_a},
    )
    assert res1.status_code == 201

    # 2. Agent B attempts replay using Agent A's identity -> 403 Impersonation rejected
    res2 = await client.post(
        "/api/v1/executions",
        json={**common, "agent_id": id_a},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_b},
    )
    assert res2.status_code == 403
    assert res2.json()["code"] == "ACCESS_DENIED"

    # 3. Agent B attempts replay with own identity -> 403 Agent replay mismatch rejected
    res3 = await client.post(
        "/api/v1/executions",
        json={**common, "agent_id": id_b},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_b},
    )
    assert res3.status_code == 403
    assert res3.json()["code"] == "ACCESS_DENIED"


async def _downgrade_action_to_legacy(tenant_id: str, action_id: str, legacy_fp: str) -> None:
    """Helper to simulate an existing legacy database record created prior to fingerprint versioning."""
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        await session.execute(
            text(
                "UPDATE execution.actions "
                "SET fingerprint_version = 1, request_fingerprint = :fp "
                "WHERE id = :aid AND tenant_id = :tid"
            ),
            {"fp": legacy_fp, "aid": action_id, "tid": tenant_id},
        )
        await session.commit()
    await engine.dispose()


async def test_legacy_record_identical_retry_succeeds(client: AsyncClient) -> None:
    """An existing legacy action (v1) with identical semantic parameters succeeds as a valid replay."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-legacy-{uuid4()}"

    payload = {
        "action_type": "legacy.exec",
        "target_system": "legacy_sys",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "invocation_id": "inv-fixed-01",
        "correlation_id": "corr-fixed-01",
        "risk_score": 0.5,
        "payload": {"param": "value1"},
        "expected_outcome": {"done": True},
    }

    # 1. Create fresh action
    res1 = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201
    action_id = res1.json()["id"]

    # 2. Downgrade record to legacy version 1 with legacy 5-field fingerprint
    legacy_fp = compute_legacy_request_fingerprint(
        action_type="legacy.exec",
        target_system="legacy_sys",
        environment_id=env_id,
        payload={"param": "value1"},
        expected_outcome={"done": True},
    )
    await _downgrade_action_to_legacy(tenant_id, action_id, legacy_fp)

    # 3. Identical replay against the legacy record
    res2 = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["id"] == action_id
    assert data2["is_replay"] is True


async def test_legacy_record_changed_omitted_fields_raise_conflict(client: AsyncClient) -> None:
    """A replay against a legacy action modifying omitted fields (risk_score, invocation_id, etc.) returns 409."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    _, other_agent_id = await create_test_worker_agent(tenant_id, env_id, name="OtherAgent")

    base_payload = {
        "action_type": "legacy.exec",
        "target_system": "legacy_sys",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": f"idem-legacy-conflicts-{uuid4()}",
        "invocation_id": "inv-orig-100",
        "correlation_id": "corr-orig-100",
        "risk_score": 0.25,
        "payload": {"batch": 1},
        "expected_outcome": {"ok": True},
    }

    # Create base action and downgrade to legacy v1
    res = await client.post(
        "/api/v1/executions",
        json=base_payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    legacy_fp = compute_legacy_request_fingerprint(
        action_type="legacy.exec",
        target_system="legacy_sys",
        environment_id=env_id,
        payload={"batch": 1},
        expected_outcome={"ok": True},
    )
    await _downgrade_action_to_legacy(tenant_id, action_id, legacy_fp)

    # Conflict 1: Changed risk_score
    res_risk = await client.post(
        "/api/v1/executions",
        json={**base_payload, "risk_score": 0.75},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_risk.status_code == 409
    assert res_risk.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # Conflict 2: Changed invocation_id
    res_inv = await client.post(
        "/api/v1/executions",
        json={**base_payload, "invocation_id": "inv-tampered-200"},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_inv.status_code == 409
    assert res_inv.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # Conflict 3: Changed correlation_id
    res_corr = await client.post(
        "/api/v1/executions",
        json={**base_payload, "correlation_id": "corr-tampered-200"},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_corr.status_code == 409
    assert res_corr.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # Conflict 4: Omitted invocation_id when legacy had custom invocation_id
    omitted_inv_payload = dict(base_payload)
    del omitted_inv_payload["invocation_id"]
    res_omit = await client.post(
        "/api/v1/executions",
        json=omitted_inv_payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_omit.status_code == 409
    assert res_omit.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # Conflict 5: Adding expires_in_seconds when legacy had no expiry
    res_exp = await client.post(
        "/api/v1/executions",
        json={**base_payload, "expires_in_seconds": 3600},
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_exp.status_code == 409
    assert res_exp.json()["code"] == "IDEMPOTENCY_CONFLICT"


async def test_legacy_record_risk_score_diff_under_1e9_returns_conflict(
    client: AsyncClient,
) -> None:
    """Verify legacy replay with risk_score differing by less than 1e-9 returns HTTP 409 conflict."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-legacy-risk-{uuid4()}"

    payload = {
        "action_type": "security.scan",
        "target_system": "scanner",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "invocation_id": "inv-risk-001",
        "correlation_id": "corr-risk-001",
        "risk_score": 0.5,
        "payload": {"target": "host-1"},
        "expected_outcome": {"clean": True},
    }

    res1 = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201
    action_id = res1.json()["id"]

    legacy_fp = compute_legacy_request_fingerprint(
        action_type="security.scan",
        target_system="scanner",
        environment_id=env_id,
        payload={"target": "host-1"},
        expected_outcome={"clean": True},
    )
    await _downgrade_action_to_legacy(tenant_id, action_id, legacy_fp)

    # Replay with difference of 1e-11 (strictly less than 1e-9)
    tampered_payload = dict(payload)
    tampered_payload["risk_score"] = 0.50000000001
    res2 = await client.post(
        "/api/v1/executions",
        json=tampered_payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res2.status_code == 409
    assert res2.json()["code"] == "IDEMPOTENCY_CONFLICT"


async def test_legacy_record_ttl_diff_by_one_second_returns_conflict(client: AsyncClient) -> None:
    """Verify legacy replay with TTL differing by exactly 1 second returns HTTP 409 conflict."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-legacy-ttl-{uuid4()}"

    payload = {
        "action_type": "cache.flush",
        "target_system": "redis",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "invocation_id": "inv-ttl-001",
        "correlation_id": "corr-ttl-001",
        "risk_score": 0.0,
        "expires_in_seconds": 3600,
        "payload": {"db": 0},
        "expected_outcome": {"flushed": True},
    }

    res1 = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201
    action_id = res1.json()["id"]

    legacy_fp = compute_legacy_request_fingerprint(
        action_type="cache.flush",
        target_system="redis",
        environment_id=env_id,
        payload={"db": 0},
        expected_outcome={"flushed": True},
    )
    await _downgrade_action_to_legacy(tenant_id, action_id, legacy_fp)

    # 1. Replay with expires_in_seconds differing by 1 second (3601 vs 3600) -> 409 Conflict
    diff_one_sec_payload = dict(payload)
    diff_one_sec_payload["expires_in_seconds"] = 3601
    res_diff = await client.post(
        "/api/v1/executions",
        json=diff_one_sec_payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_diff.status_code == 409
    assert res_diff.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # 2. Replay with exact same expires_in_seconds (3600) -> 200 OK with is_replay=True
    res_match = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_match.status_code == 200
    assert res_match.json()["is_replay"] is True


async def test_legacy_record_explicit_generated_format_ids_omitted_return_conflict(
    client: AsyncClient,
) -> None:
    """Verify explicitly-supplied IDs matching generated formats (inv-..., corr-...) cannot be omitted on replay."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-legacy-genformat-{uuid4()}"

    # Explicit caller-supplied IDs that match the generated format regexes
    explicit_inv = "inv-abcdef123456"
    explicit_corr = "corr-abcdef1234567890"

    payload = {
        "action_type": "user.provision",
        "target_system": "okta",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "invocation_id": explicit_inv,
        "correlation_id": explicit_corr,
        "risk_score": 0.1,
        "payload": {"username": "alice"},
        "expected_outcome": {"created": True},
    }

    res1 = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 201
    action_id = res1.json()["id"]

    legacy_fp = compute_legacy_request_fingerprint(
        action_type="user.provision",
        target_system="okta",
        environment_id=env_id,
        payload={"username": "alice"},
        expected_outcome={"created": True},
    )
    await _downgrade_action_to_legacy(tenant_id, action_id, legacy_fp)

    # 1. Omit invocation_id on replay -> 409 Conflict (cannot assume it was autogenerated)
    omit_inv_payload = dict(payload)
    del omit_inv_payload["invocation_id"]
    res_omit_inv = await client.post(
        "/api/v1/executions",
        json=omit_inv_payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_omit_inv.status_code == 409
    assert res_omit_inv.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # 2. Omit correlation_id on replay -> 409 Conflict (cannot assume it was autogenerated)
    omit_corr_payload = dict(payload)
    del omit_corr_payload["correlation_id"]
    res_omit_corr = await client.post(
        "/api/v1/executions",
        json=omit_corr_payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_omit_corr.status_code == 409
    assert res_omit_corr.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # 3. Provable compatibility: provide exact matching invocation_id and correlation_id -> 200 OK replay
    res_exact = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_exact.status_code == 200
    assert res_exact.json()["is_replay"] is True


async def test_new_v2_submission_persists_v2_fingerprint(client: AsyncClient) -> None:
    """New submissions store fingerprint_version = 2 and full 10-field request fingerprint."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-v2-{uuid4()}"

    payload = {
        "action_type": "infra.scale",
        "target_system": "k8s",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "risk_score": 0.1,
        "payload": {"replicas": 5},
        "expected_outcome": {"ready": 5},
    }

    res = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["fingerprint_version"] == 2
    assert data["is_replay"] is False

    # Immediate replay succeeds
    res_replay = await client.post(
        "/api/v1/executions",
        json=payload,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_replay.status_code == 200
    assert res_replay.json()["is_replay"] is True
    assert res_replay.json()["fingerprint_version"] == 2
