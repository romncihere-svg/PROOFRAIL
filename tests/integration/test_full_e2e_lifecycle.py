"""End-to-End Integration Tests: Policy Gate, HITL Quorum, Ingress Freeze, SSE, Quarantine, Evidence & Crypto-Shredding."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from proofrail.cli.verify import verify_receipt_dict
from proofrail.core.config import get_settings
from proofrail.idempotency.lock import set_ingress_frozen
from proofrail.infrastructure.database.models.execution import AuthorizationEvidence
from proofrail.infrastructure.redis.client import get_redis_client
from proofrail.recovery.service import RecoveryService
from scripts.failover_recovery import execute_four_gate_failover_drill
from tests.integration.execution_helpers import (
    create_test_admin_user,
    create_test_execution_hierarchy,
    create_test_user_with_role,
    create_test_worker_agent,
)

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture(autouse=True)
async def cleanup_database() -> AsyncGenerator[None, None]:
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


def _test_engine():
    settings = get_settings()
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")
    return create_async_engine(url, echo=False)


async def test_e2e_cel_policy_hitl_approval_sse_and_merkle_evidence(client: AsyncClient) -> None:
    tenant_id = str(uuid4())
    other_tenant = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    await create_test_execution_hierarchy(other_tenant)

    admin_jwt, _admin_id = await create_test_admin_user(tenant_id)
    sec_lead_jwt, _sec_id = await create_test_user_with_role(tenant_id, role="security_lead")
    agent_key, _agent_id = await create_test_worker_agent(tenant_id, env_id)

    # 1. Create CEL Policy: require 2 approvals for transfers >= 1000, deny > 50000
    pol_hitl = await client.post(
        "/api/v1/policies",
        json={
            "name": "HighValueTransferHITL",
            "target_system": "stripe",
            "action_type": "payments.*",
            "cel_expression": "payload.amount >= 1000 && payload.amount <= 50000",
            "effect": "REQUIRE_APPROVAL",
            "risk_weight": 0.8,
            "approval_config": {
                "required_approvals": 2,
                "approver_roles": ["admin", "security_lead"],
            },
        },
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert pol_hitl.status_code == 201

    pol_allow = await client.post(
        "/api/v1/policies",
        json={
            "name": "LowValueTransferAllow",
            "target_system": "stripe",
            "action_type": "payments.*",
            "cel_expression": "payload.amount < 1000",
            "effect": "ALLOW",
            "risk_weight": 0.1,
        },
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert pol_allow.status_code == 201

    pol_deny = await client.post(
        "/api/v1/policies",
        json={
            "name": "BlockExtremeTransfers",
            "target_system": "stripe",
            "action_type": "payments.*",
            "cel_expression": "payload.amount > 50000",
            "effect": "DENY",
            "risk_weight": 1.0,
        },
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert pol_deny.status_code == 201

    # 2. DENY path returns 403
    deny_res = await client.post(
        "/api/v1/actions/propose",
        json={
            "environment_id": env_id,
            "action_type": "payments.transfer",
            "target_system": "stripe",
            "idempotency_key": f"deny-{uuid4()}",
            "payload": {"amount": 75000},
            "risk_score": 0.9,
        },
        headers={"X-API-Key": agent_key, "X-Tenant-ID": tenant_id},
    )
    assert deny_res.status_code == 403

    # 3. ALLOW path (<1000) auto-authorizes into QUEUED with DB authorization_evidence
    allow_key = f"allow-{uuid4()}"
    allow_res = await client.post(
        "/api/v1/actions/propose",
        json={
            "environment_id": env_id,
            "action_type": "payments.transfer",
            "target_system": "stripe",
            "idempotency_key": allow_key,
            "payload": {"amount": 50},
            "risk_score": 0.1,
        },
        headers={"X-API-Key": agent_key, "X-Tenant-ID": tenant_id},
    )
    assert allow_res.status_code == 202
    assert allow_res.json()["status"] == "QUEUED"
    assert allow_res.json()["authorization_ref"].startswith("policy-auto:")

    # 4. REQUIRE_APPROVAL path suspends in PENDING_APPROVAL
    hitl_res = await client.post(
        "/api/v1/actions/propose",
        json={
            "environment_id": env_id,
            "action_type": "payments.transfer",
            "target_system": "stripe",
            "idempotency_key": f"hitl-{uuid4()}",
            "payload": {"amount": 5000},
            "risk_score": 0.7,
        },
        headers={"X-API-Key": agent_key, "X-Tenant-ID": tenant_id},
    )
    assert hitl_res.status_code == 202
    hitl_data = hitl_res.json()
    assert hitl_data["lifecycle_stage"] == "PENDING_APPROVAL"
    approval_id = hitl_data["approval_request"]["id"]
    action_id = hitl_data["id"]

    # Agent cannot vote (403)
    agent_vote = await client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={"decision": "APPROVE"},
        headers={"X-API-Key": agent_key, "X-Tenant-ID": tenant_id},
    )
    assert agent_vote.status_code == 403

    # Vote 1 of 2 -> stays PENDING
    v1 = await client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={"decision": "APPROVE", "rationale": "First review passed"},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert v1.status_code == 200
    assert v1.json()["status"] == "PENDING"

    # Cross-tenant vote fails 404/403
    other_jwt, _ = await create_test_admin_user(other_tenant)
    cross_vote = await client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={"decision": "APPROVE"},
        headers={"Authorization": f"Bearer {other_jwt}", "X-Tenant-ID": other_tenant},
    )
    assert cross_vote.status_code == 404

    # Vote 2 of 2 -> APPROVED, Action QUEUED, authorization_evidence present
    v2 = await client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={"decision": "APPROVE", "rationale": "Security lead confirmed"},
        headers={"Authorization": f"Bearer {sec_lead_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert v2.status_code == 200
    assert v2.json()["status"] == "APPROVED"

    fetched = await client.get(
        f"/api/v1/actions/{action_id}",
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert fetched.status_code == 200
    assert fetched.json()["status"] == "QUEUED"
    assert fetched.json()["authorization_ref"].startswith("hitl-quorum-v1:")

    engine = _test_engine()
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with factory() as db:
        await db.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        ev = await db.get(AuthorizationEvidence, fetched.json()["authorization_ref"])
        assert ev is not None
        assert ev.action_id == UUID(action_id)
    await engine.dispose()

    # 5. SSE Stream emits status frame cleanly
    sse_res = await client.get(
        f"/api/v1/actions/{action_id}/stream?max_updates=1&poll_interval_ms=50",
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert sse_res.status_code == 200
    assert "event: status" in sse_res.text

    # 6. Evidence Commit, Merkle Receipt Export, Offline Verification & Stream C Crypto-Shredding (410 Gone)
    eph_store = await client.post(
        f"/api/v1/evidence/actions/{action_id}/ephemeral",
        json={"attempt_number": 1, "payload": {"pii_ssn": "000-11-2222"}},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert eph_store.status_code == 200

    eph_read = await client.get(
        f"/api/v1/evidence/actions/{action_id}/ephemeral",
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert eph_read.status_code == 200
    assert eph_read.json()["payload"]["pii_ssn"] == "000-11-2222"

    shred_res = await client.post(
        f"/api/v1/evidence/actions/{action_id}/shred",
        json={"reason": "GDPR erasure verification test"},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert shred_res.status_code == 200
    assert shred_res.json()[0]["is_shredded"] is True

    eph_gone = await client.get(
        f"/api/v1/evidence/actions/{action_id}/ephemeral",
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert eph_gone.status_code == 410

    receipt_res = await client.get(
        f"/api/v1/evidence/actions/{action_id}/receipt",
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert receipt_res.status_code == 200
    receipt = receipt_res.json()
    assert receipt["crypto_shredded"] is True
    assert len(receipt["records"]) >= 3
    from proofrail.evidence.signers import get_evidence_signer

    trusted_pem = get_evidence_signer().public_key_pem()
    valid_untrusted, _ = verify_receipt_dict(receipt)
    assert valid_untrusted is False
    valid, errors = verify_receipt_dict(receipt, trusted_public_key_pem=trusted_pem)
    assert valid is True, f"Receipt failed offline verification: {errors}"


async def test_e2e_ingress_freeze_and_quarantine_operator_exit(client: AsyncClient) -> None:
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, _ = await create_test_admin_user(tenant_id)
    agent_key, _ = await create_test_worker_agent(tenant_id, env_id)

    # Engage Emergency Ingress Freeze -> propose returns 503
    freeze_on = await client.post(
        "/api/v1/system/ingress-freeze",
        json={"frozen": True, "reason": "Scheduled DB failover drill"},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert freeze_on.status_code == 200
    assert freeze_on.json()["frozen"] is True

    try:
        blocked = await client.post(
            "/api/v1/actions/propose",
            json={
                "environment_id": env_id,
                "action_type": "ping",
                "target_system": "mock",
                "idempotency_key": f"frz-{uuid4()}",
                "payload": {},
            },
            headers={"X-API-Key": agent_key, "X-Tenant-ID": tenant_id},
        )
        assert blocked.status_code == 503
    finally:
        redis = get_redis_client()
        await set_ingress_frozen(redis, frozen=False, reason="cleanup")

    # Seed UNKNOWN action -> quarantine -> operator manual reconciliation exit via HTTP API
    ambig_action = await client.post(
        "/api/v1/actions/propose",
        json={
            "environment_id": env_id,
            "action_type": "ping",
            "target_system": "mock",
            "idempotency_key": f"quar-{uuid4()}",
            "payload": {},
            "risk_score": 0.1,
        },
        headers={"X-API-Key": agent_key, "X-Tenant-ID": tenant_id},
    )
    assert ambig_action.status_code == 202
    qid_action = ambig_action.json()["id"]

    engine = _test_engine()
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with factory() as db:
        await db.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        await db.execute(
            text(
                "UPDATE execution.actions SET status = 'DISPATCHING', updated_at = clock_timestamp() "
                "WHERE tenant_id = :tid AND id = :aid"
            ),
            {"tid": tenant_id, "aid": qid_action},
        )
        await db.execute(
            text(
                "UPDATE execution.actions SET status = 'UNKNOWN', updated_at = clock_timestamp() "
                "WHERE tenant_id = :tid AND id = :aid"
            ),
            {"tid": tenant_id, "aid": qid_action},
        )
        q_ent, _job = await RecoveryService(db).quarantine_action(
            tenant_id=UUID(tenant_id),
            action_id=UUID(qid_action),
            reason="SOCKET_DROP_POST_TX",
        )
        quarantine_id = str(q_ent.id)
        await db.commit()
    await engine.dispose()

    q_list = await client.get(
        "/api/v1/quarantine",
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert q_list.status_code == 200
    assert any(q["id"] == quarantine_id for q in q_list.json())

    resolved = await client.post(
        f"/api/v1/quarantine/{quarantine_id}/resolve",
        json={
            "resolution_action": "OPERATOR_RECONCILE_MANUAL",
            "audit_note": "Checked external billing log; confirmed side effect never settled.",
            "resolved_outcome": "FAILED",
        },
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert resolved.status_code == 200
    assert resolved.json()["action_status"] == "FAILED"
    assert resolved.json()["quarantine"]["status"] == "RESOLVED"

    # 4-Gate Failover Drill runs cleanly against live PG + Redis
    drill = await execute_four_gate_failover_drill(fencing_bump=10)
    assert drill.gate1_ingress_frozen is True
    assert drill.gate2_fencing_cursor_reseeded >= 10
    assert drill.gate3_db_healthy is True
    assert drill.gate4_ingress_unfrozen is True

    # Metrics endpoint serves Prometheus format
    metrics_res = await client.get("/metrics")
    assert metrics_res.status_code == 200
    assert "proofrail_action_proposals_total" in metrics_res.text or "process_" in metrics_res.text
