"""Integration tests verifying strict access restriction and payload minimization on outbox polling.

Finding 4 Remediation:
1. Separate ordinary action read access from dispatch-intent retrieval.
2. Outbox polling (GET /api/v1/executions/outbox/pending) strictly requires
   authenticated worker agent principal (principal_type == 'agent') with ACTIONS_DISPATCH.
3. Human users, auditors, and non-worker agents are rejected with 403 Forbidden.
4. Minimal fields only: action_id, tenant_id, fencing_token, status, retry_count,
   max_retries, next_attempt_after, created_at.
5. Raw dispatch payload is strictly excluded from responses.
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


async def test_human_admin_cannot_poll_outbox(client: AsyncClient) -> None:
    """Human admin user (principal_type='user') cannot poll worker dispatch outbox."""
    tenant_id = str(uuid4())
    await create_test_execution_hierarchy(tenant_id)
    admin_jwt, _ = await create_test_admin_user(tenant_id)

    res = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert res.status_code == 403
    assert "agent credentials" in res.json()["detail"].lower()


async def test_auditor_cannot_poll_outbox(client: AsyncClient) -> None:
    """Auditor role / credentials cannot poll dispatch outbox."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    # Agent with auditor/read permissions only
    auditor_key, _ = await create_test_worker_agent(
        tenant_id, env_id, name="AuditorAgent", scopes=["actions:read", "audit:read"]
    )

    res = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": auditor_key},
    )
    assert res.status_code == 403


async def test_unrelated_agent_without_dispatch_permission_cannot_poll_outbox(
    client: AsyncClient,
) -> None:
    """Agent without ACTIONS_DISPATCH permission cannot poll outbox."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    agent_key, _ = await create_test_worker_agent(
        tenant_id, env_id, name="ProposeOnlyAgent", scopes=["actions:propose", "actions:read"]
    )

    res = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": agent_key},
    )
    assert res.status_code == 403


async def test_authorized_worker_can_poll_outbox_with_payload_minimization(
    client: AsyncClient,
) -> None:
    """Worker agent with ACTIONS_DISPATCH succeeds and receives only minimal fields (no raw payload)."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(
        tenant_id,
        env_id,
        name="WorkerDispatch",
        scopes=["actions:dispatch", "actions:lease", "actions:outcome"],
    )

    sensitive_payload = {
        "account_id": "acc-998877",
        "secret_token": "super-confidential-secret-data",
        "action_param": "execute_mutation",
    }

    # Submit action with sensitive payload
    res_submit = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"outbox-min-{uuid4()}",
            "payload": sensitive_payload,
            "expected_outcome": {"applied": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res_submit.status_code == 201
    action_id = res_submit.json()["id"]

    # Authorize action so it enters PENDING in outbox
    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200

    # Poll outbox as authorized worker
    res_poll = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_poll.status_code == 200
    items = res_poll.json()
    matching = [it for it in items if it["action_id"] == action_id]
    assert len(matching) == 1
    item = matching[0]

    # Verify minimal fields are present
    assert "id" in item
    assert "tenant_id" in item
    assert "action_id" in item
    assert "fencing_token" in item
    assert "status" in item
    assert "retry_count" in item
    assert "max_retries" in item
    assert "next_attempt_after" in item
    assert "created_at" in item

    # CRITICAL: Verify raw sensitive payload is NOT exposed in outbox poll response!
    assert "payload" not in item, "SECURITY DEFECT: Raw payload exposed in outbox polling response!"
