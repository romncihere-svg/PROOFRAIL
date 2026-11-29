"""Integration tests for execution endpoint permission enforcement.

Verifies that every execution route strictly enforces required permissions and fails closed.
"""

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
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


async def test_endpoint_permission_matrix(client: AsyncClient) -> None:
    """Verify each execution endpoint strictly checks required permissions."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)

    # 1. Agent with NO permissions (empty scopes)
    key_none, _ = await create_test_worker_agent(tenant_id, env_id, name="ZeroPerms", scopes=[])

    # 2. Agent with only propose
    key_propose, propose_agent_id = await create_test_worker_agent(
        tenant_id, env_id, name="ProposeOnly", scopes=["actions:propose"]
    )

    # 3. Agent with only read
    key_read, _ = await create_test_worker_agent(
        tenant_id, env_id, name="ReadOnly", scopes=["actions:read"]
    )

    # 4. Agent with only lease
    key_lease, _ = await create_test_worker_agent(
        tenant_id, env_id, name="LeaseOnly", scopes=["actions:lease"]
    )

    # 5. Agent with full worker perms
    key_worker, worker_id = await create_test_worker_agent(
        tenant_id,
        env_id,
        name="FullWorker",
        scopes=[
            "actions:propose",
            "actions:read",
            "actions:lease",
            "actions:dispatch",
            "actions:outcome",
        ],
    )

    # Test POST /executions: requires actions:propose
    res_no_propose = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "perm.test",
            "target_system": "sys",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"perm-prop-fail-{uuid4()}",
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_read},
    )
    assert res_no_propose.status_code == 403

    res_propose = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "perm.test",
            "target_system": "sys",
            "environment_id": env_id,
            "agent_id": propose_agent_id,
            "idempotency_key": f"perm-prop-ok-{uuid4()}",
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_propose},
    )
    assert res_propose.status_code == 201
    action_id = str(res_propose.json()["id"])

    # Test GET /executions/{id}: requires actions:read
    res_no_read = await client.get(
        f"/api/v1/executions/{action_id}",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_propose},
    )
    assert res_no_read.status_code == 403

    res_read = await client.get(
        f"/api/v1/executions/{action_id}",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_read},
    )
    assert res_read.status_code == 200

    # Test GET /executions/outbox/pending: requires actions:dispatch and agent principal
    res_outbox_no_dispatch = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_read},
    )
    assert res_outbox_no_dispatch.status_code == 403

    res_outbox_dispatch = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_worker},
    )
    assert res_outbox_dispatch.status_code == 200

    # Authorize action using admin helper
    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200

    # Test POST /lease/acquire: requires actions:lease
    res_no_lease = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 30},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_read},
    )
    assert res_no_lease.status_code == 403

    res_lease = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 30},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_worker},
    )
    assert res_lease.status_code == 200
    token = res_lease.json()["last_fencing_token"]

    # Test GET /dispatch/gate: requires actions:dispatch
    res_no_dispatch = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_lease},
    )
    assert res_no_dispatch.status_code == 403

    res_dispatch = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": token},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_worker},
    )
    assert res_dispatch.status_code == 200
    assert res_dispatch.json()["eligible"] is True

    # Test POST /dispatch/outcome: requires actions:outcome
    res_no_outcome = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={"fencing_token": token, "outcome": "SUCCEEDED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_lease},
    )
    assert res_no_outcome.status_code == 403

    res_outcome = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={"fencing_token": token, "outcome": "SUCCEEDED"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_worker},
    )
    assert res_outcome.status_code == 200
