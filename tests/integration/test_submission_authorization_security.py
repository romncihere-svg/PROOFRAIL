"""PROOFRAIL Milestone 2 — Integration Tests for Submission Authorization Security.

Verifies:
1. An agent can submit an action using its own authorized identity and environment.
2. Agent A cannot submit an action using Agent B's identity (impersonation rejected).
3. An agent cannot submit into an environment it is not authorized to access.
4. An agent cannot submit into another tenant's environment.
5. An agent cannot submit using another tenant's agent identity.
6. A human with the correct permission can use the legitimate submission workflow.
7. A human without the required permission is rejected.
8. A failed authorization creates no action, outbox or audit record.
9. An idempotent replay cannot bypass authorization checks.
10. Existing valid submission and idempotency behavior remains functional.
"""

from collections.abc import AsyncGenerator
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from proofrail.identity.crypto import create_access_token, generate_agent_api_key
from proofrail.identity.permissions import Permission
from proofrail.infrastructure.database.models.evidence import PendingEvent
from proofrail.infrastructure.database.models.execution import Action, DispatchOutbox
from proofrail.infrastructure.database.models.identity import (
    Agent,
    ApiKey,
    Environment,
    TenantMembership,
    User,
)
from tests.integration.execution_helpers import (
    create_test_admin_user,
    create_test_execution_hierarchy,
    create_test_worker_agent,
)

pytestmark = pytest.mark.asyncio


def _get_test_engine():
    settings = get_settings()
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")
    return create_async_engine(url, echo=False)


@pytest_asyncio.fixture
async def migrator_session() -> AsyncGenerator[AsyncSession, None]:
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture(autouse=True)
async def cleanup_engine() -> AsyncGenerator[None, None]:
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


async def create_custom_scoped_agent(
    tenant_id: str,
    agent_env_id: str | None,
    key_env_id: str | None,
    name: str = "ScopedAgent",
) -> tuple[str, str]:
    """Create an agent and API key with explicitly configured environment scopes."""
    t_uuid = UUID(tenant_id)
    a_env = UUID(agent_env_id) if agent_env_id else None
    k_env = UUID(key_env_id) if key_env_id else None
    agent_id = uuid4()
    worker_scopes = [
        Permission.ACTIONS_PROPOSE.value,
        Permission.ACTIONS_READ.value,
        Permission.ACTIONS_DISPATCH.value,
        Permission.ACTIONS_LEASE.value,
    ]
    raw_key, key_prefix, key_hash = generate_agent_api_key(is_production=False)

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(t_uuid)},
        )
        agent = Agent(
            id=agent_id,
            tenant_id=t_uuid,
            environment_id=a_env,
            name=f"{name}-{agent_id.hex[:6]}",
            framework="worker",
            identity_urn=f"urn:proofrail:worker:{agent_id}",
            permissions=worker_scopes,
            is_active=True,
        )
        api_key = ApiKey(
            id=uuid4(),
            tenant_id=t_uuid,
            agent_id=agent_id,
            environment_id=k_env,
            key_prefix=key_prefix,
            key_hash=key_hash,
            name=f"{name}-Key",
            scopes=worker_scopes,
            is_active=True,
        )
        session.add(agent)
        session.add(api_key)
        await session.commit()
    await engine.dispose()
    return raw_key, str(agent_id)


async def test_01_agent_submits_action_using_own_authorized_identity_and_environment(
    client: AsyncClient,
) -> None:
    """1. An agent can submit an action using its own authorized identity and environment."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    agent_key, agent_id = await create_test_worker_agent(tenant_id, env_id, name="SubmitterAgent")

    # A. Explicit agent_id matching authenticated agent
    res1 = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"agent-sub-1-{uuid4()}",
            "payload": {"ip": "10.0.0.1", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": agent_key},
    )
    assert res1.status_code == 201
    data1 = res1.json()
    assert data1["agent_id"] == agent_id
    assert data1["environment_id"] == env_id
    assert data1["status"] == "PROPOSED"
    assert data1["is_replay"] is False

    # B. Omitted agent_id derived automatically from authenticated principal
    res2 = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "idempotency_key": f"agent-sub-2-{uuid4()}",
            "payload": {"ip": "10.0.0.2", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": agent_key},
    )
    assert res2.status_code == 201
    data2 = res2.json()
    assert data2["agent_id"] == agent_id
    assert data2["environment_id"] == env_id
    assert data2["status"] == "PROPOSED"


async def test_02_agent_cannot_submit_action_using_another_agents_identity(
    client: AsyncClient,
) -> None:
    """2. Agent A cannot submit an action using Agent B's identity (impersonation rejected)."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    key_a, id_a = await create_test_worker_agent(tenant_id, env_id, name="AgentA")
    _, id_b = await create_test_worker_agent(tenant_id, env_id, name="AgentB")

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": id_b,  # Impersonation attempt!
            "idempotency_key": f"impersonate-{uuid4()}",
            "payload": {"ip": "10.0.0.3", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_a},
    )
    assert res.status_code == 403
    err_body = res.json()
    assert err_body["code"] == "ACCESS_DENIED"
    assert "impersonation rejected" in err_body["detail"].lower()


async def test_03_agent_cannot_submit_into_unauthorized_environment(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """3. An agent cannot submit into an environment it is not authorized to access."""
    tenant_id = str(uuid4())
    t_uuid = UUID(tenant_id)
    env1_id, _ = await create_test_execution_hierarchy(tenant_id)

    # Create second environment in same tenant
    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": str(t_uuid)},
    )
    env2_uuid = uuid4()
    env2 = Environment(
        id=env2_uuid,
        tenant_id=t_uuid,
        name=f"Env2-{env2_uuid.hex[:6]}",
        slug=f"env2-{env2_uuid.hex[:6]}",
        is_production=True,
    )
    migrator_session.add(env2)
    await migrator_session.commit()

    # Create Agent scoped strictly to env1
    key_a, id_a = await create_test_worker_agent(tenant_id, env1_id, name="ScopedAgent")

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": str(env2_uuid),  # Unauthorized environment!
            "agent_id": id_a,
            "idempotency_key": f"unauth-env-{uuid4()}",
            "payload": {"ip": "10.0.0.4", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_a},
    )
    assert res.status_code == 403
    err_body = res.json()
    assert err_body["code"] == "ACCESS_DENIED"
    assert "environment" in err_body["detail"].lower()


async def test_04_agent_cannot_submit_into_another_tenants_environment(
    client: AsyncClient,
) -> None:
    """4. An agent cannot submit into another tenant's environment."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, _ = await create_test_execution_hierarchy(tenant_a)
    env_b, _ = await create_test_execution_hierarchy(tenant_b)

    key_a, id_a = await create_test_worker_agent(tenant_a, env_a, name="AgentTenantA")

    # Agent in Tenant A attempts to submit to Environment in Tenant B
    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_b,  # Belongs to Tenant B!
            "agent_id": id_a,
            "idempotency_key": f"cross-env-{uuid4()}",
            "payload": {"ip": "10.0.0.5", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_a, "X-API-Key": key_a},
    )
    assert res.status_code == 403
    err_body = res.json()
    assert err_body["code"] in ("TENANT_ISOLATION_VIOLATION", "ACCESS_DENIED")


async def test_05_agent_cannot_submit_using_another_tenants_agent_identity(
    client: AsyncClient,
) -> None:
    """5. An agent cannot submit using another tenant's agent identity."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, _ = await create_test_execution_hierarchy(tenant_a)
    env_b, _ = await create_test_execution_hierarchy(tenant_b)

    key_a, id_a = await create_test_worker_agent(tenant_a, env_a, name="AgentA")
    _, id_b = await create_test_worker_agent(tenant_b, env_b, name="AgentB")

    # A. Agent in Tenant A specifies Agent B (from Tenant B)
    res_agent = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_a,
            "agent_id": id_b,  # Belongs to Tenant B!
            "idempotency_key": f"cross-agent-a-{uuid4()}",
            "payload": {"ip": "10.0.0.6", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_a, "X-API-Key": key_a},
    )
    assert res_agent.status_code == 403
    assert res_agent.json()["code"] == "ACCESS_DENIED"

    # B. Human in Tenant A specifies Agent B (from Tenant B)
    admin_jwt_a, _ = await create_test_admin_user(tenant_a)
    res_human = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_a,
            "agent_id": id_b,  # Belongs to Tenant B!
            "idempotency_key": f"cross-agent-h-{uuid4()}",
            "payload": {"ip": "10.0.0.7", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_a, "Authorization": f"Bearer {admin_jwt_a}"},
    )
    assert res_human.status_code == 403
    assert res_human.json()["code"] in ("TENANT_ISOLATION_VIOLATION", "ACCESS_DENIED")


async def test_06_human_with_permission_can_submit_legitimate_action(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """6. A human with the correct permission can use the legitimate submission workflow."""
    tenant_id = str(uuid4())
    t_uuid = UUID(tenant_id)
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)

    # Create human user with 'operator' role (possesses actions:propose)
    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": str(t_uuid)},
    )
    settings = get_settings()
    user_id = uuid4()
    operator_user = User(
        id=user_id,
        tenant_id=t_uuid,
        email=f"operator-{user_id.hex[:6]}@proofrail.test",
        full_name="Human Operator",
        role="operator",
        is_active=True,
    )
    membership = TenantMembership(
        id=uuid4(),
        tenant_id=t_uuid,
        user_id=user_id,
        role="operator",
        status="active",
    )
    migrator_session.add(operator_user)
    migrator_session.add(membership)
    await migrator_session.commit()

    operator_jwt, _, _ = create_access_token(
        user_id=user_id,
        email=operator_user.email,
        role="operator",
        tenant_id=t_uuid,
        organization_id=None,
        authorized_tenants=[t_uuid],
        secret_key=settings.secret_key,
    )

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"human-prop-{uuid4()}",
            "payload": {"ip": "10.0.0.8", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {operator_jwt}"},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["agent_id"] == agent_id
    assert data["environment_id"] == env_id
    assert data["status"] == "PROPOSED"


async def test_07_human_without_permission_is_rejected(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """7. A human without the required permission is rejected."""
    tenant_id = str(uuid4())
    t_uuid = UUID(tenant_id)
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)

    # Create human user with 'auditor' role (possesses actions:read, lacks actions:propose)
    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": str(t_uuid)},
    )
    settings = get_settings()
    user_id = uuid4()
    auditor_user = User(
        id=user_id,
        tenant_id=t_uuid,
        email=f"auditor-{user_id.hex[:6]}@proofrail.test",
        full_name="Human Auditor",
        role="auditor",
        is_active=True,
    )
    membership = TenantMembership(
        id=uuid4(),
        tenant_id=t_uuid,
        user_id=user_id,
        role="auditor",
        status="active",
    )
    migrator_session.add(auditor_user)
    migrator_session.add(membership)
    await migrator_session.commit()

    auditor_jwt, _, _ = create_access_token(
        user_id=user_id,
        email=auditor_user.email,
        role="auditor",
        tenant_id=t_uuid,
        organization_id=None,
        authorized_tenants=[t_uuid],
        secret_key=settings.secret_key,
    )

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"auditor-prop-{uuid4()}",
            "payload": {"ip": "10.0.0.9", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {auditor_jwt}"},
    )
    assert res.status_code == 403
    err_body = res.json()
    assert err_body["code"] == "ACCESS_DENIED"


async def test_08_failed_authorization_creates_no_action_outbox_or_audit_record(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """8. A failed authorization creates no action, outbox or audit record."""
    tenant_id = str(uuid4())
    t_uuid = UUID(tenant_id)
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    key_a, _ = await create_test_worker_agent(tenant_id, env_id, name="AgentAlpha")
    _, id_b = await create_test_worker_agent(tenant_id, env_id, name="AgentBeta")

    # Record initial counts
    res_act_pre = await migrator_session.execute(
        select(func.count(Action.id)).where(Action.tenant_id == t_uuid)
    )
    count_act_pre = res_act_pre.scalar_one()

    res_out_pre = await migrator_session.execute(
        select(func.count(DispatchOutbox.id)).where(DispatchOutbox.tenant_id == t_uuid)
    )
    count_out_pre = res_out_pre.scalar_one()

    res_ev_pre = await migrator_session.execute(
        select(func.count(PendingEvent.id)).where(PendingEvent.tenant_id == t_uuid)
    )
    count_ev_pre = res_ev_pre.scalar_one()

    # Attempt unauthorized impersonation submission
    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": id_b,
            "idempotency_key": f"fail-audit-{uuid4()}",
            "payload": {"ip": "10.0.0.10", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_a},
    )
    assert res.status_code == 403

    # Verify counts remain strictly unchanged
    res_act_post = await migrator_session.execute(
        select(func.count(Action.id)).where(Action.tenant_id == t_uuid)
    )
    assert res_act_post.scalar_one() == count_act_pre

    res_out_post = await migrator_session.execute(
        select(func.count(DispatchOutbox.id)).where(DispatchOutbox.tenant_id == t_uuid)
    )
    assert res_out_post.scalar_one() == count_out_pre

    res_ev_post = await migrator_session.execute(
        select(func.count(PendingEvent.id)).where(PendingEvent.tenant_id == t_uuid)
    )
    assert res_ev_post.scalar_one() == count_ev_pre


async def test_09_idempotent_replay_cannot_bypass_authorization_checks(
    client: AsyncClient,
) -> None:
    """9. An idempotent replay cannot bypass authorization checks."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    key_a, id_a = await create_test_worker_agent(tenant_id, env_id, name="OriginAgent")
    key_b, id_b = await create_test_worker_agent(tenant_id, env_id, name="AttackerAgent")

    idem_key = f"replay-sec-{uuid4()}"
    common_payload = {
        "action_type": "security.firewall_rule_update",
        "target_system": "aws_waf",
        "environment_id": env_id,
        "idempotency_key": idem_key,
        "payload": {"ip": "10.0.0.11", "action": "block"},
        "expected_outcome": {"rule_added": True},
    }

    # 1. Origin Agent A creates legitimate action
    res_init = await client.post(
        "/api/v1/executions",
        json=common_payload,
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_a},
    )
    assert res_init.status_code == 201

    # 2. Attacker Agent B attempts to replay using Agent A's identity -> 403 (impersonation)
    res_b_impersonate = await client.post(
        "/api/v1/executions",
        json={**common_payload, "agent_id": id_a},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_b},
    )
    assert res_b_impersonate.status_code == 403
    assert res_b_impersonate.json()["code"] == "ACCESS_DENIED"

    # 3. Attacker Agent B attempts to replay using own identity -> 403 (agent mismatch replay rejection)
    res_b_own = await client.post(
        "/api/v1/executions",
        json={**common_payload, "agent_id": id_b},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_b},
    )
    assert res_b_own.status_code == 403
    assert res_b_own.json()["code"] == "ACCESS_DENIED"
    assert "replay rejected" in res_b_own.json()["detail"].lower()

    # 4. Origin Agent A replays -> 200 OK
    res_a_replay = await client.post(
        "/api/v1/executions",
        json=common_payload,
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_a},
    )
    assert res_a_replay.status_code == 200
    assert res_a_replay.json()["is_replay"] is True


async def test_10_existing_valid_submission_and_idempotency_remains_functional(
    client: AsyncClient,
) -> None:
    """10. Existing valid submission and idempotency behavior remains functional."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    key_a, id_a = await create_test_worker_agent(tenant_id, env_id, name="IdemWorker")

    idem_key = f"valid-idem-{uuid4()}"
    base_payload = {
        "action_type": "security.firewall_rule_update",
        "target_system": "aws_waf",
        "environment_id": env_id,
        "agent_id": id_a,
        "idempotency_key": idem_key,
        "payload": {"ip": "10.0.0.12", "action": "block"},
        "expected_outcome": {"rule_added": True},
    }

    # 1. Fresh submission returns 201 Created
    res1 = await client.post(
        "/api/v1/executions",
        json=base_payload,
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_a},
    )
    assert res1.status_code == 201
    d1 = res1.json()
    assert d1["is_replay"] is False
    action_id = d1["id"]

    # 2. Identical replay returns 200 OK with is_replay = True
    res2 = await client.post(
        "/api/v1/executions",
        json=base_payload,
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_a},
    )
    assert res2.status_code == 200
    d2 = res2.json()
    assert d2["is_replay"] is True
    assert d2["id"] == action_id
    assert d2["status"] == "PROPOSED"

    # 3. Conflicting payload returns 409 Conflict
    conflicting_payload = {
        **base_payload,
        "payload": {"ip": "10.0.0.99", "action": "allow"},  # Different payload!
    }
    res3 = await client.post(
        "/api/v1/executions",
        json=conflicting_payload,
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key_a},
    )
    assert res3.status_code == 409
    assert res3.json()["code"] == "IDEMPOTENCY_CONFLICT"


async def test_11_agent_and_api_key_scoped_to_requested_environment_accepted(
    client: AsyncClient,
) -> None:
    """11. Scenario 1: Agent and API key scoped to requested environment -> ACCEPTED (201 Created)."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    key, agent_id = await create_custom_scoped_agent(
        tenant_id=tenant_id,
        agent_env_id=env_id,
        key_env_id=env_id,
        name="BothScoped",
    )

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"scope-both-{uuid4()}",
            "payload": {"ip": "10.1.0.1", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["status"] == "PROPOSED"
    assert data["environment_id"] == env_id
    assert data["agent_id"] == agent_id


async def test_12_api_key_scoped_registered_agent_unscoped_accepted(
    client: AsyncClient,
) -> None:
    """12. Scenario 2: API key scoped to requested environment, registered agent unscoped -> ACCEPTED (201 Created)."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    key, agent_id = await create_custom_scoped_agent(
        tenant_id=tenant_id,
        agent_env_id=None,  # registered agent unscoped
        key_env_id=env_id,  # API key scoped to target environment
        name="KeyScopedOnly",
    )

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"scope-key-{uuid4()}",
            "payload": {"ip": "10.1.0.2", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["status"] == "PROPOSED"
    assert data["environment_id"] == env_id
    assert data["agent_id"] == agent_id


async def test_13_registered_agent_scoped_api_key_unscoped_accepted(
    client: AsyncClient,
) -> None:
    """13. Scenario 3: Registered agent scoped to requested environment, API key unscoped -> ACCEPTED (201 Created)."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    key, agent_id = await create_custom_scoped_agent(
        tenant_id=tenant_id,
        agent_env_id=env_id,  # registered agent scoped to target environment
        key_env_id=None,  # API key unscoped
        name="AgentScopedOnly",
    )

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"scope-agent-{uuid4()}",
            "payload": {"ip": "10.1.0.3", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["status"] == "PROPOSED"
    assert data["environment_id"] == env_id
    assert data["agent_id"] == agent_id


async def test_14_both_agent_and_api_key_unscoped_rejected(
    client: AsyncClient,
) -> None:
    """14. Scenario 4: Both agent and API key unscoped -> REJECTED (HTTP 403 ACCESS_DENIED)."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    key, agent_id = await create_custom_scoped_agent(
        tenant_id=tenant_id,
        agent_env_id=None,  # unscoped
        key_env_id=None,  # unscoped
        name="BothUnscoped",
    )

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"scope-unscoped-{uuid4()}",
            "payload": {"ip": "10.1.0.4", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key},
    )
    assert res.status_code == 403
    err = res.json()
    assert err["code"] == "ACCESS_DENIED"
    assert "unscoped agent execution rejected" in err["detail"].lower()


async def test_15_conflicting_agent_and_api_key_scopes_rejected(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """15. Scenario 5: API key and agent scopes that conflict -> REJECTED (HTTP 403 ACCESS_DENIED)."""
    tenant_id = str(uuid4())
    t_uuid = UUID(tenant_id)
    env_a_id, _ = await create_test_execution_hierarchy(tenant_id)

    # Create second environment in the same tenant
    env_b_id = str(uuid4())
    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )
    env_b = Environment(
        id=UUID(env_b_id),
        tenant_id=t_uuid,
        name="Staging Env B",
        slug=f"staging-b-{UUID(env_b_id).hex[:6]}",
        is_production=False,
    )
    migrator_session.add(env_b)
    await migrator_session.commit()

    # Agent scoped to Env A, API key scoped to Env B
    key, agent_id = await create_custom_scoped_agent(
        tenant_id=tenant_id,
        agent_env_id=env_a_id,
        key_env_id=env_b_id,
        name="ConflictingScopes",
    )

    # Submission targeting Env A -> rejected due to conflicting scopes / key mismatch
    res_a = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_a_id,
            "agent_id": agent_id,
            "idempotency_key": f"conflict-a-{uuid4()}",
            "payload": {"ip": "10.1.0.5", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key},
    )
    assert res_a.status_code == 403
    assert res_a.json()["code"] == "ACCESS_DENIED"

    # Submission targeting Env B -> rejected due to conflicting scopes / agent mismatch
    res_b = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_b_id,
            "agent_id": agent_id,
            "idempotency_key": f"conflict-b-{uuid4()}",
            "payload": {"ip": "10.1.0.6", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key},
    )
    assert res_b.status_code == 403
    assert res_b.json()["code"] == "ACCESS_DENIED"


async def test_16_unscoped_agent_rejection_creates_no_records(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """16. Scenario 6: Unscoped-agent rejection creates no action, dispatch outbox row, or pending audit event."""
    tenant_id = str(uuid4())
    t_uuid = UUID(tenant_id)
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    key, agent_id = await create_custom_scoped_agent(
        tenant_id=tenant_id,
        agent_env_id=None,
        key_env_id=None,
        name="UnscopedAuditGuard",
    )

    # Baseline counts
    res_act_pre = await migrator_session.execute(
        select(func.count(Action.id)).where(Action.tenant_id == t_uuid)
    )
    count_act_pre = res_act_pre.scalar_one()

    res_out_pre = await migrator_session.execute(
        select(func.count(DispatchOutbox.id)).where(DispatchOutbox.tenant_id == t_uuid)
    )
    count_out_pre = res_out_pre.scalar_one()

    res_ev_pre = await migrator_session.execute(
        select(func.count(PendingEvent.id)).where(PendingEvent.tenant_id == t_uuid)
    )
    count_ev_pre = res_ev_pre.scalar_one()

    # Attempt submission with unscoped agent and API key
    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"unscoped-no-record-{uuid4()}",
            "payload": {"ip": "10.1.0.7", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": key},
    )
    assert res.status_code == 403
    assert res.json()["code"] == "ACCESS_DENIED"

    # Verify counts remain strictly unchanged
    res_act_post = await migrator_session.execute(
        select(func.count(Action.id)).where(Action.tenant_id == t_uuid)
    )
    assert res_act_post.scalar_one() == count_act_pre

    res_out_post = await migrator_session.execute(
        select(func.count(DispatchOutbox.id)).where(DispatchOutbox.tenant_id == t_uuid)
    )
    assert res_out_post.scalar_one() == count_out_pre

    res_ev_post = await migrator_session.execute(
        select(func.count(PendingEvent.id)).where(PendingEvent.tenant_id == t_uuid)
    )
    assert res_ev_post.scalar_one() == count_ev_pre
