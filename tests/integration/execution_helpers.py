"""Shared test helpers for execution integration tests."""

from uuid import UUID, uuid4

from httpx import AsyncClient, Response
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from proofrail.identity.crypto import (
    create_access_token,
    generate_admin_auth_token,
    generate_agent_api_key,
    hash_password,
)
from proofrail.infrastructure.database.models.execution import Action
from proofrail.infrastructure.database.models.identity import (
    Agent,
    ApiKey,
    Environment,
    Organization,
    Tenant,
    TenantMembership,
    User,
)


def _get_test_engine():
    settings = get_settings()
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")
    return create_async_engine(url, echo=False)


async def create_test_execution_hierarchy(
    tenant_id: str,
) -> tuple[str, str]:
    """Helper creating valid organization, tenant, environment, and agent using migrator role."""
    t_uuid = UUID(tenant_id)
    org_id = uuid4()
    env_id = uuid4()
    agent_id = uuid4()

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        org = Organization(
            id=org_id,
            name=f"Org-{org_id.hex}",
            slug=f"org-{org_id.hex}",
            billing_tier="enterprise",
        )
        session.add(org)
        await session.commit()

        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(t_uuid)},
        )
        tenant = Tenant(
            id=t_uuid,
            organization_id=org_id,
            name=f"Tenant-{t_uuid.hex}",
            slug=f"tenant-{t_uuid.hex}",
            status="active",
        )
        env = Environment(
            id=env_id,
            tenant_id=t_uuid,
            name=f"Env-{env_id.hex}",
            slug=f"env-{env_id.hex}",
            is_production=False,
        )
        agent = Agent(
            id=agent_id,
            tenant_id=t_uuid,
            environment_id=env_id,
            name=f"Agent-{agent_id.hex[:6]}",
            framework="custom",
            identity_urn=f"urn:proofrail:agent:{agent_id}",
        )
        session.add(tenant)
        session.add(env)
        session.add(agent)
        await session.commit()
    await engine.dispose()
    return str(env_id), str(agent_id)


async def create_test_worker_agent(
    tenant_id: str,
    env_id: str,
    name: str = "Worker",
    scopes: list[str] | None = None,
) -> tuple[str, str]:
    """Create an agent with API key configured for worker operations.

    Returns tuple (raw_api_key, agent_id_str).
    """
    t_uuid = UUID(tenant_id)
    e_uuid = UUID(env_id)
    agent_id = uuid4()
    worker_scopes = scopes or [
        "actions:propose",
        "actions:read",
        "actions:lease",
        "actions:dispatch",
        "actions:outcome",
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
            environment_id=e_uuid,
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
            environment_id=e_uuid,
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


async def create_test_user_with_role(
    tenant_id: str,
    role: str = "operator",
    org_id: str | None = None,
) -> tuple[str, str]:
    """Create a user with specified role and return (jwt_bearer_token, user_id_str)."""
    t_uuid = UUID(tenant_id)
    u_uuid = uuid4()
    settings = get_settings()

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(t_uuid)},
        )
        if not org_id:
            res = await session.execute(
                text("SELECT organization_id FROM identity.tenants WHERE id = :tid"),
                {"tid": t_uuid},
            )
            found_org = res.scalar()
            o_uuid = found_org if found_org else uuid4()
        else:
            o_uuid = UUID(org_id)

        user = User(
            id=u_uuid,
            tenant_id=t_uuid,
            email=f"{role}-{u_uuid.hex[:6]}@example.com",
            full_name=f"Test {role.capitalize()}",
            role=role,
            password_hash=hash_password("Pass123!Safe"),
            is_active=True,
        )
        membership = TenantMembership(
            id=uuid4(),
            user_id=u_uuid,
            tenant_id=t_uuid,
            role=role,
            status="active",
        )
        session.add(user)
        session.add(membership)
        await session.commit()

        token, _jti, _exp = create_access_token(
            user_id=u_uuid,
            email=user.email,
            role=role,
            tenant_id=t_uuid,
            organization_id=o_uuid,
            authorized_tenants=[t_uuid],
            secret_key=settings.secret_key,
        )
    await engine.dispose()
    return token, str(u_uuid)


async def create_test_admin_user(
    tenant_id: str,
    org_id: str | None = None,
) -> tuple[str, str]:
    """Create an admin user and return (jwt_bearer_token, user_id_str)."""
    return await create_test_user_with_role(tenant_id, role="admin", org_id=org_id)


async def authorize_test_action(
    client: AsyncClient,
    tenant_id: str,
    action_id: str,
    admin_user_id: str | None = None,
    admin_jwt: str | None = None,
) -> Response:
    """Helper to authoritatively authorize an action via M1 assertion verification."""
    t_uuid = UUID(tenant_id)
    a_uuid = UUID(action_id)

    # If admin credentials are not provided, create them
    if not admin_user_id or not admin_jwt:
        admin_jwt, admin_user_id = await create_test_admin_user(tenant_id)

    # Read action to obtain parameters for operation digest
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(t_uuid)},
        )
        stmt = select(Action).where(Action.tenant_id == t_uuid, Action.id == a_uuid)
        res = await session.execute(stmt)
        action = res.scalar_one()
        action_type = action.action_type
        target_system = action.target_system
        request_fingerprint = action.request_fingerprint
    await engine.dispose()

    class _Caller:
        id = UUID(admin_user_id)
        role = "admin"
        primary_tenant_id = t_uuid
        organization_id = None

    operation_params = {
        "action_id": a_uuid,
        "action_type": action_type,
        "request_fingerprint": request_fingerprint,
        "target_system": target_system,
        "tenant_id": t_uuid,
    }

    auth_token = generate_admin_auth_token(
        caller_principal=_Caller(),
        action="authorize_action",
        operation_params=operation_params,
        target_tenant_id=t_uuid,
        valid_seconds=60,
    )

    res = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": auth_token},
        headers={
            "Authorization": f"Bearer {admin_jwt}",
            "X-Tenant-ID": tenant_id,
        },
    )
    return res
