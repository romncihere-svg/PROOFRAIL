"""Real integration tests for Milestone 1: Identity, Authentication & Authorization.

Covers all 17 mandatory security test requirements:
1. Valid agent API key.
2. Invalid API key.
3. Expired API key.
4. Revoked API key.
5. Rotated API key.
6. Valid human authentication.
7. Invalid password.
8. Expired session/token.
9. Cross-tenant access denial.
10. Cross-environment access denial.
11. Forged tenant header.
12. Forged principal header.
13. Agent attempting human-only operations.
14. Unauthorized role escalation.
15. Missing authentication.
16. Database tenant-context leakage.
17. Authentication rate limiting.
"""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import (
    AuthenticationError,
    RateLimitExceededError,
)
from proofrail.identity.crypto import (
    create_access_token,
    hash_password,
)
from proofrail.identity.permissions import (
    Permission,
    check_permission,
)
from proofrail.identity.service import (
    INTERNAL_BOOTSTRAP_TOKEN,
    authenticate_agent_api_key,
    authenticate_human_credentials,
    authenticate_human_token,
    bootstrap_agent_api_key,
    revoke_agent_api_key,
    rotate_agent_api_key,
)
from proofrail.infrastructure.database.models.identity import (
    Agent,
    Environment,
    Organization,
    Tenant,
    TenantMembership,
    User,
    UserInvitation,
)
from proofrail.infrastructure.redis.client import (
    close_redis_client,
    get_redis_client,
)

pytestmark = pytest.mark.asyncio


# ---------------------------------------------------------------------------
# Fixtures for Real PostgreSQL & Real Redis Testing
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture(autouse=True)
async def cleanup_database_and_redis() -> AsyncGenerator[None, None]:
    """Ensure engine and redis singletons are disposed after each test to prevent event-loop pollution."""
    yield
    from proofrail.infrastructure.database.session import close_database_engine
    from proofrail.infrastructure.redis.client import close_redis_client

    await close_database_engine()
    await close_redis_client()


@pytest_asyncio.fixture
async def real_db() -> AsyncGenerator[AsyncSession, None]:
    """Provide real AsyncSession connected to PostgreSQL proofrail_test as runtime role."""
    settings = get_settings()
    engine = create_async_engine(
        settings.async_database_url,
        echo=False,
        pool_pre_ping=True,
    )
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def real_auth_db() -> AsyncGenerator[AsyncSession, None]:
    """Provide real AsyncSession connected to PostgreSQL proofrail_test as dedicated auth role."""
    settings = get_settings()
    engine = create_async_engine(
        settings.auth_database_url,
        echo=False,
        pool_pre_ping=True,
    )
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def migrator_db() -> AsyncGenerator[AsyncSession, None]:
    """Provide AsyncSession connected to PostgreSQL proofrail_test as migration role (proofrail_migrator)."""
    settings = get_settings()
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    engine = create_async_engine(url, echo=False)
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def real_redis() -> AsyncGenerator[Any, None]:
    """Provide real Redis connection on port 6379 and clean keys after test."""
    client = get_redis_client()
    yield client
    # Flush test rate-limit and blacklist keys
    cursor = 0
    while True:
        cursor, keys = await client.scan(cursor, match="auth:*", count=100)
        if keys:
            await client.delete(*keys)
        if cursor == 0:
            break
    await close_redis_client()


@pytest_asyncio.fixture
async def test_hierarchy(migrator_db: AsyncSession) -> dict[str, Any]:
    """Seed test Organization, Tenants, Environments, Users, and Agents."""
    org_id = uuid4()
    tenant_a_id = uuid4()
    tenant_b_id = uuid4()
    env_sandbox_id = uuid4()
    env_prod_id = uuid4()

    # 1. Organization (global non-tenant table)
    org = Organization(
        id=org_id,
        name="Security Integration Corp",
        slug=f"sec-corp-{org_id.hex[:6]}",
        billing_tier="enterprise",
    )
    migrator_db.add(org)
    await migrator_db.commit()

    # 2. Seed Tenant A and all its child entities under tenant_a_id context
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    tenant_a = Tenant(
        id=tenant_a_id,
        organization_id=org_id,
        name="Tenant Alpha",
        slug=f"tenant-alpha-{tenant_a_id.hex[:6]}",
        status="active",
    )
    migrator_db.add(tenant_a)
    await migrator_db.flush()

    # Environments under Tenant A
    env_sandbox = Environment(
        id=env_sandbox_id,
        tenant_id=tenant_a_id,
        name="Sandbox",
        slug="sandbox",
        is_production=False,
    )
    env_prod = Environment(
        id=env_prod_id,
        tenant_id=tenant_a_id,
        name="Production",
        slug="production",
        is_production=True,
    )
    migrator_db.add_all([env_sandbox, env_prod])

    # Human Users in Tenant A
    admin_email = f"admin-{tenant_a_id.hex[:6]}@alpha.com"
    operator_email = f"operator-{tenant_a_id.hex[:6]}@alpha.com"
    admin_user = User(
        id=uuid4(),
        tenant_id=tenant_a_id,
        email=admin_email,
        full_name="Alice Admin",
        role="admin",
        password_hash=hash_password("SuperSecretPassword123!"),
        is_active=True,
    )
    operator_user = User(
        id=uuid4(),
        tenant_id=tenant_a_id,
        email=operator_email,
        full_name="Bob Operator",
        role="operator",
        password_hash=hash_password("OperatorSecretPassword123!"),
        is_active=True,
    )
    admin_mem = TenantMembership(
        user_id=admin_user.id,
        tenant_id=tenant_a_id,
        role="admin",
        status="active",
    )
    operator_mem = TenantMembership(
        user_id=operator_user.id,
        tenant_id=tenant_a_id,
        role="operator",
        status="active",
    )
    migrator_db.add_all([admin_user, operator_user, admin_mem, operator_mem])

    # AI Agent in Tenant A
    agent_a = Agent(
        id=uuid4(),
        tenant_id=tenant_a_id,
        name="Alpha Payment Proposer",
        framework="langchain",
        identity_urn=f"urn:proofrail:agent:alpha-proposer-{uuid4().hex[:6]}",
        permissions=["actions:propose", "actions:read"],
        environment_id=env_sandbox_id,
        is_active=True,
    )
    migrator_db.add(agent_a)
    await migrator_db.flush()

    # API Key for Agent A
    api_key, raw_api_key = await bootstrap_agent_api_key(
        agent_id=agent_a.id,
        name="Alpha Proposer Sandbox Key",
        scopes=["actions:propose", "actions:read"],
        db_session=migrator_db,
        environment_id=env_sandbox_id,
        expires_in_days=30,
        bootstrap_token=INTERNAL_BOOTSTRAP_TOKEN,
    )
    await migrator_db.commit()

    # 3. Seed Tenant B and its child entities under tenant_b_id context
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_b_id)},
    )
    tenant_b = Tenant(
        id=tenant_b_id,
        organization_id=org_id,
        name="Tenant Beta",
        slug=f"tenant-beta-{tenant_b_id.hex[:6]}",
        status="active",
    )
    migrator_db.add(tenant_b)
    await migrator_db.flush()

    beta_email = f"charlie-{tenant_b_id.hex[:6]}@beta.com"
    tenant_b_user = User(
        id=uuid4(),
        tenant_id=tenant_b_id,
        email=beta_email,
        full_name="Charlie Beta",
        role="admin",
        password_hash=hash_password("BetaSecretPassword123!"),
        is_active=True,
    )
    tenant_b_mem = TenantMembership(
        user_id=tenant_b_user.id,
        tenant_id=tenant_b_id,
        role="admin",
        status="active",
    )
    migrator_db.add_all([tenant_b_user, tenant_b_mem])
    await migrator_db.commit()

    admin_principal = AuthenticatedPrincipal(
        principal_id=str(admin_user.id),
        principal_type="user",
        primary_tenant_id=tenant_a_id,
        authorized_tenants={tenant_a_id},
        tenant_roles={tenant_a_id: "admin"},
        role="admin",
        organization_id=org_id,
    )

    return {
        "org_id": org_id,
        "tenant_a_id": tenant_a_id,
        "tenant_b_id": tenant_b_id,
        "env_sandbox_id": env_sandbox_id,
        "env_prod_id": env_prod_id,
        "admin_user": admin_user,
        "admin_principal": admin_principal,
        "operator_user": operator_user,
        "tenant_b_user": tenant_b_user,
        "admin_email": admin_email,
        "operator_email": operator_email,
        "beta_email": beta_email,
        "agent_a": agent_a,
        "api_key": api_key,
        "raw_api_key": raw_api_key,
    }


# ---------------------------------------------------------------------------
# Test Cases 1 - 5: Agent API Key Security Lifecycle
# ---------------------------------------------------------------------------


async def test_01_valid_agent_api_key(
    real_auth_db: AsyncSession,
    real_redis: Any,
    test_hierarchy: dict[str, Any],
) -> None:
    """1. Valid Agent API key authenticates and returns correct principal context."""
    raw_key = test_hierarchy["raw_api_key"]
    agent = test_hierarchy["agent_a"]
    tenant_id = test_hierarchy["tenant_a_id"]

    principal = await authenticate_agent_api_key(
        raw_key=raw_key,
        db_session=real_auth_db,
        redis_client=real_redis,
    )

    assert principal.principal_type == "agent"
    assert principal.principal_id == str(agent.id)
    assert principal.primary_tenant_id == tenant_id
    assert "actions:propose" in principal.permissions
    assert principal.environment_id == test_hierarchy["env_sandbox_id"]


async def test_02_invalid_api_key(
    real_auth_db: AsyncSession,
    real_redis: Any,
    test_hierarchy: dict[str, Any],
) -> None:
    """2. Invalid API key secret fails constant-time verification with 401."""
    # Use real prefix with wrong secret
    key_prefix = test_hierarchy["api_key"].key_prefix
    forged_key = f"{key_prefix}_totally_wrong_secret_entropy_123456"

    with pytest.raises(AuthenticationError) as exc:
        await authenticate_agent_api_key(
            raw_key=forged_key,
            db_session=real_auth_db,
            redis_client=real_redis,
        )
    assert "Invalid API key secret" in str(exc.value)


async def test_03_expired_api_key(
    real_db: AsyncSession,
    real_auth_db: AsyncSession,
    migrator_db: AsyncSession,
    real_redis: Any,
    test_hierarchy: dict[str, Any],
) -> None:
    """3. Expired API key is rejected."""
    agent = test_hierarchy["agent_a"]
    await real_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(agent.tenant_id)},
    )
    key, raw_key = await bootstrap_agent_api_key(
        agent_id=agent.id,
        name="Expired Test Key",
        scopes=["actions:read"],
        db_session=real_db,
        expires_in_days=1,
        bootstrap_token=INTERNAL_BOOTSTRAP_TOKEN,
    )
    await real_db.commit()

    # Force expiration in past via migrator
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(agent.tenant_id)},
    )
    await migrator_db.execute(
        text("UPDATE identity.api_keys SET expires_at = :exp WHERE id = :kid"),
        {"exp": datetime.now(UTC) - timedelta(hours=1), "kid": key.id},
    )
    await migrator_db.commit()

    with pytest.raises(AuthenticationError) as exc:
        await authenticate_agent_api_key(
            raw_key=raw_key,
            db_session=real_auth_db,
            redis_client=real_redis,
        )
    assert "API key has expired" in str(exc.value)


async def test_04_revoked_api_key(
    real_db: AsyncSession,
    real_auth_db: AsyncSession,
    real_redis: Any,
    test_hierarchy: dict[str, Any],
) -> None:
    """4. Explicitly revoked API key cannot authenticate."""
    api_key = test_hierarchy["api_key"]
    raw_key = test_hierarchy["raw_api_key"]

    await real_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(api_key.tenant_id)},
    )
    await revoke_agent_api_key(
        key_id=api_key.id,
        db_session=real_db,
        caller_principal=test_hierarchy["admin_principal"],
    )

    with pytest.raises(AuthenticationError) as exc:
        await authenticate_agent_api_key(
            raw_key=raw_key,
            db_session=real_auth_db,
            redis_client=real_redis,
        )
    assert "API key has been revoked" in str(exc.value)


async def test_05_rotated_api_key_lifecycle(
    real_db: AsyncSession,
    real_auth_db: AsyncSession,
    real_redis: Any,
    test_hierarchy: dict[str, Any],
) -> None:
    """5. Rotated API key: new key succeeds, old key is marked superseded and rejected."""
    old_key = test_hierarchy["api_key"]
    old_raw_key = test_hierarchy["raw_api_key"]

    # Perform rotation under tenant context
    await real_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(old_key.tenant_id)},
    )
    new_key, new_raw_key = await rotate_agent_api_key(
        key_id=old_key.id,
        db_session=real_db,
        caller_principal=test_hierarchy["admin_principal"],
    )

    # New key succeeds
    new_principal = await authenticate_agent_api_key(
        raw_key=new_raw_key,
        db_session=real_auth_db,
        redis_client=real_redis,
    )
    assert new_principal.principal_id == str(test_hierarchy["agent_a"].id)

    # Old key fails with revocation error
    with pytest.raises(AuthenticationError) as exc:
        await authenticate_agent_api_key(
            raw_key=old_raw_key,
            db_session=real_auth_db,
            redis_client=real_redis,
        )
    assert "API key has been revoked" in str(exc.value)

    # Verify superseded relationship in database
    await real_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(old_key.tenant_id)},
    )
    res = await real_db.execute(
        text(
            "SELECT is_active, superseded_by_id, revoked_at FROM identity.api_keys WHERE id = :kid"
        ),
        {"kid": old_key.id},
    )
    row = res.mappings().one()
    assert row["superseded_by_id"] == new_key.id
    assert row["is_active"] is False
    assert row["revoked_at"] is not None


# ---------------------------------------------------------------------------
# Test Cases 6 - 8: Human Authentication & Token Security
# ---------------------------------------------------------------------------


async def test_06_valid_human_authentication(
    real_auth_db: AsyncSession,
    real_redis: Any,
    test_hierarchy: dict[str, Any],
) -> None:
    """6. Human user authenticates with Argon2id and decodes signed JWT token."""
    settings = get_settings()
    admin_email = test_hierarchy["admin_email"]
    user, auth_tenants = await authenticate_human_credentials(
        email=admin_email,
        password="SuperSecretPassword123!",
        db_session=real_auth_db,
        redis_client=real_redis,
        tenant_id=test_hierarchy["tenant_a_id"],
    )

    assert user.email == admin_email
    assert test_hierarchy["tenant_a_id"] in auth_tenants

    token, _jti, _exp = create_access_token(
        user_id=user.id,
        email=user.email,
        role=user.role,
        tenant_id=user.tenant_id,
        organization_id=test_hierarchy["org_id"],
        authorized_tenants=auth_tenants,
        secret_key=settings.secret_key,
    )

    principal = await authenticate_human_token(
        token=token,
        secret_key=settings.secret_key,
        redis_client=real_redis,
    )
    assert principal.principal_type == "user"
    assert principal.email == admin_email
    assert principal.role == "admin"
    assert principal.primary_tenant_id == test_hierarchy["tenant_a_id"]


async def test_07_invalid_password_and_lockout_tracking(
    real_auth_db: AsyncSession,
    migrator_db: AsyncSession,
    real_redis: Any,
    test_hierarchy: dict[str, Any],
) -> None:
    """7. Invalid password rejected and tracks failed attempts in DB."""
    admin_user = test_hierarchy["admin_user"]
    admin_email = test_hierarchy["admin_email"]

    with pytest.raises(AuthenticationError) as exc:
        await authenticate_human_credentials(
            email=admin_email,
            password="WrongPasswordAttempt!",
            db_session=real_auth_db,
            redis_client=real_redis,
            tenant_id=test_hierarchy["tenant_a_id"],
        )
    assert "Invalid email or password" in str(exc.value)

    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(admin_user.tenant_id)},
    )
    res = await migrator_db.execute(
        text("SELECT failed_login_attempts FROM identity.users WHERE id = :uid"),
        {"uid": admin_user.id},
    )
    failed_attempts = res.scalar_one()
    assert failed_attempts >= 1


async def test_08_expired_session_token(
    real_redis: Any,
    test_hierarchy: dict[str, Any],
) -> None:
    """8. Expired JWT session token is rejected."""
    settings = get_settings()
    user = test_hierarchy["admin_user"]

    # Issue token with negative validity window
    token, _jti, _exp = create_access_token(
        user_id=user.id,
        email=user.email,
        role=user.role,
        tenant_id=user.tenant_id,
        organization_id=test_hierarchy["org_id"],
        authorized_tenants=[user.tenant_id],
        secret_key=settings.secret_key,
        expires_delta=timedelta(seconds=-10),
    )

    with pytest.raises(AuthenticationError) as exc:
        await authenticate_human_token(
            token=token,
            secret_key=settings.secret_key,
            redis_client=real_redis,
        )
    assert "Session token has expired" in str(exc.value)


# ---------------------------------------------------------------------------
# Test Cases 9 - 14: Multi-Tenant & Role Authorization Boundaries
# ---------------------------------------------------------------------------


async def test_09_cross_tenant_access_denial(test_hierarchy: dict[str, Any]) -> None:
    """9. Principal belonging to Tenant A is strictly denied access to Tenant B."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    tenant_b_id = test_hierarchy["tenant_b_id"]

    principal = AuthenticatedPrincipal(
        principal_id="user-alpha",
        principal_type="user",
        primary_tenant_id=tenant_a_id,
        authorized_tenants={tenant_a_id},
        role="admin",
    )

    # Authorized for Tenant A
    assert (
        check_permission(principal, Permission.POLICIES_READ, target_tenant_id=tenant_a_id) is True
    )
    # Denied for Tenant B
    assert (
        check_permission(principal, Permission.POLICIES_READ, target_tenant_id=tenant_b_id) is False
    )


async def test_10_cross_environment_access_denial(test_hierarchy: dict[str, Any]) -> None:
    """10. Key/Agent scoped to Sandbox is denied mutation in Production."""
    sandbox_id = test_hierarchy["env_sandbox_id"]
    prod_id = test_hierarchy["env_prod_id"]

    sandbox_agent_principal = AuthenticatedPrincipal(
        principal_id=str(test_hierarchy["agent_a"].id),
        principal_type="agent",
        primary_tenant_id=test_hierarchy["tenant_a_id"],
        authorized_tenants={test_hierarchy["tenant_a_id"]},
        permissions={"actions:propose", "actions:read"},
        environment_id=sandbox_id,
    )

    # Allowed in Sandbox
    assert (
        check_permission(
            sandbox_agent_principal,
            Permission.ACTIONS_PROPOSE,
            target_environment_id=sandbox_id,
        )
        is True
    )

    # Denied in Production
    assert (
        check_permission(
            sandbox_agent_principal,
            Permission.ACTIONS_PROPOSE,
            target_environment_id=prod_id,
        )
        is False
    )


async def test_11_forged_tenant_header_rejection(
    app: FastAPI,
    test_hierarchy: dict[str, Any],
) -> None:
    """11. Attacker providing forged X-Tenant-ID header is rejected with 403."""
    tenant_b_id = test_hierarchy["tenant_b_id"]
    raw_key = test_hierarchy["raw_api_key"]

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Agent A from Tenant A attempts to claim Tenant B in header
        resp = await client.get(
            "/api/v1/identity/agents",
            headers={
                "X-API-Key": raw_key,
                "X-Tenant-ID": str(tenant_b_id),
            },
        )
        assert resp.status_code == 403
        data = resp.json()
        assert data["code"] == "TENANT_ISOLATION_VIOLATION"


async def test_12_forged_principal_header_rejected_in_production(
    app: FastAPI,
    test_hierarchy: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """12. Forged X-Authenticated-Principal header is strictly ignored/rejected in production."""
    settings = get_settings()
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "debug", False)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Attacker injects fake principal header without valid credential
        resp = await client.get(
            "/api/v1/auth/me",
            headers={
                "X-Authenticated-Principal": f"fake-admin:{test_hierarchy['tenant_a_id']}:fake-role",
            },
        )
        # Must fail closed with 401 Unauthorized
        assert resp.status_code == 401
        assert resp.json()["code"] == "AUTHENTICATION_FAILED"


async def test_13_agent_attempting_human_only_operations(
    app: FastAPI,
    test_hierarchy: dict[str, Any],
) -> None:
    """13. An AI agent is strictly blocked from human administrative endpoints (403 Forbidden)."""
    raw_key = test_hierarchy["raw_api_key"]

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Agent attempts to register another agent (human admin only)
        resp = await client.post(
            "/api/v1/identity/agents",
            headers={"X-API-Key": raw_key},
            json={
                "name": "Rogue Agent Spawned By Agent",
                "identity_urn": f"urn:proofrail:rogue:{uuid4().hex[:6]}",
                "permissions": ["actions:propose"],
            },
        )
        assert resp.status_code == 403
        data = resp.json()
        assert data["code"] == "ACCESS_DENIED"


async def test_14_unauthorized_role_escalation(
    app: FastAPI,
    test_hierarchy: dict[str, Any],
) -> None:
    """14. Human Operator attempting Admin-only operation is rejected with 403."""
    settings = get_settings()
    operator_user = test_hierarchy["operator_user"]

    token, _jti, _exp = create_access_token(
        user_id=operator_user.id,
        email=operator_user.email,
        role="operator",
        tenant_id=operator_user.tenant_id,
        organization_id=test_hierarchy["org_id"],
        authorized_tenants=[operator_user.tenant_id],
        secret_key=settings.secret_key,
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Operator attempts to provision a new agent (requires admin)
        resp = await client.post(
            "/api/v1/identity/agents",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "name": "Unauthorized Agent Proposer",
                "identity_urn": f"urn:proofrail:agent:unauth-{uuid4().hex[:6]}",
                "permissions": ["actions:propose"],
            },
        )
        assert resp.status_code == 403
        assert resp.json()["code"] == "ACCESS_DENIED"


# ---------------------------------------------------------------------------
# Test Cases 15 - 17: Production Safeguards, Isolation & Rate Limiting
# ---------------------------------------------------------------------------


async def test_15_missing_authentication_fails_closed(
    app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """15. Protected endpoints reject unauthenticated requests in production."""
    settings = get_settings()
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "debug", False)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.get("/api/v1/auth/me")
        assert resp.status_code in (401, 403)
        assert resp.json()["code"] in ("AUTHENTICATION_FAILED", "TENANT_ISOLATION_VIOLATION")


async def test_16_database_tenant_context_leak_prevention(
    real_db: AsyncSession,
    test_hierarchy: dict[str, Any],
) -> None:
    """16. Setting tenant context with is_local=true clears on transaction commit, preventing connection pool leakage."""
    tenant_a_id = test_hierarchy["tenant_a_id"]

    # Transaction 1: Set tenant context
    await real_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    val1 = (
        await real_db.execute(text("SELECT current_setting('app.current_tenant_id', true)"))
    ).scalar()
    assert val1 == str(tenant_a_id)

    # Commit clears local context
    await real_db.commit()

    # Transaction 2: Fresh query on same session
    val2 = (
        await real_db.execute(text("SELECT current_setting('app.current_tenant_id', true)"))
    ).scalar()
    assert val2 is None or val2 == ""


async def test_17_authentication_rate_limiting_and_lockout(
    real_auth_db: AsyncSession,
    real_redis: Any,
    test_hierarchy: dict[str, Any],
) -> None:
    """17. Excessive failed attempts trigger rate-limiting throttle."""
    key_prefix = test_hierarchy["api_key"].key_prefix
    bad_key = f"{key_prefix}_badsecret1234567890"

    # Send 10 consecutive failed attempts
    for _ in range(10):
        try:
            await authenticate_agent_api_key(
                raw_key=bad_key,
                db_session=real_auth_db,
                redis_client=real_redis,
                client_ip="192.0.2.1",
            )
        except AuthenticationError:
            pass

    # The 11th attempt must raise RateLimitExceededError
    with pytest.raises(RateLimitExceededError) as exc:
        await authenticate_agent_api_key(
            raw_key=bad_key,
            db_session=real_auth_db,
            redis_client=real_redis,
            client_ip="192.0.2.1",
        )
    assert "Throttled" in str(exc.value)


# ---------------------------------------------------------------------------
# Test Cases 18 - 25: Security Remediation (Registration, Memberships, Invitations, Stale JWT)
# ---------------------------------------------------------------------------


async def test_18_anonymous_registration_is_denied(
    client: AsyncClient,
    test_hierarchy: dict[str, Any],
) -> None:
    """18. Anonymous registration with caller-supplied tenant and admin role is rejected (HTTP 403)."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    payload = {
        "email": f"attacker-{uuid4().hex[:6]}@malicious.internal",
        "full_name": "Eve Attacker",
        "password": "Password123!456",
        "tenant_id": str(tenant_a_id),
        "role": "admin",
    }
    response = await client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 403
    assert (
        "Public self-registration without a verified invitation is prohibited"
        in response.json()["detail"]
    )


async def test_19_invitation_lifecycle_and_single_use(
    client: AsyncClient,
    migrator_db: AsyncSession,
    test_hierarchy: dict[str, Any],
) -> None:
    """19. Invitations: issuance, successful claim, replay rejection, and expired token rejection."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    admin_user = test_hierarchy["admin_user"]

    # 1. Admin logs in to issue invitation
    login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": test_hierarchy["admin_email"],
            "password": "SuperSecretPassword123!",
            "tenant_id": str(tenant_a_id),
        },
    )
    assert login_res.status_code == 200
    admin_token = login_res.json()["access_token"]

    # 2. Issue invitation for a new operator
    invite_email = f"invited-operator-{uuid4().hex[:6]}@proofrail.internal"
    invite_res = await client.post(
        "/api/v1/identity/invitations",
        headers={"Authorization": f"Bearer {admin_token}", "X-Tenant-ID": str(tenant_a_id)},
        json={
            "email": invite_email,
            "role": "operator",
            "expires_in_days": 7,
        },
    )
    assert invite_res.status_code == 201
    inv_data = invite_res.json()
    raw_token = inv_data["invitation_token"]
    assert raw_token.startswith("pr_inv_")

    # 3. Invitee claims invitation anonymously
    claim_res = await client.post(
        "/api/v1/auth/invitations/accept",
        json={
            "invitation_token": raw_token,
            "full_name": "Dave Operator",
            "password": "InvitedSecretPassword123!",
        },
    )
    assert claim_res.status_code == 200
    claim_data = claim_res.json()
    assert claim_data["email"] == invite_email
    assert claim_data["role"] == "operator"
    assert claim_data["status"] == "accepted"

    # 4. Single-use replay protection: Attempting to claim the same token again must fail
    replay_res = await client.post(
        "/api/v1/auth/invitations/accept",
        json={
            "invitation_token": raw_token,
            "full_name": "Dave Replayer",
            "password": "InvitedSecretPassword123!",
        },
    )
    assert replay_res.status_code in (401, 403)

    # 5. New user can authenticate and login
    new_login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": invite_email,
            "password": "InvitedSecretPassword123!",
            "tenant_id": str(tenant_a_id),
        },
    )
    assert new_login_res.status_code == 200
    assert new_login_res.json()["role"] == "operator"

    # 6. Expired token rejection
    from proofrail.identity.crypto import generate_invitation_token

    expired_raw_token, expired_hash = generate_invitation_token()
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    expired_inv = UserInvitation(
        tenant_id=tenant_a_id,
        email=f"expired-{uuid4().hex[:6]}@proofrail.internal",
        role="operator",
        invitation_token_hash=expired_hash,
        expires_at=datetime.now(UTC) - timedelta(days=1),
        is_claimed=False,
        is_revoked=False,
        invited_by_user_id=admin_user.id,
    )
    migrator_db.add(expired_inv)
    await migrator_db.commit()

    expired_claim_res = await client.post(
        "/api/v1/auth/invitations/accept",
        json={
            "invitation_token": expired_raw_token,
            "full_name": "Expired User",
            "password": "Password123!",
        },
    )
    assert expired_claim_res.status_code in (401, 403)


async def test_20_multi_tenant_memberships_independent_roles(
    client: AsyncClient,
    migrator_db: AsyncSession,
    test_hierarchy: dict[str, Any],
) -> None:
    """20. Multi-tenant memberships: Admin in Tenant A, Operator in Tenant B."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    tenant_b_id = test_hierarchy["tenant_b_id"]

    # Seed cross-tenant user with distinct roles per tenant
    cross_email = f"multi-tenant-{uuid4().hex[:6]}@example.com"
    user_id = uuid4()
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    cross_user = User(
        id=user_id,
        tenant_id=tenant_a_id,
        email=cross_email,
        full_name="Multi Tenant User",
        role="admin",  # Default primary role
        password_hash=hash_password("MultiSecret123!"),
        is_active=True,
    )
    mem_a = TenantMembership(
        user_id=user_id,
        tenant_id=tenant_a_id,
        role="admin",
        status="active",
    )
    migrator_db.add_all([cross_user, mem_a])
    await migrator_db.commit()

    # Seed membership in Tenant B under tenant_b_id context
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_b_id)},
    )
    mem_b = TenantMembership(
        user_id=user_id,
        tenant_id=tenant_b_id,
        role="operator",
        status="active",
    )
    migrator_db.add(mem_b)
    await migrator_db.commit()

    # Login and obtain token
    login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": cross_email,
            "password": "MultiSecret123!",
            "tenant_id": str(tenant_a_id),
        },
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]
    assert str(tenant_a_id) in [str(t) for t in login_res.json()["authorized_tenants"]]
    assert str(tenant_b_id) in [str(t) for t in login_res.json()["authorized_tenants"]]

    # In Tenant A: User is Admin -> can create agents
    agent_a_res = await client.post(
        "/api/v1/identity/agents",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
        json={
            "name": "Tenant A Agent",
            "identity_urn": f"urn:proofrail:agent:ta-{uuid4().hex[:6]}",
            "framework": "langchain",
            "permissions": ["actions:propose"],
        },
    )
    assert agent_a_res.status_code == 201

    # In Tenant B: User is Operator -> attempting to create an agent fails with 403 Forbidden
    agent_b_res = await client.post(
        "/api/v1/identity/agents",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_b_id)},
        json={
            "name": "Tenant B Agent",
            "identity_urn": f"urn:proofrail:agent:tb-{uuid4().hex[:6]}",
            "framework": "langchain",
            "permissions": ["actions:propose"],
        },
    )
    assert agent_b_res.status_code == 403


async def test_21_cross_tenant_role_inheritance_prohibited(
    client: AsyncClient,
    migrator_db: AsyncSession,
    test_hierarchy: dict[str, Any],
) -> None:
    """21. Auditor in Tenant A has NO membership in Tenant B; cross-tenant access fails closed."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    tenant_b_id = test_hierarchy["tenant_b_id"]

    auditor_email = f"auditor-{uuid4().hex[:6]}@example.com"
    user_id = uuid4()
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    auditor_user = User(
        id=user_id,
        tenant_id=tenant_a_id,
        email=auditor_email,
        full_name="Auditor User",
        role="auditor",
        password_hash=hash_password("AuditorSecret123!"),
        is_active=True,
    )
    auditor_mem_a = TenantMembership(
        user_id=user_id,
        tenant_id=tenant_a_id,
        role="auditor",
        status="active",
    )
    migrator_db.add_all([auditor_user, auditor_mem_a])
    await migrator_db.commit()

    login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": auditor_email,
            "password": "AuditorSecret123!",
            "tenant_id": str(tenant_a_id),
        },
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    # Attempting to access Tenant B fails closed
    resp = await client.get(
        "/api/v1/identity/agents",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_b_id)},
    )
    assert resp.status_code == 403


async def test_22_same_email_distinct_tenants_independent_lifecycles(
    client: AsyncClient,
    migrator_db: AsyncSession,
    test_hierarchy: dict[str, Any],
) -> None:
    """22. Distinct tenant memberships are never inferred from naive email equality."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    tenant_b_id = test_hierarchy["tenant_b_id"]

    shared_email = f"shared-{uuid4().hex[:6]}@domain.com"
    user_a_id = uuid4()
    user_b_id = uuid4()

    # User in Tenant A (Active)
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    user_a = User(
        id=user_a_id,
        tenant_id=tenant_a_id,
        email=shared_email,
        full_name="Shared User A",
        role="operator",
        password_hash=hash_password("PasswordA123!"),
        is_active=True,
    )
    mem_a = TenantMembership(
        user_id=user_a_id, tenant_id=tenant_a_id, role="operator", status="active"
    )
    migrator_db.add_all([user_a, mem_a])
    await migrator_db.commit()

    # User in Tenant B (Suspended membership)
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_b_id)},
    )
    user_b = User(
        id=user_b_id,
        tenant_id=tenant_b_id,
        email=shared_email,
        full_name="Shared User B",
        role="operator",
        password_hash=hash_password("PasswordB123!"),
        is_active=True,
    )
    mem_b = TenantMembership(
        user_id=user_b_id, tenant_id=tenant_b_id, role="operator", status="suspended"
    )
    migrator_db.add_all([user_b, mem_b])
    await migrator_db.commit()

    # Login to Tenant A succeeds
    login_a = await client.post(
        "/api/v1/auth/login",
        json={"email": shared_email, "password": "PasswordA123!", "tenant_id": str(tenant_a_id)},
    )
    assert login_a.status_code == 200

    # User in Tenant A cannot use their token to access Tenant B
    token_a = login_a.json()["access_token"]
    res_b = await client.get(
        "/api/v1/identity/agents",
        headers={"Authorization": f"Bearer {token_a}", "X-Tenant-ID": str(tenant_b_id)},
    )
    assert res_b.status_code == 403


async def test_23_stale_jwt_rejected_on_user_deactivation(
    client: AsyncClient,
    migrator_db: AsyncSession,
    test_hierarchy: dict[str, Any],
) -> None:
    """23. Stale JWT: Deactivating a user immediately invalidates authorization (HTTP 401)."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    operator_email = test_hierarchy["operator_email"]

    # 1. Operator logs in and obtains valid JWT
    login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": operator_email,
            "password": "OperatorSecretPassword123!",
            "tenant_id": str(tenant_a_id),
        },
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    # Verify token works
    me_res = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
    )
    assert me_res.status_code == 200

    # 2. Deactivate the operator in the database out-of-band via migrator
    operator_user = test_hierarchy["operator_user"]
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    await migrator_db.execute(
        text("UPDATE identity.users SET is_active = false WHERE id = :uid"),
        {"uid": operator_user.id},
    )
    await migrator_db.commit()

    # Also invalidate redis cache
    from proofrail.infrastructure.redis.client import get_redis_client

    redis = get_redis_client()
    await redis.delete(f"auth:membership:{operator_user.id}:{tenant_a_id}")

    # 3. Subsequent request with the otherwise unexpired JWT must be rejected with 401
    stale_res = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
    )
    assert stale_res.status_code == 401


async def test_24_stale_jwt_rejected_on_membership_revocation(
    client: AsyncClient,
    migrator_db: AsyncSession,
    test_hierarchy: dict[str, Any],
) -> None:
    """24. Stale JWT: Revoking tenant membership immediately rejects access to that tenant (HTTP 403)."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    tenant_b_id = test_hierarchy["tenant_b_id"]

    # Create user with membership in both A and B
    user_id = uuid4()
    multi_email = f"revoketest-{uuid4().hex[:6]}@example.com"
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    user = User(
        id=user_id,
        tenant_id=tenant_a_id,
        email=multi_email,
        full_name="Revoke Test User",
        role="operator",
        password_hash=hash_password("Password123!"),
        is_active=True,
    )
    mem_a = TenantMembership(
        user_id=user_id, tenant_id=tenant_a_id, role="operator", status="active"
    )
    migrator_db.add_all([user, mem_a])
    await migrator_db.commit()

    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_b_id)},
    )
    mem_b = TenantMembership(
        user_id=user_id, tenant_id=tenant_b_id, role="operator", status="active"
    )
    migrator_db.add(mem_b)
    await migrator_db.commit()

    # User logs in and gets token covering both tenants
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"email": multi_email, "password": "Password123!", "tenant_id": str(tenant_a_id)},
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    # Verify access to Tenant B
    res_b = await client.get(
        "/api/v1/identity/agents",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_b_id)},
    )
    assert res_b.status_code == 200

    # Revoke membership in Tenant B under tenant_b_id context out-of-band via migrator
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_b_id)},
    )
    await migrator_db.execute(
        text(
            "UPDATE identity.tenant_memberships SET status = 'revoked' WHERE user_id = :uid AND tenant_id = :tid"
        ),
        {"uid": user_id, "tid": tenant_b_id},
    )
    await migrator_db.commit()
    from proofrail.infrastructure.redis.client import get_redis_client

    redis = get_redis_client()
    await redis.delete(f"auth:membership:{user_id}:{tenant_b_id}")

    # Subsequent request to Tenant B fails immediately with 403
    stale_b = await client.get(
        "/api/v1/identity/agents",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_b_id)},
    )
    assert stale_b.status_code == 403

    # Access to Tenant A remains authorized
    res_a = await client.get(
        "/api/v1/identity/agents",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
    )
    assert res_a.status_code == 200


async def test_25_stale_jwt_role_change_takes_immediate_effect(
    client: AsyncClient,
    migrator_db: AsyncSession,
    test_hierarchy: dict[str, Any],
) -> None:
    """25. Stale JWT: Downgrading user role immediately revokes privileges on subsequent requests."""
    tenant_a_id = test_hierarchy["tenant_a_id"]

    # User initially created as Admin
    user_id = uuid4()
    downgrade_email = f"downgrade-{uuid4().hex[:6]}@example.com"
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    user = User(
        id=user_id,
        tenant_id=tenant_a_id,
        email=downgrade_email,
        full_name="Downgrade Test User",
        role="admin",
        password_hash=hash_password("Password123!"),
        is_active=True,
    )
    mem = TenantMembership(user_id=user_id, tenant_id=tenant_a_id, role="admin", status="active")
    migrator_db.add_all([user, mem])
    await migrator_db.commit()

    # Login as Admin
    login_res = await client.post(
        "/api/v1/auth/login",
        json={"email": downgrade_email, "password": "Password123!", "tenant_id": str(tenant_a_id)},
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    # Successfully execute admin-only operation
    agent_res = await client.post(
        "/api/v1/identity/agents",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
        json={
            "name": "Pre-Downgrade Agent",
            "identity_urn": f"urn:proofrail:agent:pd-{uuid4().hex[:6]}",
            "framework": "langchain",
            "permissions": ["actions:propose"],
        },
    )
    assert agent_res.status_code == 201

    # Downgrade user's role to 'operator' under tenant_a_id context out-of-band via migrator
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    await migrator_db.execute(
        text(
            "UPDATE identity.tenant_memberships SET role = 'operator' WHERE user_id = :uid AND tenant_id = :tid"
        ),
        {"uid": user_id, "tid": tenant_a_id},
    )
    await migrator_db.commit()
    from proofrail.infrastructure.redis.client import get_redis_client

    redis = get_redis_client()
    await redis.delete(f"auth:membership:{user_id}:{tenant_a_id}")

    # Subsequent admin operation with old token fails immediately with 403
    downgraded_res = await client.post(
        "/api/v1/identity/agents",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
        json={
            "name": "Post-Downgrade Agent",
            "identity_urn": f"urn:proofrail:agent:postd-{uuid4().hex[:6]}",
            "framework": "langchain",
            "permissions": ["actions:propose"],
        },
    )
    assert downgraded_res.status_code == 403


# ---------------------------------------------------------------------------
# M1 Remediation 4: Cross-Tenant Isolation & Role Hardening Tests
# ---------------------------------------------------------------------------


async def test_26_cross_tenant_invitation_denial_for_tenant_admin(
    client: AsyncClient,
    test_hierarchy: dict[str, Any],
) -> None:
    """26. Cross-Tenant Isolation: Tenant A admin cannot issue invitations in Tenant B."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    tenant_b_id = test_hierarchy["tenant_b_id"]

    login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": test_hierarchy["admin_email"],
            "password": "SuperSecretPassword123!",
            "tenant_id": str(tenant_a_id),
        },
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    res = await client.post(
        "/api/v1/identity/invitations",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
        json={
            "email": f"malicious-invite-{uuid4().hex[:6]}@proofrail.internal",
            "role": "admin",
            "tenant_id": str(tenant_b_id),
            "expires_in_days": 7,
        },
    )
    assert res.status_code == 403
    assert "Cross-tenant invitation creation forbidden" in res.json()["detail"]


async def test_27_cross_tenant_membership_assignment_and_update_denial(
    client: AsyncClient,
    test_hierarchy: dict[str, Any],
) -> None:
    """27. Cross-Tenant Isolation: Tenant A admin cannot assign or modify memberships in Tenant B."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    tenant_b_id = test_hierarchy["tenant_b_id"]

    login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": test_hierarchy["admin_email"],
            "password": "SuperSecretPassword123!",
            "tenant_id": str(tenant_a_id),
        },
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    assign_res = await client.post(
        "/api/v1/identity/memberships",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
        json={
            "email": f"intruder-{uuid4().hex[:6]}@proofrail.internal",
            "tenant_id": str(tenant_b_id),
            "role": "admin",
            "full_name": "Intruder Admin",
            "password": "SecretPassword123!",
        },
    )
    assert assign_res.status_code == 403
    assert "Cross-tenant membership provisioning forbidden" in assign_res.json()["detail"]

    update_res = await client.patch(
        f"/api/v1/identity/memberships/{test_hierarchy['tenant_b_user'].id}/{tenant_b_id}",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
        json={"status": "revoked"},
    )
    assert update_res.status_code == 403
    assert "Cross-tenant membership update forbidden" in update_res.json()["detail"]


async def test_28_org_admin_cross_tenant_management_and_foreign_org_denial(
    client: AsyncClient,
    migrator_db: AsyncSession,
    test_hierarchy: dict[str, Any],
) -> None:
    """28. Org Admin can manage child tenants within the same org, but is blocked from foreign orgs."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    tenant_b_id = test_hierarchy["tenant_b_id"]

    org_admin_email = f"orgadmin-{uuid4().hex[:6]}@securitycorp.com"
    org_admin_user = User(
        id=uuid4(),
        tenant_id=tenant_a_id,
        email=org_admin_email,
        full_name="Global Org Admin",
        role="org_admin",
        password_hash=hash_password("OrgAdminPassword123!"),
        is_active=True,
    )
    org_admin_mem = TenantMembership(
        user_id=org_admin_user.id,
        tenant_id=tenant_a_id,
        role="org_admin",
        status="active",
    )
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    migrator_db.add_all([org_admin_user, org_admin_mem])
    await migrator_db.commit()

    login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": org_admin_email,
            "password": "OrgAdminPassword123!",
            "tenant_id": str(tenant_a_id),
        },
    )
    assert login_res.status_code == 200
    token = login_res.json()["access_token"]

    invite_res = await client.post(
        "/api/v1/identity/invitations",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
        json={
            "email": f"invited-by-orgadmin-{uuid4().hex[:6]}@proofrail.internal",
            "role": "operator",
            "tenant_id": str(tenant_b_id),
            "expires_in_days": 7,
        },
    )
    assert invite_res.status_code == 201
    assert invite_res.json()["tenant_id"] == str(tenant_b_id)

    foreign_org_id = uuid4()
    foreign_tenant_c_id = uuid4()
    foreign_org = Organization(
        id=foreign_org_id,
        name="Foreign Competitor Corp",
        slug=f"foreign-corp-{foreign_org_id.hex[:6]}",
        billing_tier="enterprise",
    )
    migrator_db.add(foreign_org)
    await migrator_db.commit()

    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(foreign_tenant_c_id)},
    )
    foreign_tenant_c = Tenant(
        id=foreign_tenant_c_id,
        organization_id=foreign_org_id,
        name="Foreign Tenant Charlie",
        slug=f"foreign-tenant-{foreign_tenant_c_id.hex[:6]}",
        status="active",
    )
    migrator_db.add(foreign_tenant_c)
    await migrator_db.commit()

    foreign_invite_res = await client.post(
        "/api/v1/identity/invitations",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
        json={
            "email": f"exploit-{uuid4().hex[:6]}@foreign.com",
            "role": "admin",
            "tenant_id": str(foreign_tenant_c_id),
            "expires_in_days": 7,
        },
    )
    assert foreign_invite_res.status_code == 403
    assert "does not belong to authorized organization" in foreign_invite_res.json()["detail"]


async def test_29_dual_tenant_membership_deactivation_semantics(
    client: AsyncClient,
    migrator_db: AsyncSession,
    test_hierarchy: dict[str, Any],
) -> None:
    """29. Tenant-scoped deactivation revokes only that tenant's membership; org admin can deactivate globally."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    tenant_b_id = test_hierarchy["tenant_b_id"]
    dave_id = uuid4()
    dave_email = f"dave-dual-{uuid4().hex[:6]}@proofrail.internal"

    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    dave_user = User(
        id=dave_id,
        tenant_id=tenant_a_id,
        email=dave_email,
        full_name="Dave Dual",
        role="operator",
        password_hash=hash_password("DavePassword123!"),
        is_active=True,
    )
    dave_mem_a = TenantMembership(
        user_id=dave_id,
        tenant_id=tenant_a_id,
        role="operator",
        status="active",
    )
    migrator_db.add_all([dave_user, dave_mem_a])
    await migrator_db.commit()

    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_b_id)},
    )
    dave_mem_b = TenantMembership(
        user_id=dave_id,
        tenant_id=tenant_b_id,
        role="admin",
        status="active",
    )
    migrator_db.add(dave_mem_b)
    await migrator_db.commit()

    dave_login_b = await client.post(
        "/api/v1/auth/login",
        json={"email": dave_email, "password": "DavePassword123!", "tenant_id": str(tenant_b_id)},
    )
    assert dave_login_b.status_code == 200
    dave_token_b = dave_login_b.json()["access_token"]

    alice_login = await client.post(
        "/api/v1/auth/login",
        json={
            "email": test_hierarchy["admin_email"],
            "password": "SuperSecretPassword123!",
            "tenant_id": str(tenant_a_id),
        },
    )
    assert alice_login.status_code == 200
    alice_token = alice_login.json()["access_token"]

    deact_res = await client.post(
        f"/api/v1/identity/users/{dave_id}/deactivate",
        headers={"Authorization": f"Bearer {alice_token}", "X-Tenant-ID": str(tenant_a_id)},
    )
    assert deact_res.status_code == 200
    deact_body = deact_res.json()
    assert deact_body["status"] == "membership_revoked"
    assert deact_body["scope"] == "tenant"
    assert deact_body["is_active"] is True

    login_a_fail = await client.post(
        "/api/v1/auth/login",
        json={"email": dave_email, "password": "DavePassword123!", "tenant_id": str(tenant_a_id)},
    )
    assert login_a_fail.status_code == 401

    # Dave attempting to access Tenant A with his active Tenant B token fails
    me_a_fail = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {dave_token_b}", "X-Tenant-ID": str(tenant_a_id)},
    )
    assert me_a_fail.status_code in (401, 403)

    login_b_ok = await client.post(
        "/api/v1/auth/login",
        json={"email": dave_email, "password": "DavePassword123!", "tenant_id": str(tenant_b_id)},
    )
    assert login_b_ok.status_code == 200
    assert login_b_ok.json()["role"] == "admin"

    me_res = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {dave_token_b}", "X-Tenant-ID": str(tenant_b_id)},
    )
    assert me_res.status_code == 200

    org_admin_email = f"global-orgadmin-{uuid4().hex[:6]}@securitycorp.com"
    org_admin_user = User(
        id=uuid4(),
        tenant_id=tenant_a_id,
        email=org_admin_email,
        full_name="Global Org Admin 2",
        role="org_admin",
        password_hash=hash_password("OrgAdminPassword123!"),
        is_active=True,
    )
    org_admin_mem = TenantMembership(
        user_id=org_admin_user.id,
        tenant_id=tenant_a_id,
        role="org_admin",
        status="active",
    )
    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    migrator_db.add_all([org_admin_user, org_admin_mem])
    await migrator_db.commit()

    org_admin_login = await client.post(
        "/api/v1/auth/login",
        json={
            "email": org_admin_email,
            "password": "OrgAdminPassword123!",
            "tenant_id": str(tenant_a_id),
        },
    )
    org_token = org_admin_login.json()["access_token"]

    global_deact_res = await client.post(
        f"/api/v1/identity/users/{dave_id}/deactivate-global",
        headers={"Authorization": f"Bearer {org_token}", "X-Tenant-ID": str(tenant_a_id)},
    )
    assert global_deact_res.status_code == 200
    assert global_deact_res.json()["scope"] == "global"
    assert global_deact_res.json()["is_active"] is False

    login_b_blocked = await client.post(
        "/api/v1/auth/login",
        json={"email": dave_email, "password": "DavePassword123!", "tenant_id": str(tenant_b_id)},
    )
    assert login_b_blocked.status_code in (401, 403)
    assert "account is deactivated" in login_b_blocked.json()["detail"].lower()


async def test_30_permission_inspection_tenant_scoped(
    client: AsyncClient,
    migrator_db: AsyncSession,
    test_hierarchy: dict[str, Any],
) -> None:
    """30. GET /identity/permissions returns effective role and permissions specifically for selected tenant."""
    tenant_a_id = test_hierarchy["tenant_a_id"]
    tenant_b_id = test_hierarchy["tenant_b_id"]
    user_id = uuid4()
    user_email = f"multi-perm-{uuid4().hex[:6]}@proofrail.internal"

    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_a_id)},
    )
    user = User(
        id=user_id,
        tenant_id=tenant_a_id,
        email=user_email,
        full_name="Multi Role User",
        role="admin",
        password_hash=hash_password("Password123!"),
        is_active=True,
    )
    mem_a = TenantMembership(
        user_id=user_id,
        tenant_id=tenant_a_id,
        role="admin",
        status="active",
    )
    migrator_db.add_all([user, mem_a])
    await migrator_db.commit()

    await migrator_db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_b_id)},
    )
    mem_b = TenantMembership(
        user_id=user_id,
        tenant_id=tenant_b_id,
        role="operator",
        status="active",
    )
    migrator_db.add(mem_b)
    await migrator_db.commit()

    login_res = await client.post(
        "/api/v1/auth/login",
        json={"email": user_email, "password": "Password123!", "tenant_id": str(tenant_a_id)},
    )
    token = login_res.json()["access_token"]

    perm_a_res = await client.get(
        "/api/v1/identity/permissions",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_a_id)},
    )
    assert perm_a_res.status_code == 200
    data_a = perm_a_res.json()
    assert data_a["role"] == "admin"
    assert "users:create" in data_a["effective_permissions"]
    assert "agents:create" in data_a["effective_permissions"]

    perm_b_res = await client.get(
        "/api/v1/identity/permissions",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": str(tenant_b_id)},
    )
    assert perm_b_res.status_code == 200
    data_b = perm_b_res.json()
    assert data_b["role"] == "operator"
    assert "users:create" not in data_b["effective_permissions"]
    assert "agents:create" not in data_b["effective_permissions"]
    assert "actions:propose" in data_b["effective_permissions"]
    assert "actions:read" in data_b["effective_permissions"]
