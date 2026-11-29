"""PROOFRAIL Milestone 2 — Integration Tests for Fail-Closed JWT Revocation Enforcement (P0-04).

Verifies the 10 required regression behaviors:
1. Redis returns None: valid token accepted (HTTP 200).
2. Redis returns b"revoked": rejected with HTTP 401.
3. Redis returns b"": rejected with HTTP 401 (non-None existence check, no truthiness bug).
4. Redis connection failure: rejected with HTTP 503 Service Unavailable.
5. Redis timeout: rejected with HTTP 503 Service Unavailable.
6. Redis command error: rejected with HTTP 503 Service Unavailable.
7. Unexpected Redis lookup exception: rejected with HTTP 503 Service Unavailable.
8. Invalid signature, expired token, and missing JTI remain HTTP 401 Unauthorized.
9. Redis outage never activates a development fallback.
10. Existing human login and agent API-key authentication continue working.
11. Missing/None redis_client fails closed with HTTP 503.
"""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

import jwt
import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from proofrail.core.errors import (
    AuthenticationError,
    AuthenticationServiceUnavailableError,
)
from proofrail.identity.crypto import create_access_token
from proofrail.identity.service import (
    authenticate_human_token,
    revoke_session_token,
)
from proofrail.infrastructure.database.models.identity import (
    Organization,
    Tenant,
    TenantMembership,
    User,
)
from proofrail.infrastructure.redis.client import get_redis_client
from tests.integration.execution_helpers import (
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


@pytest_asyncio.fixture
async def real_redis() -> aioredis.Redis:
    return get_redis_client()


@pytest_asyncio.fixture(autouse=True)
async def cleanup_engine() -> AsyncGenerator[None, None]:
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


async def _create_test_human_user(
    session: AsyncSession,
    role: str = "admin",
) -> tuple[str, str, str, str]:
    """Create test organization, tenant, user, membership, and return (tenant_id, user_id, email, password)."""
    t_uuid = uuid4()
    u_uuid = uuid4()
    email = f"operator-{u_uuid.hex[:8]}@example.com"
    password = "TestPasswordSecure123!"

    from proofrail.identity.crypto import hash_password

    pw_hash = hash_password(password)

    org_id = uuid4()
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
        name=f"Revocation Tenant {t_uuid.hex}",
        slug=f"revoc-tenant-{t_uuid.hex}",
        status="active",
    )
    user = User(
        id=u_uuid,
        tenant_id=t_uuid,
        email=email,
        full_name="Revocation Test Operator",
        role=role,
        password_hash=pw_hash,
        is_active=True,
    )
    membership = TenantMembership(
        id=uuid4(),
        user_id=u_uuid,
        tenant_id=t_uuid,
        role=role,
        status="active",
    )

    session.add(tenant)
    session.add(user)
    session.add(membership)
    await session.commit()

    return str(t_uuid), str(u_uuid), email, password


# ---------------------------------------------------------------------------
# Test 1: Redis returns None -> Valid token accepted (HTTP 200)
# ---------------------------------------------------------------------------


async def test_01_redis_returns_none_valid_token_accepted(
    client: AsyncClient,
    migrator_session: AsyncSession,
    real_redis: aioredis.Redis,
) -> None:
    """1. When Redis returns None (no blacklist entry), valid token is accepted."""
    settings = get_settings()
    tenant_id, user_id, email, _ = await _create_test_human_user(migrator_session)

    token, jti, _exp = create_access_token(
        user_id=UUID(user_id),
        email=email,
        role="admin",
        tenant_id=UUID(tenant_id),
        organization_id=None,
        authorized_tenants=[UUID(tenant_id)],
        secret_key=settings.secret_key,
    )

    # Verify key does not exist in Redis (returns None)
    raw_val = await real_redis.get(f"auth:blacklist:token:{jti}")
    assert raw_val is None

    # Direct service call succeeds
    principal = await authenticate_human_token(
        token=token,
        secret_key=settings.secret_key,
        redis_client=real_redis,
    )
    assert principal.principal_id == user_id
    assert principal.email == email
    assert principal.role == "admin"
    assert principal.primary_tenant_id == UUID(tenant_id)

    # API route returns HTTP 200 OK
    res = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["principal_id"] == user_id
    assert data["email"] == email


# ---------------------------------------------------------------------------
# Test 2: Redis returns b"revoked" -> Rejected with HTTP 401
# ---------------------------------------------------------------------------


async def test_02_redis_returns_b_revoked_rejected_with_401(
    client: AsyncClient,
    migrator_session: AsyncSession,
    real_redis: aioredis.Redis,
) -> None:
    """2. When Redis returns b'revoked', token is rejected with HTTP 401."""
    settings = get_settings()
    tenant_id, user_id, email, _ = await _create_test_human_user(migrator_session)

    token, jti, _exp = create_access_token(
        user_id=UUID(user_id),
        email=email,
        role="admin",
        tenant_id=UUID(tenant_id),
        organization_id=None,
        authorized_tenants=[UUID(tenant_id)],
        secret_key=settings.secret_key,
    )

    # Explicitly blacklist in Redis
    await revoke_session_token(token, settings.secret_key, real_redis)
    assert await real_redis.get(f"auth:blacklist:token:{jti}") is not None

    # Direct call raises AuthenticationError
    with pytest.raises(AuthenticationError) as exc_info:
        await authenticate_human_token(
            token=token,
            secret_key=settings.secret_key,
            redis_client=real_redis,
        )
    assert "revoked" in str(exc_info.value).lower()

    # API route returns HTTP 401
    res = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 401
    err = res.json()
    assert err["code"] == "AUTHENTICATION_FAILED"
    assert "revoked" in err["detail"].lower()


# ---------------------------------------------------------------------------
# Test 3: Redis returns b"" -> Rejected with HTTP 401 (Non-None existence)
# ---------------------------------------------------------------------------


async def test_03_redis_returns_b_empty_rejected_with_401(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """3. When Redis returns b'' (empty bytes), token is rejected with HTTP 401 (not bypassed by falsy check)."""
    settings = get_settings()
    tenant_id, user_id, email, _ = await _create_test_human_user(migrator_session)

    token, _jti, _exp = create_access_token(
        user_id=UUID(user_id),
        email=email,
        role="admin",
        tenant_id=UUID(tenant_id),
        organization_id=None,
        authorized_tenants=[UUID(tenant_id)],
        secret_key=settings.secret_key,
    )

    # Mock Redis returning b"" (empty byte string, which is falsy in Python)
    mock_redis = AsyncMock(spec=aioredis.Redis)
    mock_redis.get = AsyncMock(return_value=b"")

    # Direct call must raise AuthenticationError because non-None value represents an existing key
    with pytest.raises(AuthenticationError) as exc_info:
        await authenticate_human_token(
            token=token,
            secret_key=settings.secret_key,
            redis_client=mock_redis,
        )
    assert "revoked" in str(exc_info.value).lower()

    # API route returns HTTP 401
    with patch(
        "proofrail.api.dependencies.get_redis_client",
        return_value=mock_redis,
    ):
        res = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": tenant_id},
        )
        assert res.status_code == 401
        err = res.json()
        assert err["code"] == "AUTHENTICATION_FAILED"
        assert "revoked" in err["detail"].lower()


# ---------------------------------------------------------------------------
# Test 4: Redis connection failure -> HTTP 503 Service Unavailable
# ---------------------------------------------------------------------------


async def test_04_redis_connection_failure_rejected_with_503(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """4. Redis connection failure during revocation lookup produces HTTP 503 Service Unavailable."""
    settings = get_settings()
    tenant_id, user_id, email, _ = await _create_test_human_user(migrator_session)

    token, _jti, _exp = create_access_token(
        user_id=UUID(user_id),
        email=email,
        role="admin",
        tenant_id=UUID(tenant_id),
        organization_id=None,
        authorized_tenants=[UUID(tenant_id)],
        secret_key=settings.secret_key,
    )

    mock_redis = AsyncMock(spec=aioredis.Redis)
    mock_redis.get.side_effect = aioredis.ConnectionError("Connection refused: 127.0.0.1:6379")

    # Direct call raises AuthenticationServiceUnavailableError (status 503)
    with pytest.raises(AuthenticationServiceUnavailableError) as exc_info:
        await authenticate_human_token(
            token=token,
            secret_key=settings.secret_key,
            redis_client=mock_redis,
        )
    assert exc_info.value.status_code == 503
    assert "unavailable" in str(exc_info.value).lower()
    # Must never leak internal host/port
    assert "6379" not in str(exc_info.value)
    assert "127.0.0.1" not in str(exc_info.value)

    # API route returns HTTP 503 Problem Details
    with patch(
        "proofrail.api.dependencies.get_redis_client",
        return_value=mock_redis,
    ):
        res = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": tenant_id},
        )
        assert res.status_code == 503
        err = res.json()
        assert err["status"] == 503
        assert err["code"] == "AUTHENTICATION_SERVICE_UNAVAILABLE"
        assert "unavailable" in err["detail"].lower()
        assert "6379" not in err["detail"]


# ---------------------------------------------------------------------------
# Test 5: Redis timeout -> HTTP 503 Service Unavailable
# ---------------------------------------------------------------------------


async def test_05_redis_timeout_rejected_with_503(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """5. Redis socket timeout during revocation lookup produces HTTP 503 Service Unavailable."""
    settings = get_settings()
    tenant_id, user_id, email, _ = await _create_test_human_user(migrator_session)

    token, _jti, _exp = create_access_token(
        user_id=UUID(user_id),
        email=email,
        role="admin",
        tenant_id=UUID(tenant_id),
        organization_id=None,
        authorized_tenants=[UUID(tenant_id)],
        secret_key=settings.secret_key,
    )

    mock_redis = AsyncMock(spec=aioredis.Redis)
    mock_redis.get.side_effect = aioredis.TimeoutError("Socket read timed out after 5.0 seconds")

    # Direct call raises AuthenticationServiceUnavailableError (status 503)
    with pytest.raises(AuthenticationServiceUnavailableError) as exc_info:
        await authenticate_human_token(
            token=token,
            secret_key=settings.secret_key,
            redis_client=mock_redis,
        )
    assert exc_info.value.status_code == 503
    assert "unavailable" in str(exc_info.value).lower()

    # API route returns HTTP 503
    with patch(
        "proofrail.api.dependencies.get_redis_client",
        return_value=mock_redis,
    ):
        res = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": tenant_id},
        )
        assert res.status_code == 503
        err = res.json()
        assert err["status"] == 503
        assert err["code"] == "AUTHENTICATION_SERVICE_UNAVAILABLE"


# ---------------------------------------------------------------------------
# Test 6: Redis command error -> HTTP 503 Service Unavailable
# ---------------------------------------------------------------------------


async def test_06_redis_command_error_rejected_with_503(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """6. Redis command/protocol error during revocation lookup produces HTTP 503 Service Unavailable."""
    settings = get_settings()
    tenant_id, user_id, email, _ = await _create_test_human_user(migrator_session)

    token, _jti, _exp = create_access_token(
        user_id=UUID(user_id),
        email=email,
        role="admin",
        tenant_id=UUID(tenant_id),
        organization_id=None,
        authorized_tenants=[UUID(tenant_id)],
        secret_key=settings.secret_key,
    )

    mock_redis = AsyncMock(spec=aioredis.Redis)
    mock_redis.get.side_effect = aioredis.ResponseError(
        "WRONGTYPE Operation against a key holding the wrong kind of value"
    )

    # Direct call raises AuthenticationServiceUnavailableError (status 503)
    with pytest.raises(AuthenticationServiceUnavailableError) as exc_info:
        await authenticate_human_token(
            token=token,
            secret_key=settings.secret_key,
            redis_client=mock_redis,
        )
    assert exc_info.value.status_code == 503
    assert "unavailable" in str(exc_info.value).lower()

    # API route returns HTTP 503
    with patch(
        "proofrail.api.dependencies.get_redis_client",
        return_value=mock_redis,
    ):
        res = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": tenant_id},
        )
        assert res.status_code == 503
        err = res.json()
        assert err["status"] == 503
        assert err["code"] == "AUTHENTICATION_SERVICE_UNAVAILABLE"


# ---------------------------------------------------------------------------
# Test 7: Unexpected Redis lookup exception -> HTTP 503 Service Unavailable
# ---------------------------------------------------------------------------


async def test_07_unexpected_redis_lookup_exception_rejected_with_503(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """7. Unexpected exception during Redis lookup produces HTTP 503 Service Unavailable."""
    settings = get_settings()
    tenant_id, user_id, email, _ = await _create_test_human_user(migrator_session)

    token, _jti, _exp = create_access_token(
        user_id=UUID(user_id),
        email=email,
        role="admin",
        tenant_id=UUID(tenant_id),
        organization_id=None,
        authorized_tenants=[UUID(tenant_id)],
        secret_key=settings.secret_key,
    )

    mock_redis = AsyncMock(spec=aioredis.Redis)
    mock_redis.get.side_effect = OSError("Unexpected underlying socket I/O failure")

    # Direct call raises AuthenticationServiceUnavailableError (status 503)
    with pytest.raises(AuthenticationServiceUnavailableError) as exc_info:
        await authenticate_human_token(
            token=token,
            secret_key=settings.secret_key,
            redis_client=mock_redis,
        )
    assert exc_info.value.status_code == 503
    assert "unavailable" in str(exc_info.value).lower()

    # API route returns HTTP 503
    with patch(
        "proofrail.api.dependencies.get_redis_client",
        return_value=mock_redis,
    ):
        res = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": tenant_id},
        )
        assert res.status_code == 503
        err = res.json()
        assert err["status"] == 503
        assert err["code"] == "AUTHENTICATION_SERVICE_UNAVAILABLE"


# ---------------------------------------------------------------------------
# Test 8: Invalid signature, expired token, missing JTI remain HTTP 401
# ---------------------------------------------------------------------------


async def test_08_invalid_signature_expired_and_missing_jti_remain_401(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """8. Invalid signature, expired token, and missing/empty JTI remain strictly HTTP 401."""
    settings = get_settings()
    tenant_id, user_id, email, _ = await _create_test_human_user(migrator_session)

    # 8.1 Invalid signature
    token_bad_sig, _jti, _exp = create_access_token(
        user_id=UUID(user_id),
        email=email,
        role="admin",
        tenant_id=UUID(tenant_id),
        organization_id=None,
        authorized_tenants=[UUID(tenant_id)],
        secret_key="completely-wrong-forged-secret-key-12345",
    )
    res_sig = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token_bad_sig}", "X-Tenant-ID": tenant_id},
    )
    assert res_sig.status_code == 401
    assert res_sig.json()["code"] == "AUTHENTICATION_FAILED"

    # 8.2 Expired token
    token_exp, _jti, _exp = create_access_token(
        user_id=UUID(user_id),
        email=email,
        role="admin",
        tenant_id=UUID(tenant_id),
        organization_id=None,
        authorized_tenants=[UUID(tenant_id)],
        secret_key=settings.secret_key,
        expires_delta=timedelta(seconds=-60),
    )
    res_exp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token_exp}", "X-Tenant-ID": tenant_id},
    )
    assert res_exp.status_code == 401
    assert res_exp.json()["code"] == "AUTHENTICATION_FAILED"

    # 8.3 Missing JTI
    now = datetime.now(UTC)
    expiry = now + timedelta(hours=1)
    payload_no_jti = {
        "sub": user_id,
        "email": email,
        "role": "admin",
        "tenant_id": tenant_id,
        "auth_tenants": [tenant_id],
        "principal_type": "user",
        "iat": int(now.timestamp()),
        "exp": int(expiry.timestamp()),
    }
    token_no_jti = jwt.encode(payload_no_jti, settings.secret_key, algorithm="HS256")
    res_no_jti = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token_no_jti}", "X-Tenant-ID": tenant_id},
    )
    assert res_no_jti.status_code == 401
    assert res_no_jti.json()["code"] == "AUTHENTICATION_FAILED"

    # 8.4 Empty string JTI
    payload_empty_jti = {**payload_no_jti, "jti": ""}
    token_empty_jti = jwt.encode(payload_empty_jti, settings.secret_key, algorithm="HS256")
    res_empty_jti = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token_empty_jti}", "X-Tenant-ID": tenant_id},
    )
    assert res_empty_jti.status_code == 401
    assert res_empty_jti.json()["code"] == "AUTHENTICATION_FAILED"


# ---------------------------------------------------------------------------
# Test 9: Redis outage never activates development fallback
# ---------------------------------------------------------------------------


async def test_09_redis_outage_never_activates_development_fallback(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """9. A Redis outage produces HTTP 503 and never falls through to dev-fallback-user."""
    settings = get_settings()
    tenant_id, user_id, email, _ = await _create_test_human_user(migrator_session)

    token, _jti, _exp = create_access_token(
        user_id=UUID(user_id),
        email=email,
        role="admin",
        tenant_id=UUID(tenant_id),
        organization_id=None,
        authorized_tenants=[UUID(tenant_id)],
        secret_key=settings.secret_key,
    )

    mock_redis = AsyncMock(spec=aioredis.Redis)
    mock_redis.get.side_effect = aioredis.ConnectionError("Redis cluster unreachable")

    with patch(
        "proofrail.api.dependencies.get_redis_client",
        return_value=mock_redis,
    ):
        res = await client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}", "X-Tenant-ID": tenant_id},
        )
        assert res.status_code == 503
        err = res.json()
        assert err["status"] == 503
        assert err["code"] == "AUTHENTICATION_SERVICE_UNAVAILABLE"
        # Verify fallback principal was strictly prevented
        assert "dev-fallback-user" not in str(res.text)


# ---------------------------------------------------------------------------
# Test 10: Existing login and API-key flows continue working
# ---------------------------------------------------------------------------


async def test_10_existing_human_login_and_agent_api_key_flows_continue_working(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """10. Existing human login and agent API-key execution flows remain fully operational."""
    tenant_a_id, _user_id, email, password = await _create_test_human_user(migrator_session)

    # 1. Human user login endpoint
    login_res = await client.post(
        "/api/v1/auth/login",
        json={
            "email": email,
            "password": password,
            "tenant_id": tenant_a_id,
        },
    )
    assert login_res.status_code == 200
    login_data = login_res.json()
    assert "access_token" in login_data
    assert login_data["token_type"] == "bearer"

    # 2. Agent API key execution submission flow
    tenant_b_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_b_id)
    agent_key, agent_id = await create_test_worker_agent(tenant_b_id, env_id, name="JwtAgent")

    sub_res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"jwt-compat-{uuid4()}",
            "payload": {"ip": "10.2.0.1", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_b_id, "X-API-Key": agent_key},
    )
    assert sub_res.status_code == 201
    assert sub_res.json()["status"] == "PROPOSED"


# ---------------------------------------------------------------------------
# Test 11: None Redis client fails closed with HTTP 503
# ---------------------------------------------------------------------------


async def test_11_none_redis_client_fails_closed_with_503(
    migrator_session: AsyncSession,
) -> None:
    """11. authenticate_human_token called with None redis_client strictly fails closed with 503."""
    settings = get_settings()
    tenant_id, user_id, email, _ = await _create_test_human_user(migrator_session)

    token, _jti, _exp = create_access_token(
        user_id=UUID(user_id),
        email=email,
        role="admin",
        tenant_id=UUID(tenant_id),
        organization_id=None,
        authorized_tenants=[UUID(tenant_id)],
        secret_key=settings.secret_key,
    )

    with pytest.raises(AuthenticationServiceUnavailableError) as exc_info:
        await authenticate_human_token(
            token=token,
            secret_key=settings.secret_key,
            redis_client=None,  # type: ignore[arg-type]
        )
    assert exc_info.value.status_code == 503
    assert "unavailable" in str(exc_info.value).lower()
