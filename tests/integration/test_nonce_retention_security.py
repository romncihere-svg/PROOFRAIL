"""Real PostgreSQL integration tests for nonce retention security and purge authority boundary.

Validates Migration 0013:
1. Calling the purge function is denied for proofrail_app (runtime role).
2. PUBLIC cannot execute the purge function (no public grants).
3. The maintenance role (proofrail_migrator) can execute the purge function.
4. Negative intervals are strictly rejected.
5. Zero and excessively large intervals follow documented policy (< 1 hour or > 365 days rejected).
6. Unexpired consumed nonces cannot be deleted regardless of caller parameters.
7. Expired nonces referenced by authorization evidence remain strictly preserved.
8. Eligible expired, unreferenced nonces can be safely purged.
9. A previously consumed valid assertion cannot become replayable through cleanup.
10. Concurrent cleanup and authorization do not create a replay window.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from proofrail.identity.crypto import generate_admin_auth_token
from tests.integration.execution_helpers import (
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


def _get_test_engine():
    settings = get_settings()
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")
    return create_async_engine(url, echo=False)


@pytest_asyncio.fixture
async def app_role_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide AsyncSession connected to PostgreSQL as runtime application role (proofrail_app)."""
    settings = get_settings()
    url = settings.async_database_url
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")
    engine = create_async_engine(url, echo=False)
    session_maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with session_maker() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def migrator_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide AsyncSession connected to PostgreSQL as maintenance/migrator role (proofrail_migrator)."""
    engine = _get_test_engine()
    session_maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with session_maker() as session:
        yield session
    await engine.dispose()


async def _submit_proposed_action(
    client: AsyncClient,
    tenant_id: str,
    env_id: str,
    _agent_id: str | None,
    api_key: str,
) -> tuple[str, str]:
    body: dict[str, object] = {
        "action_type": "security.firewall_rule_update",
        "target_system": "aws_waf",
        "environment_id": env_id,
        "idempotency_key": f"nonce-sec-test-{uuid4()}",
        "payload": {"ip": "10.0.0.1", "action": "block"},
        "expected_outcome": {"rule_added": True},
    }
    # When api_key is supplied, initiating agent identity is derived from authenticated principal
    res = await client.post(
        "/api/v1/executions",
        json=body,
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": api_key},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["status"] == "PROPOSED"
    return str(data["id"]), str(data["request_fingerprint"])


async def test_01_purge_function_denied_for_application_role(
    app_role_session: AsyncSession,
) -> None:
    """Calling execution.purge_expired_consumed_nonces() as proofrail_app must fail with permission denied."""
    with pytest.raises(Exception) as exc_info:
        await app_role_session.execute(text("SELECT execution.purge_expired_consumed_nonces()"))
        await app_role_session.commit()

    err = str(exc_info.value).lower()
    assert "permission denied" in err or "insufficientprivilege" in err


async def test_02_purge_function_denied_for_public(
    migrator_session: AsyncSession,
) -> None:
    """PUBLIC cannot execute the purge function; proacl has no public grants."""
    res = await migrator_session.execute(
        text(
            """
            SELECT routine_name, grantee, privilege_type
            FROM information_schema.routine_privileges
            WHERE routine_schema = 'execution'
              AND routine_name = 'purge_expired_consumed_nonces';
            """
        )
    )
    grants = res.fetchall()
    grantees = {g.grantee for g in grants}

    assert "PUBLIC" not in grantees
    assert "proofrail_app" not in grantees
    assert "proofrail_auth" not in grantees
    assert "proofrail_migrator" in grantees


async def test_03_maintenance_role_can_execute_purge_function(
    migrator_session: AsyncSession,
) -> None:
    """The maintenance role (proofrail_migrator) can execute the purge function successfully."""
    res = await migrator_session.execute(
        text("SELECT execution.purge_expired_consumed_nonces(INTERVAL '7 days')")
    )
    await migrator_session.commit()
    deleted_count = res.scalar()
    assert isinstance(deleted_count, int)
    assert deleted_count >= 0


async def test_04_negative_intervals_rejected(
    migrator_session: AsyncSession,
) -> None:
    """Negative intervals are strictly rejected with check_violation."""
    with pytest.raises(Exception) as exc_info:
        await migrator_session.execute(
            text("SELECT execution.purge_expired_consumed_nonces(INTERVAL '-1 hour')")
        )
        await migrator_session.commit()

    err = str(exc_info.value).lower()
    assert "non-negative" in err or "check_violation" in err or "checkviolation" in err


async def test_05_zero_and_excessively_large_intervals_follow_policy(
    migrator_session: AsyncSession,
) -> None:
    """Zero intervals and intervals outside [1 hour, 365 days] are strictly rejected."""
    # 1. Zero interval violates minimum safety buffer policy
    with pytest.raises(Exception) as exc_zero:
        await migrator_session.execute(
            text("SELECT execution.purge_expired_consumed_nonces(INTERVAL '0 seconds')")
        )
        await migrator_session.commit()
    await migrator_session.rollback()
    assert "zero interval violates minimum safety buffer" in str(exc_zero.value).lower()

    # 2. Sub-hour interval (< 1 hour) violates minimum safety buffer
    with pytest.raises(Exception) as exc_sub:
        await migrator_session.execute(
            text("SELECT execution.purge_expired_consumed_nonces(INTERVAL '30 minutes')")
        )
        await migrator_session.commit()
    await migrator_session.rollback()
    assert "violates minimum safety buffer of 1 hour" in str(exc_sub.value).lower()

    # 3. Excessively large interval (> 365 days) exceeds maximum allowable limit
    with pytest.raises(Exception) as exc_large:
        await migrator_session.execute(
            text("SELECT execution.purge_expired_consumed_nonces(INTERVAL '400 days')")
        )
        await migrator_session.commit()
    await migrator_session.rollback()
    assert "exceeds maximum allowable limit of 365 days" in str(exc_large.value).lower()


async def test_06_unexpired_consumed_nonces_cannot_be_deleted(
    migrator_session: AsyncSession,
) -> None:
    """Unexpired consumed nonces (expires_at in the future) cannot be deleted under any circumstances."""
    nonce = f"test-unexpired-{uuid4().hex}"
    caller_id = uuid4()

    # Insert an unexpired consumed nonce whose expiration is in the future
    await migrator_session.execute(
        text(
            """
            INSERT INTO identity.consumed_assertion_nonces (nonce, action, caller_id, expires_at)
            VALUES (:nonce, 'authorize_action', :caller_id, clock_timestamp() + INTERVAL '2 hours')
            """
        ),
        {"nonce": nonce, "caller_id": caller_id},
    )
    await migrator_session.commit()

    # Invoke cleanup with minimum allowable retention window (1 hour)
    await migrator_session.execute(
        text("SELECT execution.purge_expired_consumed_nonces(INTERVAL '1 hour')")
    )
    await migrator_session.commit()

    # Verify unexpired nonce remains present
    row = (
        await migrator_session.execute(
            text("SELECT nonce FROM identity.consumed_assertion_nonces WHERE nonce = :nonce"),
            {"nonce": nonce},
        )
    ).scalar_one_or_none()
    assert row == nonce

    # Cleanup test nonce
    await migrator_session.execute(
        text("DELETE FROM identity.consumed_assertion_nonces WHERE nonce = :nonce"),
        {"nonce": nonce},
    )
    await migrator_session.commit()


async def test_07_expired_nonces_referenced_by_authorization_evidence_preserved(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """Expired nonces referenced by authorization evidence remain strictly preserved."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, admin_user_id = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id, fingerprint = await _submit_proposed_action(
        client, tenant_id, env_id, agent_id, api_key=worker_key
    )

    class _Caller:
        id = UUID(admin_user_id)
        role = "admin"
        primary_tenant_id = UUID(tenant_id)
        organization_id = None

    operation_params = {
        "action_id": UUID(action_id),
        "action_type": "security.firewall_rule_update",
        "request_fingerprint": fingerprint,
        "target_system": "aws_waf",
        "tenant_id": UUID(tenant_id),
    }

    token = generate_admin_auth_token(
        caller_principal=_Caller(),
        action="authorize_action",
        operation_params=operation_params,
        target_tenant_id=UUID(tenant_id),
        valid_seconds=60,
    )

    res = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": token},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 200
    nonce = res.json()["authorization_ref"].split(":", 1)[1]

    # Force the consumed nonce's expiration to the past (30 days ago)
    await migrator_session.execute(
        text(
            """
            UPDATE identity.consumed_assertion_nonces
            SET expires_at = clock_timestamp() - INTERVAL '30 days'
            WHERE nonce = :nonce
            """
        ),
        {"nonce": nonce},
    )
    await migrator_session.commit()

    # Invoke cleanup with 7-day retention buffer
    await migrator_session.execute(
        text("SELECT execution.purge_expired_consumed_nonces(INTERVAL '7 days')")
    )
    await migrator_session.commit()

    # Verify nonce remains preserved because it is referenced by authorization evidence
    nonce_row = (
        await migrator_session.execute(
            text("SELECT nonce FROM identity.consumed_assertion_nonces WHERE nonce = :nonce"),
            {"nonce": nonce},
        )
    ).scalar_one_or_none()
    assert nonce_row == nonce

    # Set tenant context to satisfy RLS and verify evidence record still exists
    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )
    ev_count = (
        await migrator_session.execute(
            text("SELECT count(*) FROM execution.authorization_evidence WHERE nonce = :nonce"),
            {"nonce": nonce},
        )
    ).scalar_one()
    assert ev_count == 1


async def test_08_eligible_expired_unreferenced_nonces_can_be_purged(
    migrator_session: AsyncSession,
) -> None:
    """Eligible unreferenced nonces that have exceeded their expiration + retention window are deleted."""
    nonce = f"test-eligible-purge-{uuid4().hex}"
    caller_id = uuid4()

    # Insert an unreferenced nonce expired 30 days ago
    await migrator_session.execute(
        text(
            """
            INSERT INTO identity.consumed_assertion_nonces (nonce, action, caller_id, expires_at)
            VALUES (:nonce, 'authorize_action', :caller_id, clock_timestamp() - INTERVAL '30 days')
            """
        ),
        {"nonce": nonce, "caller_id": caller_id},
    )
    await migrator_session.commit()

    # Run purge with 7 days retention
    res = await migrator_session.execute(
        text("SELECT execution.purge_expired_consumed_nonces(INTERVAL '7 days')")
    )
    await migrator_session.commit()
    deleted = res.scalar()
    assert deleted is not None and deleted >= 1

    # Verify the unreferenced expired nonce was purged
    row = (
        await migrator_session.execute(
            text("SELECT nonce FROM identity.consumed_assertion_nonces WHERE nonce = :nonce"),
            {"nonce": nonce},
        )
    ).scalar_one_or_none()
    assert row is None


async def test_09_previously_consumed_valid_assertion_cannot_become_replayable(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """A consumed assertion remains replay-protected even if purge is repeatedly executed."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, admin_user_id = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action1_id, fp1 = await _submit_proposed_action(
        client, tenant_id, env_id, agent_id, api_key=worker_key
    )
    action2_id, fp2 = await _submit_proposed_action(
        client, tenant_id, env_id, agent_id, api_key=worker_key
    )

    class _Caller:
        id = UUID(admin_user_id)
        role = "admin"
        primary_tenant_id = UUID(tenant_id)
        organization_id = None

    params1 = {
        "action_id": UUID(action1_id),
        "action_type": "security.firewall_rule_update",
        "request_fingerprint": fp1,
        "target_system": "aws_waf",
        "tenant_id": UUID(tenant_id),
    }

    token1 = generate_admin_auth_token(
        caller_principal=_Caller(),
        action="authorize_action",
        operation_params=params1,
        target_tenant_id=UUID(tenant_id),
        valid_seconds=60,
    )

    # 1. Authorize action 1
    res1 = await client.post(
        f"/api/v1/executions/{action1_id}/authorize",
        json={"auth_token": token1},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 200

    # 2. Invoke purge
    await migrator_session.execute(
        text("SELECT execution.purge_expired_consumed_nonces(INTERVAL '1 hour')")
    )
    await migrator_session.commit()

    # 3. Attempt to replay token1 on action 2
    res_replay = await client.post(
        f"/api/v1/executions/{action2_id}/authorize",
        json={"auth_token": token1},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert res_replay.status_code in (400, 401, 403, 409)

    # Action 2 remains PROPOSED
    get_res = await client.get(
        f"/api/v1/executions/{action2_id}",
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert get_res.json()["status"] == "PROPOSED"


async def test_10_concurrent_cleanup_and_authorization_no_replay_window(
    client: AsyncClient,
) -> None:
    """Concurrent purge invocations and action authorizations do not create a replay window."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, admin_user_id = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    class _Caller:
        id = UUID(admin_user_id)
        role = "admin"
        primary_tenant_id = UUID(tenant_id)
        organization_id = None

    # Prepare 5 actions and 5 unique tokens
    tokens: list[str] = []
    action_ids: list[str] = []
    for _ in range(5):
        aid, fp = await _submit_proposed_action(
            client, tenant_id, env_id, agent_id, api_key=worker_key
        )
        action_ids.append(aid)
        op_params = {
            "action_id": UUID(aid),
            "action_type": "security.firewall_rule_update",
            "request_fingerprint": fp,
            "target_system": "aws_waf",
            "tenant_id": UUID(tenant_id),
        }
        token = generate_admin_auth_token(
            caller_principal=_Caller(),
            action="authorize_action",
            operation_params=op_params,
            target_tenant_id=UUID(tenant_id),
            valid_seconds=60,
        )
        tokens.append(token)

    async def _authorize(aid: str, tok: str):
        return await client.post(
            f"/api/v1/executions/{aid}/authorize",
            json={"auth_token": tok},
            headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
        )

    async def _purge():
        engine = _get_test_engine()
        session_factory = async_sessionmaker(engine, expire_on_commit=False)
        async with session_factory() as s:
            await s.execute(
                text("SELECT execution.purge_expired_consumed_nonces(INTERVAL '1 hour')")
            )
            await s.commit()
        await engine.dispose()

    # Run authorizations concurrently alongside purges
    auth_tasks = [_authorize(action_ids[i], tokens[i]) for i in range(5)]
    purge_tasks = [_purge() for _ in range(3)]

    results = await asyncio.gather(*(auth_tasks + purge_tasks), return_exceptions=True)

    # First 5 results are the authorization responses
    for i in range(5):
        res = results[i]
        assert not isinstance(res, Exception), f"Authorization raised: {res}"
        assert res.status_code == 200, f"Authorization failed: {res.text}"

    # Next 3 results are purges
    for j in range(5, 8):
        purge_res = results[j]
        assert not isinstance(purge_res, Exception), f"Purge raised: {purge_res}"

    # Attempt replay of all 5 tokens on a 6th action
    target_aid, _ = await _submit_proposed_action(
        client, tenant_id, env_id, agent_id, api_key=worker_key
    )
    for tok in tokens:
        replay_res = await client.post(
            f"/api/v1/executions/{target_aid}/authorize",
            json={"auth_token": tok},
            headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
        )
        assert replay_res.status_code in (400, 401, 403, 409)
