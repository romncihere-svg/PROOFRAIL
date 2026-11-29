"""Integration tests for authoritative authorization reference verification and evidence trust boundary.

Tests:
1. Direct INSERT into authorization_evidence is rejected for proofrail_app.
2. Direct UPDATE on authorization_evidence is rejected for proofrail_app.
3. Direct DELETE on authorization_evidence is rejected for proofrail_app.
4. A legitimate M1 authorization assertion creates exactly one valid evidence record.
5. A consumed nonce from another action cannot authorize target action.
6. A consumed nonce from another tenant cannot authorize target action.
7. A mismatched caller cannot be recorded as authorizer.
8. A mismatched operation digest cannot be recorded.
9. A replayed assertion cannot create another evidence record.
10. Expired nonce cleanup cannot delete authorization evidence (ON DELETE RESTRICT).
11. Action authorization and evidence creation roll back together if either operation fails.
12. The dispatch gate rejects any action without valid trusted evidence.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from proofrail.identity.crypto import (
    compute_operation_digest,
    generate_admin_auth_token,
)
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
    """Provide AsyncSession connected to PostgreSQL as runtime role (proofrail_app)."""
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
    """Provide AsyncSession connected to PostgreSQL as migration role (proofrail_migrator)."""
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
        "idempotency_key": f"auth-ref-test-{uuid4()}",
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


async def test_01_direct_insert_into_authorization_evidence_rejected(
    app_role_session: AsyncSession,
) -> None:
    """Direct INSERT into execution.authorization_evidence by proofrail_app must fail with permission denied."""
    tenant_id = uuid4()
    action_id = uuid4()
    caller_id = uuid4()

    with pytest.raises(Exception) as exc_info:
        await app_role_session.execute(
            text(
                """
                INSERT INTO execution.authorization_evidence
                    (reference, tenant_id, action_id, nonce, key_id, caller_id,
                     operation_digest, authorized_at)
                VALUES
                    ('ref1', :tid, :aid, 'nonce1', 'kid1', :cid,
                     'digest1', NOW())
                """
            ),
            {"tid": tenant_id, "aid": action_id, "cid": caller_id},
        )
        await app_role_session.commit()

    err = str(exc_info.value).lower()
    assert "permission denied" in err or "insufficientprivilege" in err


async def test_02_direct_update_of_authorization_evidence_rejected(
    app_role_session: AsyncSession,
) -> None:
    """Direct UPDATE on execution.authorization_evidence by proofrail_app must fail with permission denied."""
    with pytest.raises(Exception) as exc_info:
        await app_role_session.execute(
            text("UPDATE execution.authorization_evidence SET caller_id = gen_random_uuid()")
        )
        await app_role_session.commit()

    err = str(exc_info.value).lower()
    assert "permission denied" in err or "insufficientprivilege" in err


async def test_03_direct_delete_of_authorization_evidence_rejected(
    app_role_session: AsyncSession,
) -> None:
    """Direct DELETE on execution.authorization_evidence by proofrail_app must fail with permission denied."""
    with pytest.raises(Exception) as exc_info:
        await app_role_session.execute(
            text("DELETE FROM execution.authorization_evidence WHERE 1=1")
        )
        await app_role_session.commit()

    err = str(exc_info.value).lower()
    assert "permission denied" in err or "insufficientprivilege" in err


async def test_04_legitimate_m1_assertion_creates_exactly_one_valid_evidence_record(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """A valid M1 HMAC token records authorization evidence and updates the action."""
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

    auth_token = generate_admin_auth_token(
        caller_principal=_Caller(),
        action="authorize_action",
        operation_params=operation_params,
        target_tenant_id=UUID(tenant_id),
        valid_seconds=60,
    )

    auth_res = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": auth_token},
        headers={
            "Authorization": f"Bearer {admin_jwt}",
            "X-Tenant-ID": tenant_id,
        },
    )
    assert auth_res.status_code == 200
    data = auth_res.json()
    assert data["status"] == "AUTHORIZED"
    auth_ref = data["authorization_ref"]
    assert auth_ref is not None and ":" in auth_ref

    # Set tenant context for migrator_session to satisfy RLS
    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )

    # Verify exactly one evidence record exists in execution.authorization_evidence
    rows = (
        await migrator_session.execute(
            text(
                """
                SELECT reference, action_id, tenant_id, caller_id,
                       operation_digest, nonce, key_id
                FROM execution.authorization_evidence
                WHERE action_id = :aid
                """
            ),
            {"aid": UUID(action_id)},
        )
    ).fetchall()

    assert len(rows) == 1
    evidence = rows[0]
    assert evidence.reference == auth_ref
    assert evidence.action_id == UUID(action_id)
    assert evidence.tenant_id == UUID(tenant_id)
    assert evidence.caller_id == UUID(admin_user_id)
    expected_digest = compute_operation_digest("authorize_action", operation_params)
    assert evidence.operation_digest == expected_digest


async def test_05_consumed_nonce_from_another_action_cannot_authorize_target_action(
    client: AsyncClient,
) -> None:
    """A token whose nonce was recorded for action A cannot authorize action B."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, admin_user_id = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_a_id, fp_a = await _submit_proposed_action(
        client, tenant_id, env_id, agent_id, api_key=worker_key
    )
    action_b_id, fp_b = await _submit_proposed_action(
        client, tenant_id, env_id, agent_id, api_key=worker_key
    )

    class _Caller:
        id = UUID(admin_user_id)
        role = "admin"
        primary_tenant_id = UUID(tenant_id)
        organization_id = None

    params_a = {
        "action_id": UUID(action_a_id),
        "action_type": "security.firewall_rule_update",
        "request_fingerprint": fp_a,
        "target_system": "aws_waf",
        "tenant_id": UUID(tenant_id),
    }

    token_a = generate_admin_auth_token(
        caller_principal=_Caller(),
        action="authorize_action",
        operation_params=params_a,
        target_tenant_id=UUID(tenant_id),
        valid_seconds=60,
    )

    # Authorize Action A successfully
    res_a = await client.post(
        f"/api/v1/executions/{action_a_id}/authorize",
        json={"auth_token": token_a},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert res_a.status_code == 200

    # Attempting to authorize Action B with the same token must fail
    res_b = await client.post(
        f"/api/v1/executions/{action_b_id}/authorize",
        json={"auth_token": token_a},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert res_b.status_code in (400, 401, 403, 409)

    # Confirm action B remains PROPOSED
    get_res = await client.get(
        f"/api/v1/executions/{action_b_id}",
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert get_res.json()["status"] == "PROPOSED"


async def test_06_consumed_nonce_from_another_tenant_cannot_authorize_target_action(
    client: AsyncClient,
) -> None:
    """An authorization assertion issued for tenant A cannot authorize an action in tenant B."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)

    admin_jwt_a, admin_user_a = await create_test_admin_user(tenant_a)
    admin_jwt_b, _ = await create_test_admin_user(tenant_b)
    worker_key_b, _ = await create_test_worker_agent(tenant_b, env_b)

    action_b_id, fp_b = await _submit_proposed_action(
        client, tenant_b, env_b, agent_b, api_key=worker_key_b
    )

    class _CallerA:
        id = UUID(admin_user_a)
        role = "admin"
        primary_tenant_id = UUID(tenant_a)
        organization_id = None

    params_b = {
        "action_id": UUID(action_b_id),
        "action_type": "security.firewall_rule_update",
        "request_fingerprint": fp_b,
        "target_system": "aws_waf",
        "tenant_id": UUID(tenant_b),
    }

    # Generate token targeting tenant_a instead of tenant_b
    cross_tenant_token = generate_admin_auth_token(
        caller_principal=_CallerA(),
        action="authorize_action",
        operation_params=params_b,
        target_tenant_id=UUID(tenant_a),
        valid_seconds=60,
    )

    res = await client.post(
        f"/api/v1/executions/{action_b_id}/authorize",
        json={"auth_token": cross_tenant_token},
        headers={"Authorization": f"Bearer {admin_jwt_b}", "X-Tenant-ID": tenant_b},
    )
    assert res.status_code in (400, 401, 403)


async def test_07_mismatched_caller_cannot_be_recorded_as_authorizer(
    client: AsyncClient,
) -> None:
    """The authorizer subject recorded in evidence must strictly match the authenticated token subject."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, _ = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id, fingerprint = await _submit_proposed_action(
        client, tenant_id, env_id, agent_id, api_key=worker_key
    )

    # Use a non-existent / unauthorized caller ID
    fake_caller_id = uuid4()

    class _FakeCaller:
        id = fake_caller_id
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
        caller_principal=_FakeCaller(),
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
    # The database checks that caller exists and is an active admin in tenant
    assert res.status_code in (400, 401, 403)


async def test_08_mismatched_operation_digest_cannot_be_recorded(
    client: AsyncClient,
) -> None:
    """An authorization token with a mismatched operation digest cannot authorize an action."""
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

    # Tampered operation params (wrong action_type)
    tampered_params = {
        "action_id": UUID(action_id),
        "action_type": "tampered.action.type",
        "request_fingerprint": fingerprint,
        "target_system": "aws_waf",
        "tenant_id": UUID(tenant_id),
    }

    bad_token = generate_admin_auth_token(
        caller_principal=_Caller(),
        action="authorize_action",
        operation_params=tampered_params,
        target_tenant_id=UUID(tenant_id),
        valid_seconds=60,
    )

    res = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": bad_token},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert res.status_code in (400, 401, 403)


async def test_09_replayed_assertion_cannot_create_another_evidence_record(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """A replayed assertion token fails on nonce uniqueness and creates no second evidence record."""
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

    # First authorization attempt succeeds
    res1 = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": token},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert res1.status_code == 200

    # Second attempt (replay of same token) must be rejected
    res2 = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": token},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert res2.status_code in (400, 401, 403, 409)

    # Set tenant context for migrator_session to satisfy RLS
    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )

    # Verify exactly one evidence record exists
    count = (
        await migrator_session.execute(
            text("SELECT count(*) FROM execution.authorization_evidence WHERE action_id = :aid"),
            {"aid": UUID(action_id)},
        )
    ).scalar_one()
    assert count == 1


async def test_10_expired_nonce_cleanup_cannot_delete_authorization_evidence(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """Purge procedure and direct deletes must respect ON DELETE RESTRICT on authorization_evidence."""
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
    auth_ref = res.json()["authorization_ref"]
    nonce = auth_ref.split(":", 1)[1]

    # 1. Direct DELETE on consumed nonce referenced by authorization evidence must be RESTRICTED
    with pytest.raises(Exception) as exc_info:
        await migrator_session.execute(
            text("DELETE FROM identity.consumed_assertion_nonces WHERE nonce = :nonce"),
            {"nonce": nonce},
        )
        await migrator_session.commit()

    err = str(exc_info.value).lower()
    assert "foreign key constraint" in err or "violates" in err or "fk_auth_evidence" in err

    # Roll back aborted transaction
    await migrator_session.rollback()

    # 2. Run purge procedure; it must preserve nonces referenced by authorization evidence
    await migrator_session.execute(
        text("SELECT execution.purge_expired_consumed_nonces(INTERVAL '1 hour')")
    )
    await migrator_session.commit()

    # Set tenant context for migrator_session to satisfy RLS
    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )

    # Evidence row must still exist
    evidence_count = (
        await migrator_session.execute(
            text("SELECT count(*) FROM execution.authorization_evidence WHERE nonce = :nonce"),
            {"nonce": nonce},
        )
    ).scalar_one()
    assert evidence_count == 1

    # Nonce row must still exist
    nonce_count = (
        await migrator_session.execute(
            text("SELECT count(*) FROM identity.consumed_assertion_nonces WHERE nonce = :nonce"),
            {"nonce": nonce},
        )
    ).scalar_one()
    assert nonce_count == 1


async def test_11_action_authorization_and_evidence_creation_rollback_together(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """If evidence creation fails or transaction rolls back, action status must not be AUTHORIZED."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, _ = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id, _ = await _submit_proposed_action(
        client, tenant_id, env_id, agent_id, api_key=worker_key
    )

    # Attempt authorization with malformed token (length >= 32 to pass pydantic check)
    malformed_token = "invalid.token.structure.that.passes.length.check.12345"
    res = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": malformed_token},
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert res.status_code in (400, 401, 403, 422)

    # Action must remain in PROPOSED status with NULL authorization_ref
    get_res = await client.get(
        f"/api/v1/executions/{action_id}",
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert get_res.status_code == 200
    assert get_res.json()["status"] == "PROPOSED"
    assert get_res.json()["authorization_ref"] is None

    # Set tenant context for migrator_session to satisfy RLS
    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )

    # No evidence record must exist
    count = (
        await migrator_session.execute(
            text("SELECT count(*) FROM execution.authorization_evidence WHERE action_id = :aid"),
            {"aid": UUID(action_id)},
        )
    ).scalar_one()
    assert count == 0


async def test_12_dispatch_gate_rejects_any_action_without_valid_trusted_evidence(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """Dispatch gate rejects any action lacking valid trusted evidence, and database trigger blocks forged refs."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, _ = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id, _ = await _submit_proposed_action(
        client, tenant_id, env_id, agent_id, api_key=worker_key
    )

    # 1. Gate evaluation via API returns eligible=False because action is not AUTHORIZED
    res_gate = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/gate",
        params={"fencing_token": 1},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res_gate.status_code == 200
    gate_data = res_gate.json()
    assert gate_data["eligible"] is False
    assert (
        "ineligible" in gate_data["reason"].lower()
        or "proposed" in gate_data["reason"].lower()
        or "authorization" in gate_data["reason"].lower()
    )

    # 2. Direct database test: verify trigger blocks forged authorization_ref assignment
    fake_ref = f"kid1:{uuid4().hex}"
    with pytest.raises(Exception) as exc_info:
        await migrator_session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        await migrator_session.execute(
            text(
                """
                UPDATE execution.actions
                SET status = 'AUTHORIZED', authorization_ref = :fake_ref
                WHERE id = :aid
                """
            ),
            {"fake_ref": fake_ref, "aid": UUID(action_id)},
        )
        await migrator_session.commit()

    err = str(exc_info.value).lower()
    assert (
        "does not match valid authorization evidence" in err
        or "no corresponding row in execution.authorization_evidence" in err
    )
