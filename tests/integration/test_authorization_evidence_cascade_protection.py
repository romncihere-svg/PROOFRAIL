"""PostgreSQL integration tests for P0: Protect authorization evidence from cascading deletion.

Validates:
1. Deleting an action referenced by authorization evidence is rejected (foreign key RESTRICT).
2. Deleting a consumed nonce referenced by authorization evidence is rejected (foreign key RESTRICT).
3. The application role (proofrail_app) cannot DELETE authorization evidence (permission denied).
4. The application role (proofrail_app) cannot TRUNCATE authorization evidence (permission denied).
5. Existing authorization evidence remains readable under the correct tenant context (RLS tenant isolation).
6. Nonce-retention cleanup still safely purges eligible, unreferenced expired nonces while strictly preserving referenced nonces.
7. Migration upgrade (0014 -> 0015) preserves existing evidence records without modification or loss.
8. Migration downgrade fails closed and does not reintroduce cascading deletion or unsafe permissions.
9. The application role (proofrail_app) cannot directly INSERT authorization evidence (permission denied).
10. The application role (proofrail_app) cannot directly UPDATE authorization evidence (permission denied).
11. The trusted evidence-recording function execution.record_authorization_evidence(...) succeeds when called by proofrail_app.
"""

from __future__ import annotations

import hashlib
from collections.abc import AsyncGenerator
from pathlib import Path
from uuid import UUID, uuid4

import psycopg
import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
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


def _get_alembic_config() -> Config:
    root_dir = Path(__file__).resolve().parent.parent.parent
    ini_path = root_dir / "alembic.ini"
    cfg = Config(str(ini_path))
    cfg.set_main_option("script_location", str(root_dir / "migrations"))
    cfg.set_section_option("alembic:x", "test_db", "true")
    return cfg


def _get_migrator_engine():
    settings = get_settings()
    url = f"postgresql+asyncpg://{settings.migration_user}:{settings.migration_password}@{settings.database_host}:{settings.database_port}/proofrail_test"
    return create_async_engine(url, echo=False)


def _get_app_engine():
    settings = get_settings()
    url = f"postgresql+asyncpg://{settings.database_user}:{settings.database_password}@{settings.database_host}:{settings.database_port}/proofrail_test"
    return create_async_engine(url, echo=False)


@pytest_asyncio.fixture(autouse=True)
async def cleanup_engine() -> AsyncGenerator[None, None]:
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


@pytest_asyncio.fixture
async def migrator_session() -> AsyncGenerator[AsyncSession, None]:
    engine = _get_migrator_engine()
    session_maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with session_maker() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def app_role_session() -> AsyncGenerator[AsyncSession, None]:
    engine = _get_app_engine()
    session_maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with session_maker() as session:
        yield session
    await engine.dispose()


async def _create_authorized_action_with_evidence(
    client: AsyncClient,
) -> dict[str, str]:
    """Helper to create a tenant, user, agent, action, and authoritatively authorize it."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, admin_user_id = await create_test_admin_user(tenant_id)
    worker_key, worker_id = await create_test_worker_agent(tenant_id, env_id)

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": worker_id,
            "idempotency_key": f"p0-cascade-{uuid4()}",
            "payload": {"ip": "192.168.1.100", "rule": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res.status_code == 201
    action_data = res.json()
    action_id = str(action_data["id"])
    fingerprint = str(action_data["request_fingerprint"])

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
        headers={"Authorization": f"Bearer {admin_jwt}", "X-Tenant-ID": tenant_id},
    )
    assert auth_res.status_code == 200
    auth_data = auth_res.json()
    auth_ref = str(auth_data["authorization_ref"])
    key_id, nonce = auth_ref.split(":", 1)

    return {
        "tenant_id": tenant_id,
        "action_id": action_id,
        "admin_jwt": admin_jwt,
        "admin_user_id": admin_user_id,
        "auth_ref": auth_ref,
        "key_id": key_id,
        "nonce": nonce,
        "fingerprint": fingerprint,
    }


async def test_01_deleting_action_referenced_by_authorization_evidence_rejected(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """1. Deleting an action referenced by authorization evidence must be rejected (FK RESTRICT)."""
    ctx = await _create_authorized_action_with_evidence(client)
    action_id = ctx["action_id"]
    tenant_id = ctx["tenant_id"]

    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )

    # Attempt to delete the parent action
    with pytest.raises(Exception) as exc_info:
        await migrator_session.execute(
            text("DELETE FROM execution.actions WHERE id = :aid AND tenant_id = :tid;"),
            {"aid": UUID(action_id), "tid": UUID(tenant_id)},
        )
        await migrator_session.commit()
    await migrator_session.rollback()

    err = str(exc_info.value).lower()
    assert (
        "foreign key" in err
        or "violates foreign key constraint" in err
        or "foreignkeyviolation" in err
    )
    assert "fk_auth_evidence_tenant_action" in err

    # Re-apply tenant context after rollback for RLS
    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )

    # Confirm action still exists
    res_act = await migrator_session.execute(
        text("SELECT count(*) FROM execution.actions WHERE id = :aid;"),
        {"aid": UUID(action_id)},
    )
    assert res_act.scalar() == 1

    # Confirm evidence still exists
    res_ev = await migrator_session.execute(
        text("SELECT count(*) FROM execution.authorization_evidence WHERE reference = :ref;"),
        {"ref": ctx["auth_ref"]},
    )
    assert res_ev.scalar() == 1


async def test_02_deleting_consumed_nonce_referenced_by_authorization_evidence_rejected(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """2. Deleting a consumed nonce referenced by authorization evidence must be rejected (FK RESTRICT)."""
    ctx = await _create_authorized_action_with_evidence(client)
    nonce = ctx["nonce"]
    tenant_id = ctx["tenant_id"]

    await migrator_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )

    # Attempt to delete the consumed nonce
    with pytest.raises(Exception) as exc_info:
        await migrator_session.execute(
            text("DELETE FROM identity.consumed_assertion_nonces WHERE nonce = :nonce;"),
            {"nonce": nonce},
        )
        await migrator_session.commit()
    await migrator_session.rollback()

    err = str(exc_info.value).lower()
    assert (
        "foreign key" in err
        or "violates foreign key constraint" in err
        or "foreignkeyviolation" in err
    )
    assert "fk_auth_evidence_consumed_nonce" in err

    # Confirm consumed nonce still exists
    res_nonce = await migrator_session.execute(
        text("SELECT count(*) FROM identity.consumed_assertion_nonces WHERE nonce = :nonce;"),
        {"nonce": nonce},
    )
    assert res_nonce.scalar() == 1


async def test_03_app_role_cannot_delete_authorization_evidence(
    client: AsyncClient,
    app_role_session: AsyncSession,
) -> None:
    """3. The application role (proofrail_app) cannot DELETE authorization evidence."""
    ctx = await _create_authorized_action_with_evidence(client)
    auth_ref = ctx["auth_ref"]
    tenant_id = ctx["tenant_id"]

    await app_role_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )

    with pytest.raises(Exception) as exc_info:
        await app_role_session.execute(
            text("DELETE FROM execution.authorization_evidence WHERE reference = :ref;"),
            {"ref": auth_ref},
        )
        await app_role_session.commit()
    await app_role_session.rollback()

    err = str(exc_info.value).lower()
    assert "permission denied" in err or "insufficient_privilege" in err


async def test_04_app_role_cannot_truncate_authorization_evidence(
    app_role_session: AsyncSession,
) -> None:
    """4. The application role (proofrail_app) cannot TRUNCATE authorization evidence."""
    with pytest.raises(Exception) as exc_info:
        await app_role_session.execute(text("TRUNCATE TABLE execution.authorization_evidence;"))
        await app_role_session.commit()
    await app_role_session.rollback()

    err = str(exc_info.value).lower()
    assert "permission denied" in err or "insufficient_privilege" in err


async def test_05_authorization_evidence_readable_under_correct_tenant_context(
    client: AsyncClient,
    app_role_session: AsyncSession,
) -> None:
    """5. Existing authorization evidence remains readable under correct tenant context; masked for others."""
    ctx = await _create_authorized_action_with_evidence(client)
    auth_ref = ctx["auth_ref"]
    tenant_a = ctx["tenant_id"]
    tenant_b = str(uuid4())

    # 1. Under tenant_a context: evidence is visible
    await app_role_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_a},
    )
    res_a = await app_role_session.execute(
        text(
            "SELECT reference, action_id FROM execution.authorization_evidence WHERE reference = :ref;"
        ),
        {"ref": auth_ref},
    )
    rows_a = res_a.fetchall()
    assert len(rows_a) == 1
    assert rows_a[0].reference == auth_ref

    # 2. Under tenant_b context: RLS masks the row completely
    await app_role_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_b},
    )
    res_b = await app_role_session.execute(
        text(
            "SELECT reference, action_id FROM execution.authorization_evidence WHERE reference = :ref;"
        ),
        {"ref": auth_ref},
    )
    rows_b = res_b.fetchall()
    assert len(rows_b) == 0


async def test_06_nonce_retention_cleanup_works_for_unreferenced_preserves_referenced(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """6. Nonce-retention cleanup purges unreferenced expired nonces while strictly preserving referenced nonces."""
    ctx = await _create_authorized_action_with_evidence(client)
    referenced_nonce = ctx["nonce"]
    caller_id = UUID(ctx["admin_user_id"])

    # Make referenced nonce expired (> 7 days old)
    await migrator_session.execute(
        text(
            "UPDATE identity.consumed_assertion_nonces "
            "SET expires_at = clock_timestamp() - interval '10 days' "
            "WHERE nonce = :nonce;"
        ),
        {"nonce": referenced_nonce},
    )

    # Insert an unreferenced expired nonce (> 7 days old)
    unreferenced_nonce = f"unreferenced-expired-{uuid4().hex}"
    await migrator_session.execute(
        text(
            "INSERT INTO identity.consumed_assertion_nonces (nonce, action, caller_id, expires_at) "
            "VALUES (:nonce, 'authorize_action', :caller, clock_timestamp() - interval '10 days');"
        ),
        {"nonce": unreferenced_nonce, "caller": caller_id},
    )
    await migrator_session.commit()

    # Execute purge function as migrator with 7 day retention window
    purge_res = await migrator_session.execute(
        text("SELECT execution.purge_expired_consumed_nonces(interval '7 days');")
    )
    purged_count = purge_res.scalar()
    await migrator_session.commit()
    assert purged_count is not None and purged_count >= 1

    # Verify unreferenced nonce was purged
    res_unref = await migrator_session.execute(
        text("SELECT count(*) FROM identity.consumed_assertion_nonces WHERE nonce = :nonce;"),
        {"nonce": unreferenced_nonce},
    )
    assert res_unref.scalar() == 0

    # Verify referenced nonce was PRESERVED
    res_ref = await migrator_session.execute(
        text("SELECT count(*) FROM identity.consumed_assertion_nonces WHERE nonce = :nonce;"),
        {"nonce": referenced_nonce},
    )
    assert res_ref.scalar() == 1


async def test_07_migration_upgrade_preserves_existing_evidence_records() -> None:
    """7. Isolated PostgreSQL migration test: real migration chain from base through 0014 to 0015.

    Genuinely exercises:
    1. Create separate temporary PostgreSQL database.
    2. Run actual Alembic migration chain from base through 0014.
    3. Assert fk_auth_evidence_tenant_action has confdeltype = 'c' (CASCADE).
    4. Assert fk_auth_evidence_consumed_nonce has confdeltype = 'r' (RESTRICT).
    5. Create an action and valid authorization evidence under this actual 0014 schema.
    6. Save every evidence field.
    7. Run real Alembic upgrade to 0015.
    8. Assert both foreign keys now have confdeltype = 'r' (RESTRICT).
    9. Assert every saved evidence field is unchanged.
    10. Verify action deletion is rejected (RESTRICT).
    11. Verify referenced nonce deletion is rejected (RESTRICT).
    12. Verify runtime application role cannot DELETE or TRUNCATE evidence.
    13. Clean up temporary database safely.
    """
    settings = get_settings()
    iso_db_name = f"proofrail_iso_test_{uuid4().hex[:12]}"
    root_dir = Path(__file__).resolve().parent.parent.parent
    cfg = Config(str(root_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(root_dir / "migrations"))
    cfg.set_section_option("alembic:x", "db_name", iso_db_name)

    super_url = (
        f"postgresql://postgres:postgres@{settings.database_host}:{settings.database_port}/postgres"
    )
    migrator_url = f"postgresql://{settings.migration_user}:{settings.migration_password}@{settings.database_host}:{settings.database_port}/{iso_db_name}"
    app_url = f"postgresql://{settings.database_user}:{settings.database_password}@{settings.database_host}:{settings.database_port}/{iso_db_name}"

    # Step 1: Create separate temporary PostgreSQL database
    with psycopg.connect(super_url, autocommit=True) as super_conn:
        super_conn.execute(f"DROP DATABASE IF EXISTS {iso_db_name} WITH (FORCE);")
        super_conn.execute(f"CREATE DATABASE {iso_db_name} OWNER proofrail_migrator;")

    # Bootstrap schema structure and administrative procedures from init-db.sql
    init_sql = (root_dir / "docker" / "postgres" / "init-db.sql").read_text(encoding="utf-8")
    with psycopg.connect(
        f"postgresql://postgres:postgres@{settings.database_host}:{settings.database_port}/{iso_db_name}",
        autocommit=True,
    ) as init_conn:
        init_conn.execute(init_sql)

    try:
        # Step 2: Run actual Alembic migration chain from base through 0014
        command.upgrade(cfg, "0014_m2_fail_closed_downgrade")

        # Step 3 & 4: Inspect PostgreSQL pg_constraint before migration 0015
        with psycopg.connect(migrator_url, autocommit=True) as mconn:
            cur = mconn.cursor()
            cur.execute(
                """
                SELECT conname, confdeltype FROM pg_constraint
                WHERE conrelid = 'execution.authorization_evidence'::regclass
                  AND conname IN ('fk_auth_evidence_tenant_action', 'fk_auth_evidence_consumed_nonce');
                """
            )
            constraints_0014 = {
                row[0]: (chr(row[1]) if isinstance(row[1], int) else row[1])
                for row in cur.fetchall()
            }
            # Assert exact requirements: tenant_action is 'c' (CASCADE), consumed_nonce is 'r' (RESTRICT)
            assert constraints_0014["fk_auth_evidence_tenant_action"] == "c", (
                f"Pre-0015 tenant_action must be CASCADE ('c'), got {constraints_0014['fk_auth_evidence_tenant_action']}"
            )
            assert constraints_0014["fk_auth_evidence_consumed_nonce"] == "r", (
                f"Pre-0015 consumed_nonce must be RESTRICT ('r'), got {constraints_0014['fk_auth_evidence_consumed_nonce']}"
            )

            # Step 5: Create an action and valid authorization evidence under this actual 0014 schema
            tenant_id = uuid4()
            org_id = uuid4()
            env_id = uuid4()
            agent_id = uuid4()
            action_id = uuid4()
            user_id = uuid4()
            nonce = f"test-nonce-{uuid4().hex}"
            key_id = f"key-{uuid4().hex[:8]}"
            auth_ref = f"{key_id}:{nonce}"
            op_digest = hashlib.sha256(b"canonical-digest-test").hexdigest()

            cur.execute("SELECT set_config('app.current_tenant_id', %s, false);", (str(tenant_id),))
            cur.execute(
                "INSERT INTO identity.organizations (id, name, slug) VALUES (%s, 'TestOrg', %s);",
                (org_id, f"org-{org_id.hex[:6]}"),
            )
            cur.execute(
                "INSERT INTO identity.tenants (id, organization_id, name, slug) VALUES (%s, %s, 'TestTenant', %s);",
                (tenant_id, org_id, f"t-{tenant_id.hex[:6]}"),
            )
            cur.execute(
                "INSERT INTO identity.users (id, tenant_id, email, full_name, password_hash, role) VALUES (%s, %s, 'admin@example.com', 'Admin User', 'hash', 'admin');",
                (user_id, tenant_id),
            )
            cur.execute(
                "INSERT INTO identity.environments (id, tenant_id, name, slug) VALUES (%s, %s, 'TestEnv', %s);",
                (env_id, tenant_id, f"env-{env_id.hex[:6]}"),
            )
            cur.execute(
                "INSERT INTO identity.agents (id, tenant_id, environment_id, name, identity_urn) VALUES (%s, %s, %s, 'TestAgent', %s);",
                (agent_id, tenant_id, env_id, f"urn:agent:{agent_id}"),
            )

            cur.execute(
                """
                INSERT INTO execution.actions (
                    id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                    operation_id, correlation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                    wire_payload_digest, expected_outcome, authorization_ref
                ) VALUES (
                    %s, %s, %s, %s, %s, %s,
                    %s, %s, 'security.firewall_update', 'aws_waf', 'AUTHORIZED', 'phash', '{}',
                    'wdgt', '{}', %s
                );
                """,
                (
                    action_id,
                    tenant_id,
                    env_id,
                    agent_id,
                    f"key-{uuid4()}",
                    f"inv-{uuid4()}",
                    uuid4(),
                    f"corr-{uuid4()}",
                    auth_ref,
                ),
            )

            cur.execute(
                """
                INSERT INTO identity.consumed_assertion_nonces (
                    nonce, action, caller_id, expires_at
                ) VALUES (
                    %s, 'authorize_action', %s, clock_timestamp() + interval '1 hour'
                );
                """,
                (nonce, user_id),
            )

            cur.execute(
                """
                INSERT INTO execution.authorization_evidence (
                    reference, tenant_id, action_id, nonce, key_id, caller_id, operation_digest, authorized_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, clock_timestamp()
                );
                """,
                (auth_ref, tenant_id, action_id, nonce, key_id, user_id, op_digest),
            )

            # Step 6: Save every evidence field
            cur.execute(
                """
                SELECT reference, tenant_id, action_id, nonce, key_id, caller_id, operation_digest, authorized_at
                FROM execution.authorization_evidence WHERE reference = %s;
                """,
                (auth_ref,),
            )
            row_0014 = cur.fetchone()
            assert row_0014 is not None
            saved_evidence = {
                "reference": row_0014[0],
                "tenant_id": str(row_0014[1]),
                "action_id": str(row_0014[2]),
                "nonce": row_0014[3],
                "key_id": row_0014[4],
                "caller_id": str(row_0014[5]),
                "operation_digest": row_0014[6],
                "authorized_at": row_0014[7],
            }

        # Step 7: Run the real Alembic upgrade to 0015
        command.upgrade(cfg, "head")

        with psycopg.connect(migrator_url, autocommit=True) as mconn:
            cur = mconn.cursor()

            # Step 8: Assert both foreign keys now have confdeltype = 'r'
            cur.execute(
                """
                SELECT conname, confdeltype FROM pg_constraint
                WHERE conrelid = 'execution.authorization_evidence'::regclass
                  AND conname IN ('fk_auth_evidence_tenant_action', 'fk_auth_evidence_consumed_nonce');
                """
            )
            constraints_0015 = {
                row[0]: (chr(row[1]) if isinstance(row[1], int) else row[1])
                for row in cur.fetchall()
            }
            assert constraints_0015["fk_auth_evidence_tenant_action"] == "r", (
                f"Post-0015 tenant_action must be RESTRICT ('r'), got {constraints_0015['fk_auth_evidence_tenant_action']}"
            )
            assert constraints_0015["fk_auth_evidence_consumed_nonce"] == "r", (
                f"Post-0015 consumed_nonce must be RESTRICT ('r'), got {constraints_0015['fk_auth_evidence_consumed_nonce']}"
            )

            # Step 9: Assert every saved evidence field is unchanged
            cur.execute("SELECT set_config('app.current_tenant_id', %s, false);", (str(tenant_id),))
            cur.execute(
                """
                SELECT reference, tenant_id, action_id, nonce, key_id, caller_id, operation_digest, authorized_at
                FROM execution.authorization_evidence WHERE reference = %s;
                """,
                (auth_ref,),
            )
            row_0015 = cur.fetchone()
            assert row_0015 is not None
            post_evidence = {
                "reference": row_0015[0],
                "tenant_id": str(row_0015[1]),
                "action_id": str(row_0015[2]),
                "nonce": row_0015[3],
                "key_id": row_0015[4],
                "caller_id": str(row_0015[5]),
                "operation_digest": row_0015[6],
                "authorized_at": row_0015[7],
            }
            assert post_evidence == saved_evidence, (
                f"Evidence record modified during upgrade: {post_evidence} != {saved_evidence}"
            )

            # Step 10: Verify action deletion is rejected (FK RESTRICT)
            action_delete_rejected = False
            try:
                cur.execute("DELETE FROM execution.actions WHERE id = %s;", (action_id,))
            except Exception as e:
                action_delete_rejected = True
                err = str(e).lower()
                assert (
                    "fk_auth_evidence_tenant_action" in err
                    or "violates foreign key constraint" in err
                )
            assert action_delete_rejected, (
                "Action deletion must be rejected by fk_auth_evidence_tenant_action"
            )

            # Step 11: Verify referenced nonce deletion is rejected (FK RESTRICT)
            nonce_delete_rejected = False
            try:
                cur.execute(
                    "DELETE FROM identity.consumed_assertion_nonces WHERE nonce = %s;", (nonce,)
                )
            except Exception as e:
                nonce_delete_rejected = True
                err = str(e).lower()
                assert (
                    "fk_auth_evidence_consumed_nonce" in err
                    or "violates foreign key constraint" in err
                )
            assert nonce_delete_rejected, (
                "Nonce deletion must be rejected by fk_auth_evidence_consumed_nonce"
            )

        # Step 12: Verify the runtime application role cannot DELETE or TRUNCATE evidence
        with psycopg.connect(app_url, autocommit=True) as app_conn:
            app_cur = app_conn.cursor()
            app_cur.execute(
                "SELECT set_config('app.current_tenant_id', %s, false);", (str(tenant_id),)
            )

            app_delete_denied = False
            try:
                app_cur.execute(
                    "DELETE FROM execution.authorization_evidence WHERE reference = %s;",
                    (auth_ref,),
                )
            except Exception as e:
                app_delete_denied = True
                assert (
                    "permission denied" in str(e).lower()
                    or "insufficient_privilege" in str(e).lower()
                )
            assert app_delete_denied, (
                "proofrail_app DELETE on authorization_evidence must be denied"
            )

            app_truncate_denied = False
            try:
                app_cur.execute("TRUNCATE TABLE execution.authorization_evidence;")
            except Exception as e:
                app_truncate_denied = True
                assert (
                    "permission denied" in str(e).lower()
                    or "insufficient_privilege" in str(e).lower()
                )
            assert app_truncate_denied, (
                "proofrail_app TRUNCATE on authorization_evidence must be denied"
            )

    finally:
        # Step 13: Clean up temporary database safely
        with psycopg.connect(super_url, autocommit=True) as super_conn:
            super_conn.execute(f"DROP DATABASE IF EXISTS {iso_db_name} WITH (FORCE);")


async def test_08_downgrade_does_not_reintroduce_unsafe_deletion_behavior(
    client: AsyncClient,
    migrator_session: AsyncSession,
) -> None:
    """8. Downgrade fails closed and does NOT reintroduce CASCADE or unsafe table permissions."""
    ctx = await _create_authorized_action_with_evidence(client)
    action_id = ctx["action_id"]
    tenant_id = ctx["tenant_id"]

    cfg = _get_alembic_config()

    try:
        # Step down to 0014
        command.downgrade(cfg, "0014_m2_fail_closed_downgrade")

        # Inspect constraint rules: must NOT be 'c' (CASCADE) and MUST be exactly 'r' (RESTRICT)
        for conname in ("fk_auth_evidence_tenant_action", "fk_auth_evidence_consumed_nonce"):
            res = await migrator_session.execute(
                text(
                    "SELECT confdeltype FROM pg_constraint "
                    "WHERE conrelid = 'execution.authorization_evidence'::regclass "
                    "  AND conname = :con;"
                ),
                {"con": conname},
            )
            del_type = res.scalar()
            if isinstance(del_type, bytes):
                del_type = del_type.decode("ascii")
            assert del_type == "r", f"{conname} must remain RESTRICT ('r'), got {del_type}"

        # Inspect table privileges for proofrail_app: DELETE and TRUNCATE must remain False
        for priv in ("DELETE", "TRUNCATE"):
            res_priv = await migrator_session.execute(
                text(
                    "SELECT has_table_privilege('proofrail_app', 'execution.authorization_evidence', :priv);"
                ),
                {"priv": priv},
            )
            assert res_priv.scalar() is False, f"proofrail_app must not have {priv} after downgrade"

        # Attempt deleting the parent action during downgraded state: must still be rejected
        await migrator_session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, false)"),
            {"tid": tenant_id},
        )
        with pytest.raises(Exception) as exc_info:
            await migrator_session.execute(
                text("DELETE FROM execution.actions WHERE id = :aid AND tenant_id = :tid;"),
                {"aid": UUID(action_id), "tid": UUID(tenant_id)},
            )
            await migrator_session.commit()
        await migrator_session.rollback()

        err = str(exc_info.value).lower()
        assert (
            "foreign key" in err
            or "violates foreign key constraint" in err
            or "foreignkeyviolation" in err
        )
    finally:
        # Re-upgrade to head
        command.upgrade(cfg, "head")


async def test_09_app_role_cannot_insert_authorization_evidence(
    app_role_session: AsyncSession,
) -> None:
    """9. The application role (proofrail_app) cannot directly INSERT authorization evidence (permission denied)."""
    tid = uuid4()
    aid = uuid4()
    await app_role_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": str(tid)},
    )
    with pytest.raises(Exception) as exc_info:
        await app_role_session.execute(
            text(
                "INSERT INTO execution.authorization_evidence "
                "(reference, tenant_id, action_id, nonce, key_id, caller_id, operation_digest, authorized_at) "
                "VALUES ('forged-ref', :tid, :aid, 'forged-nonce', 'kid', :caller, 'digest', clock_timestamp());"
            ),
            {"tid": tid, "aid": aid, "caller": uuid4()},
        )
        await app_role_session.commit()
    await app_role_session.rollback()

    err = str(exc_info.value).lower()
    assert "permission denied" in err or "insufficient_privilege" in err


async def test_10_app_role_cannot_update_authorization_evidence(
    client: AsyncClient,
    app_role_session: AsyncSession,
) -> None:
    """10. The application role (proofrail_app) cannot directly UPDATE authorization evidence (permission denied)."""
    ctx = await _create_authorized_action_with_evidence(client)
    auth_ref = ctx["auth_ref"]
    tenant_id = ctx["tenant_id"]

    await app_role_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )

    with pytest.raises(Exception) as exc_info:
        await app_role_session.execute(
            text(
                "UPDATE execution.authorization_evidence "
                "SET operation_digest = 'tampered-digest' "
                "WHERE reference = :ref;"
            ),
            {"ref": auth_ref},
        )
        await app_role_session.commit()
    await app_role_session.rollback()

    err = str(exc_info.value).lower()
    assert "permission denied" in err or "insufficient_privilege" in err


async def test_11_trusted_function_records_authorization_evidence_for_app_role(
    client: AsyncClient,
    app_role_session: AsyncSession,
) -> None:
    """11. Trusted function execution.record_authorization_evidence(...) succeeds when called by proofrail_app."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    _, admin_user_id = await create_test_admin_user(tenant_id)
    worker_key, worker_id = await create_test_worker_agent(tenant_id, env_id)

    # 1. Propose an action via API
    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": worker_id,
            "idempotency_key": f"p0-trusted-fn-{uuid4()}",
            "payload": {"ip": "10.0.0.1", "rule": "allow"},
            "expected_outcome": {"rule_added": True},
        },
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert res.status_code == 201
    action_data = res.json()
    action_id = str(action_data["id"])
    fingerprint = str(action_data["request_fingerprint"])

    # 2. Generate valid M1 authorization assertion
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

    # 3. Call execution.record_authorization_evidence directly in app_role_session (proofrail_app)
    await app_role_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"),
        {"tid": tenant_id},
    )
    fn_res = await app_role_session.execute(
        text("SELECT execution.record_authorization_evidence(:tid, :aid, :token);"),
        {"tid": UUID(tenant_id), "aid": UUID(action_id), "token": auth_token},
    )
    auth_ref = fn_res.scalar()
    await app_role_session.commit()

    assert auth_ref is not None
    assert ":" in auth_ref

    # 4. Verify evidence record exists and is readable under tenant context
    ev_row = (
        await app_role_session.execute(
            text(
                "SELECT reference, tenant_id, action_id, nonce, key_id, caller_id "
                "FROM execution.authorization_evidence WHERE reference = :ref;"
            ),
            {"ref": auth_ref},
        )
    ).fetchone()

    assert ev_row is not None
    assert ev_row.reference == auth_ref
    assert str(ev_row.tenant_id) == tenant_id
    assert str(ev_row.action_id) == action_id
    assert str(ev_row.caller_id) == admin_user_id

    # 5. Transition action to AUTHORIZED with matching authorization_ref via app_role_session
    await app_role_session.execute(
        text(
            "UPDATE execution.actions SET status = 'AUTHORIZED', authorization_ref = :ref WHERE id = :aid;"
        ),
        {"ref": auth_ref, "aid": UUID(action_id)},
    )
    await app_role_session.commit()

    # 6. Verify action transitioned to AUTHORIZED with matching authorization_ref
    act_row = (
        await app_role_session.execute(
            text("SELECT status, authorization_ref FROM execution.actions WHERE id = :aid;"),
            {"aid": UUID(action_id)},
        )
    ).fetchone()

    assert act_row is not None
    assert act_row.status == "AUTHORIZED"
    assert act_row.authorization_ref == auth_ref
