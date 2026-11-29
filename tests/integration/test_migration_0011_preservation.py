"""Integration tests for non-destructive Migration 0011 preservation and failure rollback.

Validates:
1. Pre-migration execution actions and attempts are completely preserved without deletion.
2. Tenant IDs are correctly backfilled from parent actions.
3. Unmatched/orphaned attempt records trigger an explicit migration abortion exception.
4. Abortion leaves database transaction rolled back and in a recoverable state.
5. RLS and FORCE ROW LEVEL SECURITY are strictly re-enabled and enforced across all affected tables.
"""

from collections.abc import AsyncGenerator
from pathlib import Path
from uuid import uuid4

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings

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
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")
    return create_async_engine(url, echo=False)


@pytest_asyncio.fixture(autouse=True)
async def ensure_head_at_teardown() -> AsyncGenerator[None, None]:
    yield
    # Ensure database is left clean and at head migration after test completion
    engine = _get_migrator_engine()
    try:
        async with engine.begin() as conn:
            await conn.execute(text("ALTER TABLE execution.actions DISABLE ROW LEVEL SECURITY;"))
            await conn.execute(
                text("ALTER TABLE execution.action_attempts DISABLE ROW LEVEL SECURITY;")
            )
            await conn.execute(
                text(
                    "DELETE FROM execution.action_attempts "
                    "WHERE action_id NOT IN (SELECT id FROM execution.actions);"
                )
            )
            await conn.execute(text("ALTER TABLE execution.actions ENABLE ROW LEVEL SECURITY;"))
            await conn.execute(text("ALTER TABLE execution.actions FORCE ROW LEVEL SECURITY;"))
            await conn.execute(
                text("ALTER TABLE execution.action_attempts ENABLE ROW LEVEL SECURITY;")
            )
            await conn.execute(
                text("ALTER TABLE execution.action_attempts FORCE ROW LEVEL SECURITY;")
            )
    finally:
        await engine.dispose()

    cfg = _get_alembic_config()
    command.upgrade(cfg, "head")


async def test_migration_0011_preserves_attempts_and_backfills_tenant_id() -> None:
    """Pre-migration attempts must be preserved, backfilled with parent tenant_id, and enforce direct RLS."""
    cfg = _get_alembic_config()

    # 1. Downgrade to 0010_m2_security_remediation (pre-0011 schema)
    command.downgrade(cfg, "0010_m2_security_remediation")

    engine = _get_migrator_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    tenant_1 = uuid4()
    tenant_2 = uuid4()
    org_id = uuid4()
    env_1 = uuid4()
    env_2 = uuid4()
    agent_1 = uuid4()
    agent_2 = uuid4()
    action_1 = uuid4()
    action_2 = uuid4()
    attempt_1 = uuid4()
    attempt_2 = uuid4()
    attempt_3 = uuid4()

    async with session_factory() as session:
        # Create organization
        await session.execute(
            text(
                "INSERT INTO identity.organizations (id, name, slug) VALUES (:id, 'PreserveOrg', :slug);"
            ),
            {"id": org_id, "slug": f"preserve-{org_id.hex[:6]}"},
        )

        # Create Tenant 1 hierarchy
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(tenant_1)},
        )
        await session.execute(
            text(
                "INSERT INTO identity.tenants (id, organization_id, name, slug) "
                "VALUES (:t1, :org, 'Tenant1', :s1);"
            ),
            {"t1": tenant_1, "org": org_id, "s1": f"t1-{tenant_1.hex[:6]}"},
        )
        await session.execute(
            text(
                "INSERT INTO identity.environments (id, tenant_id, name, slug) "
                "VALUES (:e1, :t1, 'Env1', :s1);"
            ),
            {"e1": env_1, "t1": tenant_1, "s1": f"e1-{env_1.hex[:6]}"},
        )
        await session.execute(
            text(
                "INSERT INTO identity.agents (id, tenant_id, environment_id, name, identity_urn) "
                "VALUES (:a1, :t1, :e1, 'Agent1', :urn1);"
            ),
            {"a1": agent_1, "t1": tenant_1, "e1": env_1, "urn1": f"urn:agent:{agent_1}"},
        )
        await session.execute(
            text(
                "INSERT INTO execution.actions ("
                "id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id, "
                "operation_id, action_type, target_system, status, payload_hash, sanitized_payload, "
                "wire_payload_digest, expected_outcome, correlation_id"
                ") VALUES ("
                ":a1, :t1, :e1, :ag1, 'key-1', 'inv-1', :op1, 'infra.restart', 'k8s', 'PROPOSED', "
                "'hash1', '{}', 'wire1', '{}', 'corr1'"
                ");"
            ),
            {"a1": action_1, "t1": tenant_1, "e1": env_1, "ag1": agent_1, "op1": uuid4()},
        )
        await session.execute(
            text(
                "INSERT INTO execution.action_attempts ("
                "id, action_id, attempt_number, status, fencing_token, wire_payload_digest, latency_ms"
                ") VALUES ("
                ":at1, :a1, 1, 'DISPATCHING', 1, 'wire-digest-1', 10"
                "), ("
                ":at2, :a1, 2, 'FAILED', 2, 'wire-digest-2', 20"
                ");"
            ),
            {"at1": attempt_1, "a1": action_1, "at2": attempt_2},
        )

        # Create Tenant 2 hierarchy
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(tenant_2)},
        )
        await session.execute(
            text(
                "INSERT INTO identity.tenants (id, organization_id, name, slug) "
                "VALUES (:t2, :org, 'Tenant2', :s2);"
            ),
            {"t2": tenant_2, "org": org_id, "s2": f"t2-{tenant_2.hex[:6]}"},
        )
        await session.execute(
            text(
                "INSERT INTO identity.environments (id, tenant_id, name, slug) "
                "VALUES (:e2, :t2, 'Env2', :s2);"
            ),
            {"e2": env_2, "t2": tenant_2, "s2": f"e2-{env_2.hex[:6]}"},
        )
        await session.execute(
            text(
                "INSERT INTO identity.agents (id, tenant_id, environment_id, name, identity_urn) "
                "VALUES (:a2, :t2, :e2, 'Agent2', :urn2);"
            ),
            {"a2": agent_2, "t2": tenant_2, "e2": env_2, "urn2": f"urn:agent:{agent_2}"},
        )
        await session.execute(
            text(
                "INSERT INTO execution.actions ("
                "id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id, "
                "operation_id, action_type, target_system, status, payload_hash, sanitized_payload, "
                "wire_payload_digest, expected_outcome, correlation_id"
                ") VALUES ("
                ":a2, :t2, :e2, :ag2, 'key-2', 'inv-2', :op2, 'infra.restart', 'k8s', 'PROPOSED', "
                "'hash2', '{}', 'wire2', '{}', 'corr2'"
                ");"
            ),
            {"a2": action_2, "t2": tenant_2, "e2": env_2, "ag2": agent_2, "op2": uuid4()},
        )
        await session.execute(
            text(
                "INSERT INTO execution.action_attempts ("
                "id, action_id, attempt_number, status, fencing_token, wire_payload_digest, latency_ms"
                ") VALUES ("
                ":at3, :a2, 1, 'DISPATCHING', 1, 'wire-digest-3', 15"
                ");"
            ),
            {"at3": attempt_3, "a2": action_2},
        )
        await session.commit()

    # 2. Apply migration 0011
    command.upgrade(cfg, "head")

    # 3. Verify all attempts preserved and correctly backfilled with parent tenant_id
    async with session_factory() as session:
        # Check tenant 1 attempts with direct RLS
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(tenant_1)},
        )
        res_t1 = await session.execute(
            text(
                "SELECT id, tenant_id, action_id FROM execution.action_attempts "
                "WHERE id IN (:at1, :at2, :at3) ORDER BY attempt_number;"
            ),
            {"at1": attempt_1, "at2": attempt_2, "at3": attempt_3},
        )
        rows_t1 = {row.id: (row.tenant_id, row.action_id) for row in res_t1.fetchall()}
        assert len(rows_t1) == 2, "Tenant 1 should see exactly 2 attempts under direct RLS!"
        assert rows_t1[attempt_1] == (tenant_1, action_1)
        assert rows_t1[attempt_2] == (tenant_1, action_1)

        # Check tenant 2 attempts with direct RLS
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(tenant_2)},
        )
        res_t2 = await session.execute(
            text(
                "SELECT id, tenant_id, action_id FROM execution.action_attempts "
                "WHERE id IN (:at1, :at2, :at3);"
            ),
            {"at1": attempt_1, "at2": attempt_2, "at3": attempt_3},
        )
        rows_t2 = {row.id: (row.tenant_id, row.action_id) for row in res_t2.fetchall()}
        assert len(rows_t2) == 1, "Tenant 2 should see exactly 1 attempt under direct RLS!"
        assert rows_t2[attempt_3] == (tenant_2, action_2)

        # 4. Verify composite foreign keys exist and enforce relational integrity
        fk_res = await session.execute(
            text(
                "SELECT conname FROM pg_constraint WHERE conrelid = 'execution.action_attempts'::regclass "
                "AND conname = 'fk_action_attempts_tenant_action';"
            )
        )
        assert fk_res.scalar_one_or_none() == "fk_action_attempts_tenant_action"

        # 5. Verify RLS and FORCE ROW LEVEL SECURITY are restored
        rls_res = await session.execute(
            text(
                "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname IN ('identity', 'execution', 'approval', 'recovery') "
                "AND c.relname IN ('tenants', 'actions', 'action_attempts', 'approval_requests', 'quarantined_entities');"
            )
        )
        rls_map = {
            row.relname: (row.relrowsecurity, row.relforcerowsecurity) for row in rls_res.fetchall()
        }
        for table in (
            "tenants",
            "actions",
            "action_attempts",
            "approval_requests",
            "quarantined_entities",
        ):
            assert rls_map[table] == (True, True), (
                f"Table {table} does not have ENABLE and FORCE ROW LEVEL SECURITY active!"
            )

    await engine.dispose()


async def test_migration_0011_aborts_on_unmatched_records_and_rolls_back() -> None:
    """If orphaned action attempts exist, migration 0011 must abort without deleting data and roll back cleanly."""
    cfg = _get_alembic_config()

    # 1. Downgrade to 0010_m2_security_remediation
    command.downgrade(cfg, "0010_m2_security_remediation")

    engine = _get_migrator_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    orphaned_attempt_id = uuid4()
    ghost_action_id = uuid4()

    async with session_factory() as session:
        # Temporarily drop FK on action_id to simulate an orphaned attempt record
        await session.execute(
            text(
                "ALTER TABLE execution.action_attempts DROP CONSTRAINT IF EXISTS fk_action_attempts_action_id_actions;"
            )
        )
        # Lift RLS temporarily as migrator to insert unmatchable orphan attempt under 0010
        await session.execute(
            text("ALTER TABLE execution.action_attempts DISABLE ROW LEVEL SECURITY;")
        )
        await session.execute(
            text(
                "INSERT INTO execution.action_attempts ("
                "id, action_id, attempt_number, status, fencing_token, wire_payload_digest, latency_ms"
                ") VALUES ("
                ":at, :ghost, 1, 'FAILED', 1, 'wire-orphan-digest', 5"
                ");"
            ),
            {"at": orphaned_attempt_id, "ghost": ghost_action_id},
        )
        await session.execute(
            text("ALTER TABLE execution.action_attempts ENABLE ROW LEVEL SECURITY;")
        )
        await session.commit()

    # 2. Attempt upgrade to 0011; must abort with clear RuntimeError
    with pytest.raises(Exception) as exc_info:
        command.upgrade(cfg, "head")

    assert (
        "orphaned execution attempt" in str(exc_info.value).lower()
        or "must never be deleted" in str(exc_info.value).lower()
    )

    # 3. Verify transactional rollback: database remains in a recoverable state at 0010
    async with session_factory() as session:
        ver_res = await session.execute(text("SELECT version_num FROM alembic_version;"))
        active_version = ver_res.scalar()
        assert active_version == "0010_m2_security_remediation", (
            "Database migration transaction failed to roll back on error!"
        )

        # Lift RLS to inspect and reconcile
        await session.execute(text("ALTER TABLE execution.actions DISABLE ROW LEVEL SECURITY;"))
        await session.execute(
            text("ALTER TABLE execution.action_attempts DISABLE ROW LEVEL SECURITY;")
        )
        attempt_res = await session.execute(
            text("SELECT count(*) FROM execution.action_attempts WHERE id = :at;"),
            {"at": orphaned_attempt_id},
        )
        assert attempt_res.scalar() == 1

        # Reconcile/cleanup the orphaned record
        await session.execute(
            text("DELETE FROM execution.action_attempts WHERE id = :at;"),
            {"at": orphaned_attempt_id},
        )
        # Restore FK and RLS so subsequent migrations succeed
        await session.execute(
            text(
                "ALTER TABLE execution.action_attempts ADD CONSTRAINT fk_action_attempts_action_id_actions "
                "FOREIGN KEY (action_id) REFERENCES execution.actions (id) ON DELETE CASCADE;"
            )
        )
        await session.execute(text("ALTER TABLE execution.actions ENABLE ROW LEVEL SECURITY;"))
        await session.execute(text("ALTER TABLE execution.actions FORCE ROW LEVEL SECURITY;"))
        await session.execute(
            text("ALTER TABLE execution.action_attempts ENABLE ROW LEVEL SECURITY;")
        )
        await session.execute(
            text("ALTER TABLE execution.action_attempts FORCE ROW LEVEL SECURITY;")
        )
        await session.commit()

    # 4. Now upgrade to head succeeds cleanly
    command.upgrade(cfg, "head")

    async with session_factory() as session:
        ver_res = await session.execute(text("SELECT version_num FROM alembic_version;"))
        assert ver_res.scalar() in (
            "0011_m2_child_integrity",
            "0012_m2_auth_trust_boundary",
            "0013_m2_nonce_retention_security",
            "0014_m2_fail_closed_downgrade",
            "0015_m2_protect_auth_evidence",
            "0016_m2_lease_recovery_discovery",
            "0017_p1_worker_instance_identity",
            "0018_p1_missing_expiry_recovery",
            "0019_p1_fingerprint_version",
            "0020_p1_protected_payload",
            "0021_p1_attempt_sanitizer_ver",
            "0022_m3_egress_proxy_role",
            "0023_m3_authority_persistence",
            "0024_m4_partitions_hardening",
            "0025_m4_evidence_discovery",
            "0026_p1_hourly_anchor_scope",
        )

    await engine.dispose()
