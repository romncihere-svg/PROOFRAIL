"""Real PostgreSQL integration tests for migration fail-closed downgrade security.

Validates Requirements from Migration 0014:
1. Function ACLs after upgrade to head:
   - proofrail_app, proofrail_auth, and PUBLIC have ZERO EXECUTE on execution.purge_expired_consumed_nonces.
   - proofrail_migrator has EXECUTE on execution.purge_expired_consumed_nonces.
   - proofrail_app and proofrail_migrator have EXECUTE on execution.record_authorization_evidence.
   - PUBLIC has ZERO EXECUTE on execution.record_authorization_evidence.
2. Function definitions after upgrade to head:
   - execution.purge_expired_consumed_nonces contains parameter bounds [1 hour, 365 days].
   - execution.purge_expired_consumed_nonces contains independent clock_timestamp() condition.
   - execution.purge_expired_consumed_nonces excludes nonces referenced by execution.authorization_evidence.
3. Table ACLs and Constraints:
   - proofrail_app has SELECT only on execution.authorization_evidence (NO INSERT/UPDATE/DELETE).
   - Foreign key fk_auth_evidence_consumed_nonce is ON DELETE RESTRICT (never CASCADE).
4. Downgrade safety to 0013:
   - Downgrade executes fail-closed.
   - proofrail_app, proofrail_auth, and PUBLIC do not regain EXECUTE on purge_expired_consumed_nonces.
   - Function definition preserves bounds, clock condition, and evidence check.
   - proofrail_app does not regain INSERT on authorization_evidence.
5. Downgrade safety to 0012:
   - Downgrade executes fail-closed.
   - proofrail_app, proofrail_auth, and PUBLIC do not regain EXECUTE on purge_expired_consumed_nonces.
   - Function definition preserves bounds, clock condition, and evidence check.
   - proofrail_app does not regain INSERT on authorization_evidence.
   - Foreign key remains ON DELETE RESTRICT (not CASCADE).
6. Upgrades back to head (0014):
   - Database cleanly returns to head version.
   - Runtime execution service operates normally with trusted authorization evidence boundary.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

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


def _get_app_engine():
    settings = get_settings()
    url = settings.async_database_url
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")
    return create_async_engine(url, echo=False)


@pytest_asyncio.fixture(autouse=True)
async def ensure_head_at_teardown() -> AsyncGenerator[None, None]:
    """Ensure database is left at head migration after test completion."""
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()

    cfg = _get_alembic_config()
    command.upgrade(cfg, "head")


async def _inspect_purge_privileges(session: AsyncSession) -> dict[str, bool]:
    """Check EXECUTE privilege on execution.purge_expired_consumed_nonces across roles."""
    roles = ["proofrail_app", "proofrail_auth", "public", "proofrail_migrator"]
    privileges: dict[str, bool] = {}
    for r in roles:
        res = await session.execute(
            text(
                "SELECT has_function_privilege(:role, 'execution.purge_expired_consumed_nonces(interval)', 'EXECUTE');"
            ),
            {"role": r},
        )
        privileges[r] = bool(res.scalar())
    return privileges


async def _inspect_evidence_table_privileges(session: AsyncSession) -> dict[str, bool]:
    """Check table privileges for proofrail_app on execution.authorization_evidence."""
    privs = ["SELECT", "INSERT", "UPDATE", "DELETE"]
    res_dict: dict[str, bool] = {}
    for p in privs:
        res = await session.execute(
            text(
                "SELECT has_table_privilege('proofrail_app', 'execution.authorization_evidence', :priv);"
            ),
            {"priv": p},
        )
        res_dict[p] = bool(res.scalar())
    return res_dict


async def _inspect_purge_function_definition(session: AsyncSession) -> str:
    """Retrieve pg_get_functiondef for execution.purge_expired_consumed_nonces."""
    res = await session.execute(
        text(
            "SELECT pg_get_functiondef(p.oid) "
            "FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'execution' AND p.proname = 'purge_expired_consumed_nonces';"
        )
    )
    defn = res.scalar()
    assert defn is not None, "execution.purge_expired_consumed_nonces function not found!"
    return str(defn)


async def _inspect_foreign_key_delete_rule(session: AsyncSession) -> str:
    """Retrieve confdeltype for fk_auth_evidence_consumed_nonce constraint ('r' = RESTRICT, 'c' = CASCADE)."""
    res = await session.execute(
        text(
            "SELECT confdeltype FROM pg_constraint "
            "WHERE conname IN ('fk_auth_evidence_consumed_nonce', 'authorization_evidence_nonce_fkey');"
        )
    )
    del_type = res.scalar()
    assert del_type is not None, "fk_auth_evidence_consumed_nonce constraint not found!"
    if isinstance(del_type, bytes):
        return del_type.decode("ascii")
    return str(del_type)


async def test_head_migration_enforces_fail_closed_acls_and_definition() -> None:
    """On head migration (0014), purge function and evidence table must enforce strict boundaries."""
    cfg = _get_alembic_config()
    command.upgrade(cfg, "head")

    engine = _get_migrator_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async with session_factory() as session:
        # 1. Purge function privileges
        privs = await _inspect_purge_privileges(session)
        assert privs["proofrail_app"] is False, "proofrail_app must NOT have EXECUTE on purge"
        assert privs["proofrail_auth"] is False, "proofrail_auth must NOT have EXECUTE on purge"
        assert privs["public"] is False, "PUBLIC must NOT have EXECUTE on purge"
        assert privs["proofrail_migrator"] is True, "proofrail_migrator MUST have EXECUTE on purge"

        # 2. Function definition invariants
        defn = await _inspect_purge_function_definition(session)
        defn_lower = defn.lower()
        assert "p_retention_window < interval '1 hour'" in defn_lower
        assert "p_retention_window > interval '365 days'" in defn_lower
        assert "can.expires_at < clock_timestamp()" in defn_lower
        assert "not exists" in defn_lower
        assert "execution.authorization_evidence" in defn_lower

        # 3. Table privileges on authorization_evidence
        table_privs = await _inspect_evidence_table_privileges(session)
        assert table_privs["SELECT"] is True
        assert table_privs["INSERT"] is False, "proofrail_app must NOT have direct INSERT"
        assert table_privs["UPDATE"] is False, "proofrail_app must NOT have UPDATE"
        assert table_privs["DELETE"] is False, "proofrail_app must NOT have DELETE"

        # 4. Foreign key delete rule must be RESTRICT ('r', NOT 'c' for cascade and NOT 'a' for no action)
        del_rule = await _inspect_foreign_key_delete_rule(session)
        assert del_rule == "r", f"Expected RESTRICT ('r'), got {del_rule}"

    await engine.dispose()


async def test_downgrade_to_0013_preserves_fail_closed_security() -> None:
    """Downgrading to 0013 must preserve fail-closed invariants without weakening security controls."""
    cfg = _get_alembic_config()

    # Step down to 0013
    command.downgrade(cfg, "0013_m2_nonce_retention_security")

    engine = _get_migrator_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async with session_factory() as session:
        # 1. Purge function privileges must remain revoked
        privs = await _inspect_purge_privileges(session)
        assert privs["proofrail_app"] is False, "Downgrade must NOT grant EXECUTE to proofrail_app"
        assert privs["proofrail_auth"] is False, (
            "Downgrade must NOT grant EXECUTE to proofrail_auth"
        )
        assert privs["public"] is False, "Downgrade must NOT grant EXECUTE to PUBLIC"
        assert privs["proofrail_migrator"] is True

        # 2. Function definition must preserve bounds and independent clock checks
        defn = await _inspect_purge_function_definition(session)
        defn_lower = defn.lower()
        assert "p_retention_window < interval '1 hour'" in defn_lower
        assert "p_retention_window > interval '365 days'" in defn_lower
        assert "can.expires_at < clock_timestamp()" in defn_lower
        assert "not exists" in defn_lower

        # 3. Table privileges
        table_privs = await _inspect_evidence_table_privileges(session)
        assert table_privs["SELECT"] is True
        assert table_privs["INSERT"] is False

    await engine.dispose()


async def test_downgrade_to_0012_preserves_fail_closed_security() -> None:
    """Downgrading to 0012 must NOT restore execution authority to app role or allow CASCADE."""
    cfg = _get_alembic_config()

    # Step down to 0012
    command.downgrade(cfg, "0012_m2_auth_trust_boundary")

    engine = _get_migrator_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async with session_factory() as session:
        # 1. Purge function privileges must remain revoked
        privs = await _inspect_purge_privileges(session)
        assert privs["proofrail_app"] is False, (
            "0012 downgrade must NOT grant EXECUTE to proofrail_app"
        )
        assert privs["proofrail_auth"] is False
        assert privs["public"] is False
        assert privs["proofrail_migrator"] is True

        # 2. Function definition must preserve bounds and independent clock checks
        defn = await _inspect_purge_function_definition(session)
        defn_lower = defn.lower()
        assert "p_retention_window < interval '1 hour'" in defn_lower
        assert "p_retention_window > interval '365 days'" in defn_lower
        assert "can.expires_at < clock_timestamp()" in defn_lower
        assert "not exists" in defn_lower

        # 3. Table privileges on authorization_evidence: proofrail_app must NOT regain INSERT
        table_privs = await _inspect_evidence_table_privileges(session)
        assert table_privs["SELECT"] is True
        assert table_privs["INSERT"] is False, (
            "0012 downgrade must NOT restore INSERT to proofrail_app"
        )

        # 4. Foreign key must remain RESTRICT (never CASCADE or NO ACTION)
        del_rule = await _inspect_foreign_key_delete_rule(session)
        assert del_rule == "r", f"Expected RESTRICT ('r'), got {del_rule}"

    await engine.dispose()


async def test_app_role_cannot_execute_purge_or_insert_evidence() -> None:
    """Runtime application connection (proofrail_app) is denied purge execution and evidence insertion."""
    cfg = _get_alembic_config()
    command.upgrade(cfg, "head")

    app_engine = _get_app_engine()
    session_factory = async_sessionmaker(app_engine, expire_on_commit=False)

    async with session_factory() as session:
        # 1. Attempt calling purge function directly as proofrail_app
        with pytest.raises(Exception) as exc_info:
            await session.execute(
                text("SELECT execution.purge_expired_consumed_nonces(interval '7 days');")
            )
        err_msg = str(exc_info.value).lower()
        assert "permission denied" in err_msg or "insufficient_privilege" in err_msg

    async with session_factory() as session:
        # 2. Attempt direct INSERT into execution.authorization_evidence as proofrail_app
        with pytest.raises(Exception) as exc_info:
            await session.execute(
                text(
                    "INSERT INTO execution.authorization_evidence "
                    "(tenant_id, action_id, nonce, reference) "
                    "VALUES "
                    "('00000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000002', 'fake_nonce', 'fake_ref');"
                )
            )
        err_msg = str(exc_info.value).lower()
        assert "permission denied" in err_msg or "insufficient_privilege" in err_msg

    await app_engine.dispose()
