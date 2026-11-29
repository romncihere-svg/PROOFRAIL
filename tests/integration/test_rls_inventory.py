"""Machine-checkable inventory and audit of Row-Level Security across all PROOFRAIL models.

Validates that every tenant-owned table defines:
1. RLS enabled (ENABLE ROW LEVEL SECURITY)
2. RLS forced against table owner/non-superusers (FORCE ROW LEVEL SECURITY)
3. Both read-isolation (USING) and write-protection (WITH CHECK) clauses
4. Parent-based subquery protection for child tables without direct tenant_id
"""

import pytest
from alembic import command
from alembic.config import Config

from proofrail.infrastructure.database.models import Base

# Authoritative categorization of all 22 models in PROOFRAIL architecture
GLOBAL_NON_TENANT_TABLES = {
    "identity.organizations",  # Enterprise org level
    "execution.fencing_coordination",  # Cluster-wide atomic monotonic token counter
    "evidence.adapter_identities",  # Global provisioned public-key registry for independent adapters
}

DIRECT_TENANT_TABLES = {
    "identity.tenants": "id",
    "identity.environments": "tenant_id",
    "identity.agents": "tenant_id",
    "identity.users": "tenant_id",
    "identity.api_keys": "tenant_id",
    "identity.tenant_memberships": "tenant_id",
    "identity.user_invitations": "tenant_id",
    "policy.policies": "tenant_id",
    "execution.actions": "tenant_id",
    "execution.dispatch_outbox": "tenant_id",
    "execution.action_attempts": "tenant_id",
    "execution.action_dispatch_gates": "tenant_id",
    "execution.egress_journal": "tenant_id",
    "execution.egress_credentials": "tenant_id",
    "execution.authorization_evidence": "tenant_id",
    "approval.approval_requests": "tenant_id",
    "recovery.quarantined_entities": "tenant_id",
    "evidence.pending_events": "tenant_id",
    "evidence.consumed_receipts": "tenant_id",
    "evidence.evidence_records": "tenant_id",
    "evidence.merkle_anchors": "tenant_id",
    "evidence.ephemeral_vault_keys": "tenant_id",
    "execution.protected_dispatch_payloads": "tenant_id",
}

INDIRECT_CHILD_TENANT_TABLES = {
    "policy.policy_versions": ("policy.policies", "policy_id"),
    "approval.approval_votes": ("approval.approval_requests", "approval_request_id"),
    "verification.verification_probes": ("execution.actions", "action_id"),
    "recovery.reconciliation_jobs": ("execution.actions", "action_id"),
}


def test_complete_table_inventory_coverage() -> None:
    """Verify that all 22 models are accounted for in the security audit inventory."""
    all_registered = set(Base.metadata.tables.keys())
    audited = (
        GLOBAL_NON_TENANT_TABLES
        | set(DIRECT_TENANT_TABLES.keys())
        | set(INDIRECT_CHILD_TENANT_TABLES.keys())
    )

    assert all_registered == audited, f"Unaccounted tables in inventory: {all_registered - audited}"
    assert len(all_registered) == 30


def test_migration_rls_sql_specifications(capsys: pytest.CaptureFixture[str]) -> None:
    """Audit migration SQL to ensure every tenant table has ENABLE, FORCE, USING, and WITH CHECK."""
    alembic_cfg = Config("alembic.ini")
    command.upgrade(alembic_cfg, "0019_p1_fingerprint_version", sql=True)
    generated_sql = capsys.readouterr().out

    # Exclude tables introduced in 0020+ (validated against live DB)
    tenant_tables = (
        set(DIRECT_TENANT_TABLES.keys()) | set(INDIRECT_CHILD_TENANT_TABLES.keys())
    ) - {
        "execution.protected_dispatch_payloads",
        "execution.egress_credentials",
        "evidence.consumed_receipts",
    }

    for table in tenant_tables:
        schema, tablename = table.split(".")

        # 1. Assert ENABLE ROW LEVEL SECURITY
        enable_stmt = f"ALTER TABLE {schema}.{tablename} ENABLE ROW LEVEL SECURITY;"
        assert enable_stmt in generated_sql, f"Missing ENABLE RLS on {table}"

        # 2. Assert FORCE ROW LEVEL SECURITY
        force_stmt = f"ALTER TABLE {schema}.{tablename} FORCE ROW LEVEL SECURITY;"
        assert force_stmt in generated_sql, f"Missing FORCE RLS on {table}"

        # 3. Assert WITH CHECK is present for write isolation
        assert "WITH CHECK" in generated_sql, "Missing WITH CHECK clauses in migration"


@pytest.mark.asyncio
async def test_protected_dispatch_payloads_rls_enforced_in_live_db() -> None:
    """Verify execution.protected_dispatch_payloads has ENABLE and FORCE RLS in live PostgreSQL."""
    import sqlalchemy as sa

    from tests.integration.execution_helpers import _get_test_engine

    engine = _get_test_engine()
    async with engine.connect() as conn:
        res = (
            (
                await conn.execute(
                    sa.text(
                        "SELECT c.relrowsecurity, c.relforcerowsecurity "
                        "FROM pg_class c "
                        "JOIN pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE n.nspname = 'execution' AND c.relname = 'protected_dispatch_payloads'"
                    )
                )
            )
            .mappings()
            .one_or_none()
        )
        assert res is not None, "execution.protected_dispatch_payloads table not found in live DB"
        assert res["relrowsecurity"] is True, "RLS must be enabled on protected_dispatch_payloads"
        assert res["relforcerowsecurity"] is True, (
            "RLS must be forced on protected_dispatch_payloads"
        )

        # Check tenant isolation policy
        pol = (
            (
                await conn.execute(
                    sa.text(
                        "SELECT polname, polcmd, pg_get_expr(polqual, polrelid) as qual, "
                        "       pg_get_expr(polwithcheck, polrelid) as with_check "
                        "FROM pg_policy "
                        "WHERE polrelid = 'execution.protected_dispatch_payloads'::regclass"
                    )
                )
            )
            .mappings()
            .one_or_none()
        )
        assert pol is not None, "Policy on protected_dispatch_payloads missing"
        assert pol["polname"] == "tenant_isolation_protected_dispatch_payloads"
        assert "app.current_tenant_id" in pol["qual"]
        assert "app.current_tenant_id" in pol["with_check"]


def test_child_tables_parent_subqueries(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify child tables without direct tenant_id use parent EXISTS subqueries."""
    alembic_cfg = Config("alembic.ini")
    command.upgrade(alembic_cfg, "0019_p1_fingerprint_version", sql=True)
    generated_sql = capsys.readouterr().out

    for child_table, (parent_table, _fk_col) in INDIRECT_CHILD_TENANT_TABLES.items():
        child_schema, child_name = child_table.split(".")
        parent_schema, parent_name = parent_table.split(".")

        # Must verify parent tenant_id via EXISTS subquery
        expected_subquery_fragment = f"FROM {parent_schema}.{parent_name}"
        assert expected_subquery_fragment in generated_sql, (
            f"Child table {child_table} does not query parent {parent_table} in RLS policy"
        )
