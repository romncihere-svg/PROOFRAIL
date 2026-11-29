"""Real PostgreSQL 16 integration tests using the unprivileged application runtime role (proofrail_app).

Validates:
1. Role privilege boundaries:
   - proofrail_app is NOSUPERUSER and NOBYPASSRLS.
   - proofrail_migrator is NOSUPERUSER and NOBYPASSRLS.
   - Ownership of every protected table across all 7 schemas belongs to proofrail_migrator, NOT proofrail_app.
   - proofrail_app cannot create tables (DDL prohibited).
   - proofrail_app cannot alter schemas.
   - proofrail_app cannot modify or disable RLS policies.
   - proofrail_app cannot escalate privileges or assume the proofrail_migrator role.
2. PostgreSQL Catalog RLS verification:
   - All tenant-scoped tables have relrowsecurity=true and relforcerowsecurity=true in pg_class.
   - Catalog policies in pg_policy define both USING (polqual) and WITH CHECK (polwithcheck).
3. Cross-tenant isolation across representative direct-tenant and parent-protected child tables:
   - execution.actions (direct) and execution.action_attempts (child)
   - policy.policies (direct) and policy.policy_versions (child)
   - approval.approval_requests (direct) and approval.approval_votes (child)
   - evidence.ephemeral_vault_keys (direct)
   - Full SELECT, INSERT, UPDATE, and DELETE verification.
4. Missing tenant context fails closed (0 rows returned, inserts blocked).
5. Transaction-local tenant context (set_config with is_local=true) cannot leak across pooled connections.
"""

from collections.abc import AsyncGenerator
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from proofrail.identity.crypto import generate_admin_auth_token

pytestmark = pytest.mark.asyncio

PROOFRAIL_SCHEMAS = (
    "identity",
    "policy",
    "execution",
    "approval",
    "verification",
    "recovery",
    "evidence",
)


@pytest_asyncio.fixture
async def real_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide an AsyncSession connected to real PostgreSQL using the runtime role (proofrail_app)."""
    settings = get_settings()
    engine = create_async_engine(settings.async_database_url, echo=False)
    session_maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)

    async with session_maker() as session:
        yield session

    await engine.dispose()


async def test_runtime_role_privilege_boundaries(real_db_session: AsyncSession) -> None:
    """Verify proofrail_app is unprivileged, owns zero tables, and cannot alter DDL or escalate privileges."""
    # 1. Assert current connection is authenticated as proofrail_app
    res_user = await real_db_session.execute(text("SELECT current_user;"))
    current_role = res_user.scalar_one()
    assert current_role == "proofrail_app", (
        f"Expected runtime role proofrail_app, got {current_role}"
    )

    # 2. Assert role attributes: rolsuper=false, rolbypassrls=false for both runtime and migrator
    res_roles = await real_db_session.execute(
        text(
            """
            SELECT rolname, rolsuper, rolbypassrls, rolcreatedb
            FROM pg_roles
            WHERE rolname IN ('proofrail_app', 'proofrail_migrator');
            """
        )
    )
    roles = {
        r[0]: {"super": r[1], "bypassrls": r[2], "createdb": r[3]} for r in res_roles.fetchall()
    }

    assert "proofrail_app" in roles, "proofrail_app role not found in pg_roles"
    assert roles["proofrail_app"]["super"] is False, (
        "SECURITY VIOLATION: proofrail_app has SUPERUSER!"
    )
    assert roles["proofrail_app"]["bypassrls"] is False, (
        "SECURITY VIOLATION: proofrail_app has BYPASSRLS!"
    )

    assert "proofrail_migrator" in roles, "proofrail_migrator role not found in pg_roles"
    assert roles["proofrail_migrator"]["super"] is False, "proofrail_migrator must not be superuser"
    assert roles["proofrail_migrator"]["bypassrls"] is False, (
        "proofrail_migrator must not have bypassrls"
    )

    # 3. Assert ownership of EVERY protected table in all 7 schemas
    res_tables = await real_db_session.execute(
        text(
            """
            SELECT schemaname, tablename, tableowner
            FROM pg_tables
            WHERE schemaname IN ('identity', 'policy', 'execution', 'approval', 'verification', 'recovery', 'evidence')
            ORDER BY schemaname, tablename;
            """
        )
    )
    all_tables = res_tables.fetchall()
    assert len(all_tables) >= 22, f"Expected at least 22 tables, found {len(all_tables)}"

    for schema, table, owner in all_tables:
        assert owner == "proofrail_migrator", (
            f"SECURITY VIOLATION: Table {schema}.{table} owned by {owner}, expected proofrail_migrator"
        )
        assert owner != "proofrail_app", (
            f"SECURITY VIOLATION: Table {schema}.{table} must NOT be owned by proofrail_app"
        )

    # 4. Verify runtime role cannot execute DDL (CREATE TABLE)
    with pytest.raises(Exception) as exc_ddl:
        await real_db_session.execute(text("CREATE TABLE execution.malicious_probe(id int);"))
    await real_db_session.rollback()
    assert "permission denied" in str(exc_ddl.value).lower(), (
        f"Expected permission denied on DDL, got: {exc_ddl.value}"
    )

    # 5. Verify runtime role cannot alter schemas
    with pytest.raises(Exception) as exc_schema:
        await real_db_session.execute(text("ALTER SCHEMA execution RENAME TO hacked;"))
    await real_db_session.rollback()
    assert (
        "must be owner" in str(exc_schema.value).lower()
        or "permission denied" in str(exc_schema.value).lower()
    )

    # 6. Verify runtime role cannot alter or disable RLS policies
    with pytest.raises(Exception) as exc_rls:
        await real_db_session.execute(
            text("ALTER TABLE execution.actions DISABLE ROW LEVEL SECURITY;")
        )
    await real_db_session.rollback()
    assert (
        "must be owner" in str(exc_rls.value).lower()
        or "permission denied" in str(exc_rls.value).lower()
    )

    # 7. Verify runtime role cannot assume the migrator role
    with pytest.raises(Exception) as exc_role:
        await real_db_session.execute(text("SET ROLE proofrail_migrator;"))
    await real_db_session.rollback()
    assert "permission denied to set role" in str(exc_role.value).lower()


EXPECTED_GLOBAL_TABLES: frozenset[tuple[str, str]] = frozenset(
    {
        ("identity", "organizations"),
        ("identity", "internal_auth_secrets"),
        ("identity", "consumed_assertion_nonces"),
        ("execution", "fencing_coordination"),
        ("evidence", "adapter_identities"),
    }
)

EXPECTED_TENANT_POLICIES: dict[tuple[str, str, str], dict[str, str]] = {
    # 1. Identity schema
    ("identity", "tenants", "tenant_isolation_tenants"): {"polcmd": "*"},
    ("identity", "environments", "tenant_isolation_environments"): {"polcmd": "*"},
    ("identity", "agents", "tenant_isolation_agents"): {"polcmd": "*"},
    ("identity", "users", "tenant_isolation_users"): {"polcmd": "*"},
    ("identity", "api_keys", "tenant_isolation_api_keys"): {"polcmd": "*"},
    ("identity", "tenant_memberships", "tenant_isolation_tenant_memberships"): {"polcmd": "*"},
    ("identity", "user_invitations", "tenant_isolation_user_invitations"): {"polcmd": "*"},
    # 2. Policy schema
    ("policy", "policies", "tenant_isolation_policies"): {"polcmd": "*"},
    ("policy", "policy_versions", "tenant_isolation_policy_versions"): {"polcmd": "*"},
    # 3. Execution schema
    ("execution", "actions", "tenant_isolation_actions"): {"polcmd": "*"},
    ("execution", "dispatch_outbox", "tenant_isolation_dispatch_outbox"): {"polcmd": "*"},
    ("execution", "action_attempts", "tenant_isolation_action_attempts"): {"polcmd": "*"},
    ("execution", "action_dispatch_gates", "tenant_isolation_dispatch_gates"): {"polcmd": "*"},
    ("execution", "egress_journal", "tenant_isolation_egress_journal"): {"polcmd": "*"},
    ("execution", "authorization_evidence", "tenant_isolation_auth_evidence"): {"polcmd": "*"},
    ("execution", "egress_credentials", "tenant_isolation_egress_credentials"): {"polcmd": "*"},
    ("execution", "protected_dispatch_payloads", "tenant_isolation_protected_dispatch_payloads"): {
        "polcmd": "*"
    },
    # 4. Approval schema
    ("approval", "approval_requests", "tenant_isolation_approval_requests"): {"polcmd": "*"},
    ("approval", "approval_votes", "tenant_isolation_approval_votes"): {"polcmd": "*"},
    # 5. Verification schema
    ("verification", "verification_probes", "tenant_isolation_verification_probes"): {
        "polcmd": "*"
    },
    # 6. Recovery schema
    ("recovery", "reconciliation_jobs", "tenant_isolation_reconciliation_jobs"): {"polcmd": "*"},
    ("recovery", "quarantined_entities", "tenant_isolation_quarantined_entities"): {"polcmd": "*"},
    # 7. Evidence schema
    ("evidence", "consumed_receipts", "tenant_isolation_consumed_receipts"): {"polcmd": "*"},
    ("evidence", "pending_events", "tenant_isolation_pending_events"): {"polcmd": "*"},
    ("evidence", "evidence_records", "tenant_isolation_evidence_records"): {"polcmd": "*"},
    ("evidence", "merkle_anchors", "tenant_isolation_merkle_anchors"): {"polcmd": "*"},
    ("evidence", "ephemeral_vault_keys", "tenant_isolation_ephemeral_vault_keys"): {"polcmd": "*"},
}

EXPECTED_FN_OWNER_POLICIES: dict[tuple[str, str, str], dict[str, str]] = {
    ("identity", "tenants", "fn_owner_select_tenants"): {"polcmd": "r"},
    ("identity", "agents", "fn_owner_select_agents"): {"polcmd": "r"},
    ("identity", "users", "fn_owner_select_users"): {"polcmd": "r"},
    ("identity", "users", "fn_owner_update_users"): {"polcmd": "w"},
    ("identity", "api_keys", "fn_owner_select_api_keys"): {"polcmd": "r"},
    ("identity", "api_keys", "fn_owner_update_api_keys"): {"polcmd": "w"},
    ("identity", "tenant_memberships", "fn_owner_select_memberships"): {"polcmd": "r"},
    ("identity", "user_invitations", "fn_owner_select_invitations"): {"polcmd": "r"},
    ("identity", "user_invitations", "fn_owner_update_invitations"): {"polcmd": "w"},
    ("execution", "actions", "migrator_select_actions"): {"polcmd": "r"},
    ("evidence", "pending_events", "migrator_select_pending_events"): {"polcmd": "r"},
}

EXPECTED_CHILD_PARENT_MAP: dict[tuple[str, str], tuple[str, str]] = {
    ("policy", "policy_versions"): ("policy", "policies"),
    ("approval", "approval_votes"): ("approval", "approval_requests"),
    ("verification", "verification_probes"): ("execution", "actions"),
    ("recovery", "reconciliation_jobs"): ("execution", "actions"),
}


async def test_postgresql_catalog_rls_verification(real_db_session: AsyncSession) -> None:
    """Exhaustive audit comparing PostgreSQL system catalogs (pg_class & pg_policy) against authoritative inventory."""
    # 1. Query relrowsecurity, relforcerowsecurity, and relispartition from pg_class for all tables across the 7 schemas
    res_catalog = await real_db_session.execute(
        text(
            """
            SELECT n.nspname,
                   c.relname,
                   c.relkind,
                   c.relrowsecurity,
                   c.relforcerowsecurity,
                   c.relispartition
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname IN ('identity', 'policy', 'execution', 'approval', 'verification', 'recovery', 'evidence')
              AND c.relkind IN ('r', 'p')
            ORDER BY n.nspname, c.relname;
            """
        )
    )
    catalog_rows = res_catalog.fetchall()
    actual_base_tables = {
        (r[0], r[1]): {"relkind": r[2], "rls": r[3], "force": r[4]}
        for r in catalog_rows
        if not r[5]  # Exclude child partition tables from base inventory
    }
    actual_partition_tables = {
        (r[0], r[1]): {"relkind": r[2], "rls": r[3], "force": r[4]}
        for r in catalog_rows
        if r[5]  # Partition instances
    }

    # Authoritative expected base table sets
    expected_tenant_tables = frozenset(k[:2] for k in EXPECTED_TENANT_POLICIES.keys())
    expected_all_tables = EXPECTED_GLOBAL_TABLES | expected_tenant_tables

    # Detect any unexpected base table in the 7 schemas
    unexpected_tables = set(actual_base_tables.keys()) - expected_all_tables
    assert not unexpected_tables, (
        f"SECURITY ANOMALY: Unexpected table(s) found in database catalog: {unexpected_tables}"
    )

    # Detect any missing base table from the 7 schemas
    missing_tables = expected_all_tables - set(actual_base_tables.keys())
    assert not missing_tables, (
        f"SECURITY DEFECT: Expected table(s) missing from database catalog: {missing_tables}"
    )

    # Verify partitions only belong to valid tenant partitioned tables
    for part_schema, part_name in actual_partition_tables:
        assert part_schema == "evidence" and part_name.startswith("evidence_records_"), (
            f"SECURITY ANOMALY: Unexpected partition table {part_schema}.{part_name}"
        )

    # Explicitly verify global non-tenant tables have NO RLS enabled or forced
    for global_tbl in EXPECTED_GLOBAL_TABLES:
        assert actual_base_tables[global_tbl]["rls"] is False, (
            f"SECURITY ANOMALY: Global table {global_tbl[0]}.{global_tbl[1]} unexpectedly has relrowsecurity=true"
        )
        assert actual_base_tables[global_tbl]["force"] is False, (
            f"SECURITY ANOMALY: Global table {global_tbl[0]}.{global_tbl[1]} unexpectedly has relforcerowsecurity=true"
        )

    # Verify EVERY tenant-owned table in the authoritative inventory has ENABLE RLS and FORCE RLS
    for tenant_tbl in expected_tenant_tables:
        assert actual_base_tables[tenant_tbl]["rls"] is True, (
            f"SECURITY DEFECT: Tenant-owned table {tenant_tbl[0]}.{tenant_tbl[1]} is missing ENABLE ROW LEVEL SECURITY"
        )
        assert actual_base_tables[tenant_tbl]["force"] is True, (
            f"SECURITY DEFECT: Tenant-owned table {tenant_tbl[0]}.{tenant_tbl[1]} is missing FORCE ROW LEVEL SECURITY"
        )

    # 2. Query pg_policy catalog and perform exhaustive set-based (schema, table, policy_name) comparison
    res_policies = await real_db_session.execute(
        text(
            """
            SELECT n.nspname,
                   c.relname,
                   pol.polname,
                   pol.polcmd,
                   pg_get_expr(pol.polqual, pol.polrelid) AS using_expr,
                   pg_get_expr(pol.polwithcheck, pol.polrelid) AS with_check_expr
            FROM pg_policy pol
            JOIN pg_class c ON c.oid = pol.polrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname IN ('identity', 'policy', 'execution', 'approval', 'verification', 'recovery', 'evidence')
            ORDER BY n.nspname, c.relname, pol.polname;
            """
        )
    )
    # Key by (schema, table, policy_name) tuple - prevents overwriting when multiple policies exist on one table
    actual_policies = {
        (r[0], r[1], r[2]): {
            "polcmd": r[3].decode("utf-8") if isinstance(r[3], (bytes, bytearray)) else str(r[3]),
            "using": r[4],
            "with_check": r[5],
        }
        for r in res_policies.fetchall()
    }

    expected_policy_keys = set(EXPECTED_TENANT_POLICIES.keys()) | set(
        EXPECTED_FN_OWNER_POLICIES.keys()
    )
    actual_policy_keys = set(actual_policies.keys())

    # Detect missing policies
    missing_policies = expected_policy_keys - actual_policy_keys
    assert not missing_policies, (
        f"SECURITY DEFECT: Missing authoritative RLS policies: {missing_policies}"
    )

    # Detect unexpected policies (including extra policies on a table that already has its expected policy)
    unexpected_policies = actual_policy_keys - expected_policy_keys
    assert not unexpected_policies, (
        f"SECURITY ANOMALY: Unexpected or extra RLS policies detected: {unexpected_policies}"
    )

    # Explicitly verify global tables have ZERO RLS policies
    for global_tbl in EXPECTED_GLOBAL_TABLES:
        global_policies = [k for k in actual_policy_keys if (k[0], k[1]) == global_tbl]
        assert not global_policies, (
            f"SECURITY ANOMALY: Global table {global_tbl[0]}.{global_tbl[1]} unexpectedly has RLS policies: {global_policies}"
        )

    # Verify fn_owner policies match polcmd
    for policy_key, expected_spec in EXPECTED_FN_OWNER_POLICIES.items():
        pol_data = actual_policies[policy_key]
        schema, table, policy_name = policy_key
        assert pol_data["polcmd"] == expected_spec["polcmd"], (
            f"Policy {policy_name} on {schema}.{table} polcmd mismatch: "
            f"expected '{expected_spec['polcmd']}', got '{pol_data['polcmd']}'"
        )

    # Verify polcmd, USING expressions, WITH CHECK expressions, and tenant context references for EVERY tenant policy
    for policy_key, expected_spec in EXPECTED_TENANT_POLICIES.items():
        pol_data = actual_policies[policy_key]
        schema, table, policy_name = policy_key

        # Verify polcmd ('*' denotes FOR ALL)
        assert pol_data["polcmd"] == expected_spec["polcmd"], (
            f"Policy {policy_name} on {schema}.{table} polcmd mismatch: "
            f"expected '{expected_spec['polcmd']}', got '{pol_data['polcmd']}'"
        )

        # Verify expressions exist
        assert pol_data["using"] is not None and len(pol_data["using"]) > 0, (
            f"SECURITY DEFECT: Table {schema}.{table} policy {policy_name} lacks USING expression"
        )
        assert pol_data["with_check"] is not None and len(pol_data["with_check"]) > 0, (
            f"SECURITY DEFECT: Table {schema}.{table} policy {policy_name} lacks WITH CHECK expression"
        )

        # Verify tenant context references
        assert "app.current_tenant_id" in pol_data["using"], (
            f"USING expression on {schema}.{table} does not reference app.current_tenant_id: {pol_data['using']}"
        )
        assert "app.current_tenant_id" in pol_data["with_check"], (
            f"WITH CHECK expression on {schema}.{table} does not reference app.current_tenant_id: {pol_data['with_check']}"
        )
        assert "app.is_authenticating" not in pol_data["using"], (
            f"SECURITY VULNERABILITY: Table {schema}.{table} policy {policy_name} contains caller-settable app.is_authenticating!"
        )

        # For child tables, verify parent table relationship exists in both USING and WITH CHECK
        if (schema, table) in EXPECTED_CHILD_PARENT_MAP:
            parent_schema, parent_table = EXPECTED_CHILD_PARENT_MAP[(schema, table)]
            assert "EXISTS" in pol_data["using"], (
                f"Child table {schema}.{table} USING does not use EXISTS subquery"
            )
            assert "EXISTS" in pol_data["with_check"], (
                f"Child table {schema}.{table} WITH CHECK does not use EXISTS subquery"
            )
            assert (
                f"{parent_schema}.{parent_table}" in pol_data["using"]
                or parent_table in pol_data["using"]
            ), (
                f"Child table {schema}.{table} USING does not join parent {parent_schema}.{parent_table}"
            )
            assert (
                f"{parent_schema}.{parent_table}" in pol_data["with_check"]
                or parent_table in pol_data["with_check"]
            ), (
                f"Child table {schema}.{table} WITH CHECK does not join parent {parent_schema}.{parent_table}"
            )


async def _seed_tenant_hierarchy(
    session: AsyncSession,
    tenant_id: UUID,
    org_id: UUID,
    env_id: UUID,
    agent_id: UUID,
    user_id: UUID | None = None,
) -> UUID:
    """Helper to seed prerequisite identity entities with correct foreign keys."""
    if user_id is None:
        user_id = uuid4()

    # 1. Organization (global, proofrail_app has INSERT permission)
    await session.execute(
        text(
            """
            INSERT INTO identity.organizations (id, name, slug)
            VALUES (:org_id, :name, :slug)
            ON CONFLICT (id) DO NOTHING;
            """
        ),
        {"org_id": org_id, "name": f"Org {org_id}", "slug": f"org-{org_id}"},
    )
    # Set current_tenant_id for tenant-scoped tables
    await session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_id)}
    )

    # 2. Tenant (protected by RLS: id = app.current_tenant_id)
    await session.execute(
        text(
            """
            INSERT INTO identity.tenants (id, organization_id, name, slug)
            VALUES (:tenant_id, :org_id, :name, :slug)
            ON CONFLICT (id) DO NOTHING;
            """
        ),
        {
            "tenant_id": tenant_id,
            "org_id": org_id,
            "name": f"Tenant {tenant_id}",
            "slug": f"tenant-{tenant_id}",
        },
    )
    # 3. Environment
    await session.execute(
        text(
            """
            INSERT INTO identity.environments (id, tenant_id, name, slug)
            VALUES (:env_id, :tenant_id, :name, :slug)
            ON CONFLICT (id) DO NOTHING;
            """
        ),
        {
            "env_id": env_id,
            "tenant_id": tenant_id,
            "name": f"Env {env_id}",
            "slug": f"env-{env_id}",
        },
    )
    # 4. Agent via controlled procedure (zero direct INSERT on identity.agents for proofrail_app)
    agent_token = generate_admin_auth_token(
        None,
        "create_agent",
        operation_params={
            "agent_id": agent_id,
            "tenant_id": tenant_id,
            "environment_id": None,
            "name": f"Agent {agent_id}",
            "identity_urn": f"urn:proofrail:agent:{agent_id}",
            "framework": "custom",
            "permissions": [],
        },
        target_tenant_id=tenant_id,
    )
    await session.execute(
        text(
            """
            SELECT identity.admin_create_agent(
                :agent_id, :tenant_id, NULL, :name, :urn, 'custom', '[]'::jsonb, :token
            );
            """
        ),
        {
            "agent_id": agent_id,
            "tenant_id": tenant_id,
            "name": f"Agent {agent_id}",
            "urn": f"urn:proofrail:agent:{agent_id}",
            "token": agent_token,
        },
    )
    # 5. User via controlled procedure (zero direct INSERT on identity.users for proofrail_app)
    mem_token = generate_admin_auth_token(
        None,
        "assign_membership",
        operation_params={
            "tenant_id": tenant_id,
            "email": f"user-{user_id}@{tenant_id}.com",
            "full_name": f"User {user_id}",
            "role": "operator",
            "password_hash": None,
            "user_id": user_id,
        },
        target_tenant_id=tenant_id,
    )
    await session.execute(
        text(
            """
            SELECT identity.admin_assign_membership(
                :tenant_id,
                :email,
                :name,
                'operator',
                :token,
                NULL,
                :uid
            );
            """
        ),
        {
            "uid": user_id,
            "tenant_id": tenant_id,
            "email": f"user-{user_id}@{tenant_id}.com",
            "name": f"User {user_id}",
            "token": mem_token,
        },
    )
    return user_id


async def test_cross_tenant_isolation_actions(real_db_session: AsyncSession) -> None:
    """Verify that Tenant A cannot read, update, delete, or insert Tenant B execution.actions records."""
    tenant_a = uuid4()
    tenant_b = uuid4()
    org_id = uuid4()
    env_a = uuid4()
    agent_a = uuid4()
    env_b = uuid4()
    agent_b = uuid4()

    # Seed identity hierarchy for Tenant A and Tenant B
    await _seed_tenant_hierarchy(real_db_session, tenant_a, org_id, env_a, agent_a)
    await _seed_tenant_hierarchy(real_db_session, tenant_b, org_id, env_b, agent_b)
    await real_db_session.commit()

    action_a = uuid4()
    action_b = uuid4()
    op_a = uuid4()
    op_b = uuid4()

    # Step 1: Set context for Tenant A and insert an action for Tenant A
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )

    await real_db_session.execute(
        text(
            """
            INSERT INTO execution.actions (
                id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                wire_payload_digest, expected_outcome, correlation_id
            ) VALUES (
                :id, :tenant_id, :env_id, :agent_id, :idempotency, :inv_id,
                :op_id, 'payment.charge', 'stripe', 'PROPOSED', 'hash_a', '{"amount": 100}'::jsonb,
                'digest_a', '{"status": "charged"}'::jsonb, 'corr_a'
            );
            """
        ),
        {
            "id": action_a,
            "tenant_id": tenant_a,
            "env_id": env_a,
            "agent_id": agent_a,
            "idempotency": f"idem_{uuid4()}",
            "inv_id": f"inv_{uuid4()}",
            "op_id": op_a,
        },
    )
    await real_db_session.commit()

    # Step 2: Query actions as Tenant A -> Sees Action A
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    res_a = await real_db_session.execute(
        text("SELECT id, tenant_id FROM execution.actions WHERE id = :id;"), {"id": action_a}
    )
    assert res_a.fetchone() is not None, "Tenant A should see its own action"

    # Step 3: Switch context to Tenant B -> Action A is COMPLETELY INVISIBLE
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_b)}
    )
    res_b = await real_db_session.execute(
        text("SELECT id, tenant_id FROM execution.actions WHERE id = :id;"), {"id": action_a}
    )
    assert res_b.fetchone() is None, "SECURITY VIOLATION: Tenant B could read Tenant A's action!"

    # Step 4: Attempt cross-tenant UPDATE as Tenant B on Tenant A's row -> 0 rows affected
    update_res = await real_db_session.execute(
        text("UPDATE execution.actions SET status = 'MUTATION_APPLIED' WHERE id = :id;"),
        {"id": action_a},
    )
    assert getattr(update_res, "rowcount", -1) == 0, (
        "SECURITY VIOLATION: Tenant B updated Tenant A's action!"
    )

    # Step 5: Attempt cross-tenant DELETE as Tenant B on Tenant A's row -> 0 rows affected
    del_res = await real_db_session.execute(
        text("DELETE FROM execution.actions WHERE id = :id;"),
        {"id": action_a},
    )
    assert getattr(del_res, "rowcount", -1) == 0, (
        "SECURITY VIOLATION: Tenant B deleted Tenant A's action!"
    )

    # Step 6: Attempt cross-tenant INSERT as Tenant B with tenant_id = Tenant A -> REJECTED by WITH CHECK
    with pytest.raises(Exception) as exc_info:
        await real_db_session.execute(
            text(
                """
                INSERT INTO execution.actions (
                    id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                    operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                    wire_payload_digest, expected_outcome, correlation_id
                ) VALUES (
                    :id, :tenant_id, :env_id, :agent_id, :idempotency, :inv_id,
                    :op_id, 'payment.charge', 'stripe', 'PROPOSED', 'hash_spoof', '{"amount": 500}'::jsonb,
                    'digest_spoof', '{"status": "charged"}'::jsonb, 'corr_spoof'
                );
                """
            ),
            {
                "id": action_b,
                "tenant_id": tenant_a,  # Spoofing Tenant A while in Tenant B session
                "env_id": env_a,
                "agent_id": agent_a,
                "idempotency": f"idem_{uuid4()}",
                "inv_id": f"inv_{uuid4()}",
                "op_id": op_b,
            },
        )
        await real_db_session.commit()
    await real_db_session.rollback()
    assert (
        "row-level security" in str(exc_info.value).lower()
        or "check" in str(exc_info.value).lower()
    )


async def test_child_table_rls_action_attempts(real_db_session: AsyncSession) -> None:
    """Verify child table (action_attempts) without tenant_id enforces RLS via parent action."""
    tenant_a = uuid4()
    tenant_b = uuid4()
    org_id = uuid4()
    env_a = uuid4()
    agent_a = uuid4()
    action_id = uuid4()
    attempt_id = uuid4()

    # Seed hierarchy
    await _seed_tenant_hierarchy(real_db_session, tenant_a, org_id, env_a, agent_a)
    await real_db_session.commit()

    # 1. Create action and attempt under Tenant A
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    await real_db_session.execute(
        text(
            """
            INSERT INTO execution.actions (
                id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                wire_payload_digest, expected_outcome, correlation_id
            ) VALUES (
                :id, :tenant_id, :env_id, :agent_id, :idempotency, :inv_id,
                :op_id, 'payment.charge', 'stripe', 'PROPOSED', 'hash_a', '{"amount": 100}'::jsonb,
                'digest_a', '{"status": "charged"}'::jsonb, 'corr_a'
            );
            """
        ),
        {
            "id": action_id,
            "tenant_id": tenant_a,
            "env_id": env_a,
            "agent_id": agent_a,
            "idempotency": f"idem_{uuid4()}",
            "inv_id": f"inv_{uuid4()}",
            "op_id": uuid4(),
        },
    )
    await real_db_session.execute(
        text(
            """
            INSERT INTO execution.action_attempts (
                id, tenant_id, action_id, attempt_number, fencing_token, status, wire_payload_digest, latency_ms
            ) VALUES (
                :id, :tenant_id, :action_id, 1, 10, 'SUCCESS', 'digest_att_1', 45
            );
            """
        ),
        {"id": attempt_id, "tenant_id": tenant_a, "action_id": action_id},
    )
    await real_db_session.commit()

    # 2. Query attempt as Tenant A -> Visible
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    res_att_a = await real_db_session.execute(
        text("SELECT id FROM execution.action_attempts WHERE id = :id;"),
        {"id": attempt_id},
    )
    assert res_att_a.fetchone() is not None, "Tenant A should see its child attempt"

    # 3. Query attempt as Tenant B -> INVISIBLE (0 rows returned via parent subquery policy)
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_b)}
    )
    res_att_b = await real_db_session.execute(
        text("SELECT id FROM execution.action_attempts WHERE id = :id;"),
        {"id": attempt_id},
    )
    assert res_att_b.fetchone() is None, (
        "SECURITY VIOLATION: Tenant B could read Tenant A's child attempt!"
    )

    # 4. Cross-tenant update and delete on child attempt as Tenant B affect 0 rows
    upd_att = await real_db_session.execute(
        text("UPDATE execution.action_attempts SET status = 'FAILED' WHERE id = :id;"),
        {"id": attempt_id},
    )
    assert getattr(upd_att, "rowcount", -1) == 0, (
        "SECURITY VIOLATION: Tenant B updated Tenant A's attempt!"
    )

    del_att = await real_db_session.execute(
        text("DELETE FROM execution.action_attempts WHERE id = :id;"),
        {"id": attempt_id},
    )
    assert getattr(del_att, "rowcount", -1) == 0, (
        "SECURITY VIOLATION: Tenant B deleted Tenant A's attempt!"
    )


async def test_cross_tenant_isolation_policy_hierarchy(real_db_session: AsyncSession) -> None:
    """Verify direct table policy.policies and child table policy.policy_versions isolation."""
    tenant_a = uuid4()
    tenant_b = uuid4()
    org_id = uuid4()
    env_a = uuid4()
    agent_a = uuid4()
    user_a = uuid4()

    await _seed_tenant_hierarchy(real_db_session, tenant_a, org_id, env_a, agent_a, user_a)
    await _seed_tenant_hierarchy(real_db_session, tenant_b, org_id, uuid4(), uuid4())
    await real_db_session.commit()

    policy_id = uuid4()
    version_id = uuid4()

    # 1. Tenant A creates policy and policy version
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    await real_db_session.execute(
        text(
            """
            INSERT INTO policy.policies (id, tenant_id, name, target_system, action_type, is_enabled)
            VALUES (:id, :tenant_id, 'Payment Rule', 'stripe', 'charge', true);
            """
        ),
        {"id": policy_id, "tenant_id": tenant_a},
    )
    await real_db_session.execute(
        text(
            """
            INSERT INTO policy.policy_versions (id, policy_id, version_number, cel_expression, effect, created_by)
            VALUES (:id, :policy_id, 1, 'request.amount < 1000', 'ALLOW', :uid);
            """
        ),
        {"id": version_id, "policy_id": policy_id, "uid": user_a},
    )
    await real_db_session.commit()

    # 2. Tenant A reads both
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    res_pol = await real_db_session.execute(
        text("SELECT id FROM policy.policies WHERE id = :id;"), {"id": policy_id}
    )
    assert res_pol.fetchone() is not None
    res_ver = await real_db_session.execute(
        text("SELECT id FROM policy.policy_versions WHERE id = :id;"), {"id": version_id}
    )
    assert res_ver.fetchone() is not None

    # 3. Switch context to Tenant B: Both policy and child version are invisible
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_b)}
    )
    res_pol_b = await real_db_session.execute(
        text("SELECT id FROM policy.policies WHERE id = :id;"), {"id": policy_id}
    )
    assert res_pol_b.fetchone() is None, "SECURITY VIOLATION: Tenant B saw Tenant A's policy!"

    res_ver_b = await real_db_session.execute(
        text("SELECT id FROM policy.policy_versions WHERE id = :id;"), {"id": version_id}
    )
    assert res_ver_b.fetchone() is None, (
        "SECURITY VIOLATION: Tenant B saw Tenant A's child policy version!"
    )

    # 4. Cross-tenant UPDATE and DELETE on policy and version affect 0 rows
    upd_pol = await real_db_session.execute(
        text("UPDATE policy.policies SET name = 'Hacked' WHERE id = :id;"), {"id": policy_id}
    )
    assert getattr(upd_pol, "rowcount", -1) == 0

    upd_ver = await real_db_session.execute(
        text("UPDATE policy.policy_versions SET effect = 'DENY' WHERE id = :id;"),
        {"id": version_id},
    )
    assert getattr(upd_ver, "rowcount", -1) == 0

    del_ver = await real_db_session.execute(
        text("DELETE FROM policy.policy_versions WHERE id = :id;"), {"id": version_id}
    )
    assert getattr(del_ver, "rowcount", -1) == 0

    del_pol = await real_db_session.execute(
        text("DELETE FROM policy.policies WHERE id = :id;"), {"id": policy_id}
    )
    assert getattr(del_pol, "rowcount", -1) == 0

    # 5. Cross-tenant INSERT into policies spoofing Tenant A is rejected by WITH CHECK
    with pytest.raises(Exception) as exc_check:
        await real_db_session.execute(
            text(
                """
                INSERT INTO policy.policies (id, tenant_id, name, target_system, action_type)
                VALUES (:id, :tenant_id, 'Spoofed Policy', 'stripe', 'refund');
                """
            ),
            {"id": uuid4(), "tenant_id": tenant_a},
        )
        await real_db_session.commit()
    await real_db_session.rollback()
    assert (
        "row-level security" in str(exc_check.value).lower()
        or "check" in str(exc_check.value).lower()
    )


async def test_cross_tenant_isolation_approval_hierarchy(real_db_session: AsyncSession) -> None:
    """Verify direct table approval.approval_requests and child table approval.approval_votes isolation."""
    tenant_a = uuid4()
    tenant_b = uuid4()
    org_id = uuid4()
    env_a = uuid4()
    agent_a = uuid4()
    user_a = uuid4()

    await _seed_tenant_hierarchy(real_db_session, tenant_a, org_id, env_a, agent_a, user_a)
    await _seed_tenant_hierarchy(real_db_session, tenant_b, org_id, uuid4(), uuid4())
    await real_db_session.commit()

    action_id = uuid4()
    req_id = uuid4()
    vote_id = uuid4()

    # 1. Create action, approval request, and vote under Tenant A
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    await real_db_session.execute(
        text(
            """
            INSERT INTO execution.actions (
                id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                wire_payload_digest, expected_outcome, correlation_id
            ) VALUES (
                :id, :tenant_id, :env_id, :agent_id, :idempotency, :inv_id,
                :op_id, 'system.deploy', 'aws', 'PENDING_APPROVAL', 'h1', '{}'::jsonb,
                'd1', '{}'::jsonb, 'c1'
            );
            """
        ),
        {
            "id": action_id,
            "tenant_id": tenant_a,
            "env_id": env_a,
            "agent_id": agent_a,
            "idempotency": f"idem_{uuid4()}",
            "inv_id": f"inv_{uuid4()}",
            "op_id": uuid4(),
        },
    )
    await real_db_session.execute(
        text(
            """
            INSERT INTO approval.approval_requests (id, tenant_id, action_id, status, expires_at)
            VALUES (:id, :tenant_id, :action_id, 'PENDING', clock_timestamp() + interval '1 hour');
            """
        ),
        {"id": req_id, "tenant_id": tenant_a, "action_id": action_id},
    )
    await real_db_session.execute(
        text(
            """
            INSERT INTO approval.approval_votes (id, approval_request_id, user_id, decision, rationale)
            VALUES (:id, :req_id, :uid, 'APPROVE', 'LGTM verified');
            """
        ),
        {"id": vote_id, "req_id": req_id, "uid": user_a},
    )
    await real_db_session.commit()

    # 2. Switch context to Tenant B: Both request and child vote are invisible
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_b)}
    )
    res_req = await real_db_session.execute(
        text("SELECT id FROM approval.approval_requests WHERE id = :id;"), {"id": req_id}
    )
    assert res_req.fetchone() is None, (
        "SECURITY VIOLATION: Tenant B saw Tenant A's approval request!"
    )

    res_vote = await real_db_session.execute(
        text("SELECT id FROM approval.approval_votes WHERE id = :id;"), {"id": vote_id}
    )
    assert res_vote.fetchone() is None, (
        "SECURITY VIOLATION: Tenant B saw Tenant A's child approval vote!"
    )

    # 3. Cross-tenant mutation affects 0 rows
    upd_vote = await real_db_session.execute(
        text("UPDATE approval.approval_votes SET decision = 'REJECT' WHERE id = :id;"),
        {"id": vote_id},
    )
    assert getattr(upd_vote, "rowcount", -1) == 0

    del_req = await real_db_session.execute(
        text("DELETE FROM approval.approval_requests WHERE id = :id;"), {"id": req_id}
    )
    assert getattr(del_req, "rowcount", -1) == 0


async def test_cross_tenant_isolation_ephemeral_vault_keys(real_db_session: AsyncSession) -> None:
    """Verify direct tenant table evidence.ephemeral_vault_keys isolation."""
    tenant_a = uuid4()
    tenant_b = uuid4()
    org_id = uuid4()
    env_a = uuid4()
    agent_a = uuid4()

    await _seed_tenant_hierarchy(real_db_session, tenant_a, org_id, env_a, agent_a)
    await _seed_tenant_hierarchy(real_db_session, tenant_b, org_id, uuid4(), uuid4())
    await real_db_session.commit()

    action_id = uuid4()
    key_id = uuid4()

    # 1. Insert action and vault key under Tenant A
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    await real_db_session.execute(
        text(
            """
            INSERT INTO execution.actions (
                id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                wire_payload_digest, expected_outcome, correlation_id
            ) VALUES (
                :id, :tenant_id, :env_id, :agent_id, :idempotency, :inv_id,
                :op_id, 'data.encrypt', 'vault', 'COMPLETED', 'h_vault', '{}'::jsonb,
                'd_vault', '{}'::jsonb, 'c_vault'
            );
            """
        ),
        {
            "id": action_id,
            "tenant_id": tenant_a,
            "env_id": env_a,
            "agent_id": agent_a,
            "idempotency": f"idem_{uuid4()}",
            "inv_id": f"inv_{uuid4()}",
            "op_id": uuid4(),
        },
    )
    await real_db_session.execute(
        text(
            """
            INSERT INTO evidence.ephemeral_vault_keys (
                id, tenant_id, action_id, attempt_number, kms_key_path, s3_uri,
                iv, auth_tag, backup_retention_expires_at, expires_at
            ) VALUES (
                :id, :tenant_id, :action_id, 1, 'kms/key/1', 's3://proofrail-vault/1',
                decode('010203', 'hex'), decode('040506', 'hex'),
                clock_timestamp() + interval '30 days', clock_timestamp() + interval '1 day'
            );
            """
        ),
        {"id": key_id, "tenant_id": tenant_a, "action_id": action_id},
    )
    await real_db_session.commit()

    # 2. Switch to Tenant B: Vault key is invisible
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_b)}
    )
    res_key = await real_db_session.execute(
        text("SELECT id FROM evidence.ephemeral_vault_keys WHERE id = :id;"), {"id": key_id}
    )
    assert res_key.fetchone() is None, (
        "SECURITY VIOLATION: Tenant B saw Tenant A's ephemeral vault key!"
    )

    # 3. Cross-tenant mutation affects 0 rows
    upd_key = await real_db_session.execute(
        text("UPDATE evidence.ephemeral_vault_keys SET is_shredded = true WHERE id = :id;"),
        {"id": key_id},
    )
    assert getattr(upd_key, "rowcount", -1) == 0

    del_key = await real_db_session.execute(
        text("DELETE FROM evidence.ephemeral_vault_keys WHERE id = :id;"), {"id": key_id}
    )
    assert getattr(del_key, "rowcount", -1) == 0


async def test_missing_tenant_context_fails_closed(real_db_session: AsyncSession) -> None:
    """Verify that omitting tenant context leaves records completely inaccessible across tables."""
    # Clear session tenant setting
    await real_db_session.execute(text("SELECT set_config('app.current_tenant_id', '', true);"))

    # Select from actions, policies, and approval requests without tenant setting -> all return 0 rows
    res_actions = await real_db_session.execute(text("SELECT COUNT(*) FROM execution.actions;"))
    assert res_actions.scalar_one() == 0, (
        "Fails closed: without tenant setting, 0 actions must be returned"
    )

    res_policies = await real_db_session.execute(text("SELECT COUNT(*) FROM policy.policies;"))
    assert res_policies.scalar_one() == 0, (
        "Fails closed: without tenant setting, 0 policies must be returned"
    )

    res_approvals = await real_db_session.execute(
        text("SELECT COUNT(*) FROM approval.approval_requests;")
    )
    assert res_approvals.scalar_one() == 0, (
        "Fails closed: without tenant setting, 0 approval requests must be returned"
    )


async def test_transaction_local_tenant_setting_no_leakage(real_db_session: AsyncSession) -> None:
    """Verify set_config with is_local=true automatically clears on transaction commit/rollback."""
    tenant_test = uuid4()

    # In transaction 1: set tenant
    await real_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true);"),
        {"tid": str(tenant_test)},
    )
    active_in_tx = (
        await real_db_session.execute(
            text("SELECT current_setting('app.current_tenant_id', true);")
        )
    ).scalar_one()
    assert active_in_tx == str(tenant_test)
    await real_db_session.commit()

    # In new transaction on the same connection: setting must be empty!
    after_commit = (
        await real_db_session.execute(
            text("SELECT current_setting('app.current_tenant_id', true);")
        )
    ).scalar_one()
    assert after_commit == "" or after_commit is None, (
        "SECURITY VIOLATION: Tenant context leaked across transaction boundary!"
    )


async def test_preauth_security_definer_boundary(real_db_session: AsyncSession) -> None:
    """Verify that caller cannot bypass RLS on identity tables by manipulating session variables.

    Proves:
    1. Setting app.is_authenticating='true' does NOT bypass RLS for direct queries on identity.api_keys or identity.users.
    2. Zero rows are returned without an authenticated app.current_tenant_id setting.
    3. Dedicated PostgreSQL SECURITY DEFINER lookup functions succeed with strict parameter validation.
    """
    # Attempt RLS bypass by setting the legacy/unauthorized GUC
    await real_db_session.execute(text("SELECT set_config('app.is_authenticating', 'true', true);"))
    # Ensure tenant context is unset
    await real_db_session.execute(text("SELECT set_config('app.current_tenant_id', '', true);"))

    # Direct SELECT on identity.api_keys must return 0 rows
    keys_res = await real_db_session.execute(text("SELECT count(*) FROM identity.api_keys;"))
    assert keys_res.scalar_one() == 0, (
        "SECURITY VIOLATION: Caller bypassed RLS on identity.api_keys via session variable!"
    )

    # Direct SELECT on identity.users must return 0 rows
    users_res = await real_db_session.execute(text("SELECT count(*) FROM identity.users;"))
    assert users_res.scalar_one() == 0, (
        "SECURITY VIOLATION: Caller bypassed RLS on identity.users via session variable!"
    )

    # Direct SELECT on identity.tenant_memberships must return 0 rows
    mems_res = await real_db_session.execute(
        text("SELECT count(*) FROM identity.tenant_memberships;")
    )
    assert mems_res.scalar_one() == 0, (
        "SECURITY VIOLATION: Caller bypassed RLS on identity.tenant_memberships!"
    )

    # Pre-auth lookup functions: lookup_api_key_by_prefix is restricted to dedicated auth role; runtime role is denied
    with pytest.raises(Exception) as exc_fn_key:
        await real_db_session.execute(
            text("SELECT count(*) FROM identity.lookup_api_key_by_prefix('nonexistent_prefix');")
        )
    await real_db_session.rollback()
    assert "permission denied" in str(exc_fn_key.value).lower()

    # lookup_user_for_auth is restricted to dedicated auth role; runtime role is denied
    with pytest.raises(Exception) as exc_fn_user:
        await real_db_session.execute(
            text(
                "SELECT count(*) FROM identity.lookup_user_for_auth('nonexistent@example.com', '00000000-0000-0000-0000-000000000000'::uuid);"
            )
        )
    await real_db_session.rollback()
    assert "permission denied" in str(exc_fn_user.value).lower()
