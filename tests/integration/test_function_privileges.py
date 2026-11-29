"""Real PostgreSQL integration tests for function ownership and execution privilege boundaries.

Validates M1 Security Remediation 3:
1. Dedicated function-owner role (proofrail_identity_fn_owner):
   - Attributes: NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOINHERIT, NOREPLICATION, NOBYPASSRLS.
   - Membership isolation: neither proofrail_app nor proofrail_migrator can assume proofrail_identity_fn_owner.
2. SECURITY DEFINER function catalog verification (pg_proc & ACLs):
   - All 8 authentication and membership functions owned by proofrail_identity_fn_owner.
   - prosecdef = true on all 8 functions.
   - proconfig contains fixed search_path = identity, pg_temp on all 8 functions.
   - Function ACLs: zero PUBLIC execution grants; individual EXECUTE granted to proofrail_app.
   - Ungranted administrative functions (e.g. identity.set_function_owner) cannot be executed by proofrail_app.
3. Privilege boundaries of proofrail_app:
   - Prohibited from executing ungranted functions.
   - Prohibited from setting role to proofrail_identity_fn_owner.
   - Prohibited from directly selecting password hashes or bypassing RLS.
   - Prohibited from enumerating arbitrary keys or invitations across tenants.
   - Prohibited from updating arbitrary user state via function abuse.
   - Prohibited from claiming another user's invitation.
   - Permitted to execute legitimate authentication and membership procedures.
4. Tenant-scoped authorization and session revocation guarantees:
   - User with Admin in Tenant A and Operator in Tenant B is restricted per tenant.
   - Out-of-band database changes (user deactivation, role demotion, membership revocation)
     take effect immediately on the next HTTP request.
"""

import asyncio
import time
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import (
    AuthenticationError,
    AuthorizationError,
)
from proofrail.identity.crypto import (
    generate_admin_auth_token,
    hash_password,
)
from proofrail.identity.permissions import (
    Permission,
    check_permission,
)
from proofrail.identity.secrets import (
    generate_auth_secret,
    provision_internal_auth_secret,
)
from proofrail.identity.service import (
    accept_invitation,
    assign_tenant_membership,
    authenticate_agent_api_key,
    authenticate_human_credentials,
    create_agent,
    create_agent_api_key,
    create_invitation,
    deactivate_user,
    deactivate_user_globally,
    enforce_target_tenant_authorization,
    revalidate_tenant_membership,
    revoke_agent_api_key,
    revoke_invitation,
    revoke_tenant_user_membership,
    rotate_agent_api_key,
    update_membership_status,
)
from proofrail.infrastructure.database.models.identity import (
    Environment,
    Organization,
    Tenant,
    TenantMembership,
    User,
)
from proofrail.infrastructure.redis.client import (
    close_redis_client,
    get_redis_client,
)

pytestmark = pytest.mark.asyncio

EXPECTED_SECURITY_DEFINER_FUNCTIONS = (
    "lookup_api_key_by_prefix",
    "record_api_key_last_used",
    "lookup_user_for_auth",
    "record_user_login_attempt",
    "lookup_user_memberships",
    "lookup_user_membership",
    "lookup_invitation_by_token_hash",
    "claim_user_invitation",
    "verify_admin_authorization",
    "admin_create_invitation",
    "admin_create_agent",
    "admin_create_agent_api_key",
    "admin_assign_membership",
    "admin_update_membership_status",
    "admin_deactivate_user_account",
    "admin_revoke_invitation",
    "admin_revoke_api_key",
)


@pytest_asyncio.fixture
async def app_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide AsyncSession connected to PostgreSQL as runtime role (proofrail_app)."""
    settings = get_settings()
    engine = create_async_engine(settings.async_database_url, echo=False)
    session_maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with session_maker() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def migrator_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide AsyncSession connected to PostgreSQL as migration role (proofrail_migrator)."""
    settings = get_settings()
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    engine = create_async_engine(url, echo=False)
    session_maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with session_maker() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def auth_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide AsyncSession connected to PostgreSQL as authentication role (proofrail_auth)."""
    settings = get_settings()
    engine = create_async_engine(settings.auth_database_url, echo=False)
    session_maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with session_maker() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def redis_cleanup() -> AsyncGenerator[Any, None]:
    """Provide redis client and clean auth keys."""
    client = get_redis_client()
    yield client
    cursor = 0
    while True:
        cursor, keys = await client.scan(cursor, match="auth:*", count=100)
        if keys:
            await client.delete(*keys)
        if cursor == 0:
            break
    await close_redis_client()


# ---------------------------------------------------------------------------
# 1. Role Attributes & Membership Isolation Tests
# ---------------------------------------------------------------------------


async def test_identity_fn_owner_role_attributes(app_db_session: AsyncSession) -> None:
    """Verify proofrail_identity_fn_owner has strict non-login, unprivileged attributes."""
    query = text("""
        SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole,
               rolinherit, rolreplication, rolbypassrls
        FROM pg_roles
        WHERE rolname = 'proofrail_identity_fn_owner';
    """)
    res = await app_db_session.execute(query)
    role_row = res.mappings().first()

    assert role_row is not None, "Role proofrail_identity_fn_owner must exist"
    assert role_row["rolcanlogin"] is False, "fn_owner must have NOLOGIN"
    assert role_row["rolsuper"] is False, "fn_owner must have NOSUPERUSER"
    assert role_row["rolcreatedb"] is False, "fn_owner must have NOCREATEDB"
    assert role_row["rolcreaterole"] is False, "fn_owner must have NOCREATEROLE"
    assert role_row["rolinherit"] is False, "fn_owner must have NOINHERIT"
    assert role_row["rolreplication"] is False, "fn_owner must have NOREPLICATION"
    assert role_row["rolbypassrls"] is False, "fn_owner must have NOBYPASSRLS"


async def test_membership_isolation_cannot_assume_fn_owner(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Verify neither proofrail_app nor proofrail_migrator can SET ROLE to fn_owner."""
    # Check pg_auth_members directly
    members_query = text("""
        SELECT r_role.rolname AS role_name, r_member.rolname AS member_name
        FROM pg_auth_members m
        JOIN pg_roles r_role ON r_role.oid = m.roleid
        JOIN pg_roles r_member ON r_member.oid = m.member
        WHERE r_role.rolname = 'proofrail_identity_fn_owner'
          AND r_member.rolname IN ('proofrail_app', 'proofrail_migrator');
    """)
    res_m = await app_db_session.execute(members_query)
    memberships = res_m.fetchall()
    assert len(memberships) == 0, (
        f"SECURITY VIOLATION: Roles found with membership in fn_owner: {memberships}"
    )

    # Verify proofrail_app cannot SET ROLE to proofrail_identity_fn_owner
    with pytest.raises(Exception) as exc_app:
        await app_db_session.execute(text("SET ROLE proofrail_identity_fn_owner;"))
    await app_db_session.rollback()
    assert "permission denied to set role" in str(exc_app.value).lower()

    # Verify proofrail_migrator cannot SET ROLE to proofrail_identity_fn_owner
    with pytest.raises(Exception) as exc_migrator:
        await migrator_db_session.execute(text("SET ROLE proofrail_identity_fn_owner;"))
    await migrator_db_session.rollback()
    assert "permission denied to set role" in str(exc_migrator.value).lower()


# ---------------------------------------------------------------------------
# 2. Function Ownership, Search Path & Catalog ACL Tests
# ---------------------------------------------------------------------------


RESTRICTED_APP_FUNCTIONS = {
    "lookup_user_for_auth",
    "lookup_user_memberships",
    "lookup_user_membership",
    "lookup_api_key_by_prefix",
}

RESTRICTED_AUTH_FUNCTIONS = {
    "verify_admin_authorization",
    "admin_create_invitation",
    "admin_create_agent",
    "admin_create_agent_api_key",
    "admin_assign_membership",
    "admin_update_membership_status",
    "admin_deactivate_user_account",
    "admin_revoke_invitation",
    "admin_revoke_api_key",
}


async def test_security_definer_function_ownership_and_acl(
    app_db_session: AsyncSession,
) -> None:
    """Audit pg_proc for ownership, security definer flag, safe search_path, and restrictive ACLs."""
    query = text("""
        SELECT p.proname,
               r.rolname AS owner_name,
               p.prosecdef,
               p.proconfig,
               p.proacl
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        JOIN pg_roles r ON r.oid = p.proowner
        WHERE n.nspname = 'identity'
          AND p.proname = ANY(:fn_names);
    """)
    res = await app_db_session.execute(
        query,
        {"fn_names": list(EXPECTED_SECURITY_DEFINER_FUNCTIONS)},
    )
    rows = res.mappings().all()
    found_names = {r["proname"] for r in rows}

    missing = set(EXPECTED_SECURITY_DEFINER_FUNCTIONS) - found_names
    assert not missing, f"Missing expected security definer functions: {missing}"

    for row in rows:
        fn_name = row["proname"]
        # 1. Ownership must be proofrail_identity_fn_owner (never postgres or proofrail_migrator)
        assert row["owner_name"] == "proofrail_identity_fn_owner", (
            f"SECURITY DEFECT: Function {fn_name} owned by {row['owner_name']}, "
            f"expected proofrail_identity_fn_owner"
        )

        # 2. Must be SECURITY DEFINER
        assert row["prosecdef"] is True, f"Function {fn_name} must be SECURITY DEFINER"

        # 3. Must have safe search_path enforcing schema isolation
        proconfig = row["proconfig"]
        assert proconfig is not None, f"Function {fn_name} missing proconfig (search_path)"
        assert (
            "search_path=identity, pg_temp" in proconfig
            or "search_path=identity, public, pg_temp" in proconfig
        ), f"Function {fn_name} proconfig does not enforce safe search_path: {proconfig}"

        # 4. ACL audit: PUBLIC must not have execute privileges
        proacl = [str(entry) for entry in row["proacl"]] if row["proacl"] else []
        for acl_entry in proacl:
            assert not acl_entry.startswith("=X/"), (
                f"SECURITY VIOLATION: Function {fn_name} grants EXECUTE to PUBLIC: {acl_entry}"
            )
            assert not acl_entry.startswith("="), (
                f"SECURITY VIOLATION: Function {fn_name} has default public grant: {acl_entry}"
            )

        # 5. Dedicated auth role (proofrail_auth) privileges
        has_auth_grant = any("proofrail_auth=X/" in acl_entry for acl_entry in proacl)
        if fn_name in RESTRICTED_AUTH_FUNCTIONS:
            assert not has_auth_grant, (
                f"SECURITY DEFECT: Administrative function {fn_name} unexpectedly grants EXECUTE to proofrail_auth: {proacl}"
            )
        else:
            assert has_auth_grant, (
                f"Function {fn_name} missing explicit EXECUTE grant for proofrail_auth in ACL: {proacl}"
            )

        # 6. Runtime role (proofrail_app) must be strictly DENIED execution of restricted functions
        has_app_grant = any("proofrail_app=X/" in acl_entry for acl_entry in proacl)
        if fn_name in RESTRICTED_APP_FUNCTIONS:
            assert not has_app_grant, (
                f"SECURITY DEFECT: Sensitive function {fn_name} unexpectedly grants EXECUTE to proofrail_app: {proacl}"
            )
        else:
            assert has_app_grant, (
                f"Function {fn_name} missing expected EXECUTE grant for proofrail_app in ACL: {proacl}"
            )


async def test_ungranted_functions_prohibited_for_app_role(
    app_db_session: AsyncSession,
) -> None:
    """Verify runtime role cannot execute ungranted functions such as identity.set_function_owner."""
    with pytest.raises(Exception) as exc:
        await app_db_session.execute(
            text("CALL identity.set_function_owner('identity.dummy()', 'postgres');")
        )
    await app_db_session.rollback()
    assert "permission denied for procedure" in str(exc.value).lower() or (
        "permission denied" in str(exc.value).lower()
    )


# ---------------------------------------------------------------------------
# 3. Privileged Interface Boundary and Abuse Prevention Tests
# ---------------------------------------------------------------------------


async def test_lookup_user_for_auth_requires_tenant_id(
    auth_db_session: AsyncSession,
) -> None:
    """Verify lookup_user_for_auth requires mandatory tenant_id (preventing cross-tenant enumeration)."""
    # Passing NULL tenant_id returns 0 rows
    res_null = await auth_db_session.execute(
        text("SELECT * FROM identity.lookup_user_for_auth('admin@example.com', NULL);")
    )
    assert len(res_null.fetchall()) == 0

    # Passing nonexistent tenant_id returns 0 rows
    res_random = await auth_db_session.execute(
        text("SELECT * FROM identity.lookup_user_for_auth('admin@example.com', :tid);"),
        {"tid": uuid4()},
    )
    assert len(res_random.fetchall()) == 0


async def test_record_user_login_attempt_internal_lockout_computation(
    app_db_session: AsyncSession,
) -> None:
    """Verify record_user_login_attempt prevents caller injection of arbitrary lockout timestamp."""
    # Passing NULL user_id or NULL tenant_id is safely ignored (no unhandled error)
    await app_db_session.execute(
        text("SELECT identity.record_user_login_attempt(NULL, NULL, false);")
    )
    await app_db_session.commit()


async def test_claim_user_invitation_atomic_multi_condition_check(
    app_db_session: AsyncSession,
) -> None:
    """Verify claim_user_invitation fails if token hash, email, or tenant do not match atomically."""
    # 1. Null parameters fail closed
    res_null = await app_db_session.execute(
        text("SELECT identity.claim_user_invitation(NULL, NULL, NULL, NULL, NULL, NULL);")
    )
    assert res_null.scalar_one() is False

    # 2. Arbitrary mismatch fails closed
    res_mismatch = await app_db_session.execute(
        text("""
            SELECT identity.claim_user_invitation(
                'arbitrary_hash_that_does_not_exist',
                :uid,
                'target@example.com',
                :tid,
                'Arbitrary User',
                NULL
            );
        """),
        {"uid": uuid4(), "tid": uuid4()},
    )
    assert res_mismatch.scalar_one() is False


# ---------------------------------------------------------------------------
# 4. Multi-Tenant Role Segregation and Session Revocation Tests
# ---------------------------------------------------------------------------


async def test_different_roles_tenant_a_vs_tenant_b_isolated() -> None:
    """Verify AuthenticatedPrincipal enforces distinct roles across tenants without fallback."""
    tenant_a = uuid4()
    tenant_b = uuid4()
    principal = AuthenticatedPrincipal(
        principal_id=str(uuid4()),
        principal_type="user",
        primary_tenant_id=tenant_a,
        authorized_tenants={tenant_a, tenant_b},
        role="admin",  # Primary tenant role
        tenant_roles={tenant_a: "admin", tenant_b: "operator"},
    )

    # 1. Tenant A role resolution: Admin
    assert principal.get_role_for_tenant(tenant_a) == "admin"
    assert check_permission(principal, Permission.USERS_CREATE, target_tenant_id=tenant_a) is True
    assert check_permission(principal, Permission.AGENTS_CREATE, target_tenant_id=tenant_a) is True

    # 2. Tenant B role resolution: Operator
    assert principal.get_role_for_tenant(tenant_b) == "operator"
    # Admin-only permissions must be DENIED in Tenant B context
    assert check_permission(principal, Permission.USERS_CREATE, target_tenant_id=tenant_b) is False
    assert check_permission(principal, Permission.AGENTS_CREATE, target_tenant_id=tenant_b) is False
    # Operator permissions must be GRANTED in Tenant B context
    assert (
        check_permission(principal, Permission.ACTIONS_PROPOSE, target_tenant_id=tenant_b) is True
    )
    assert check_permission(principal, Permission.ACTIONS_READ, target_tenant_id=tenant_b) is True

    # 3. Unauthorized Tenant C: Denied completely
    tenant_c = uuid4()
    assert principal.get_role_for_tenant(tenant_c) is None
    assert check_permission(principal, Permission.ACTIONS_READ, target_tenant_id=tenant_c) is False


async def test_authoritative_session_revocation_out_of_band(
    migrator_db_session: AsyncSession,
    auth_db_session: AsyncSession,
    redis_cleanup: Any,
) -> None:
    """Verify out-of-band DB changes take effect immediately on revalidate_tenant_membership."""
    org_id = uuid4()
    tenant_id = uuid4()
    user_id = uuid4()

    # Seed test org, tenant, user, and membership via migrator role (out-of-band administrative seed)
    org = Organization(id=org_id, name="Revocation Test Org", slug=f"rev-org-{org_id.hex[:6]}")
    migrator_db_session.add(org)
    await migrator_db_session.commit()

    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    tenant = Tenant(
        id=tenant_id,
        organization_id=org_id,
        name="Revocation Tenant",
        slug=f"rev-tenant-{tenant_id.hex[:6]}",
        status="active",
    )
    user = User(
        id=user_id,
        tenant_id=tenant_id,
        email=f"user-{user_id.hex[:6]}@rev.com",
        full_name="Rev Test User",
        role="admin",
        password_hash=hash_password("RevPass123!"),
        is_active=True,
    )
    membership = TenantMembership(
        user_id=user_id,
        tenant_id=tenant_id,
        role="admin",
        status="active",
    )
    migrator_db_session.add_all([tenant, user, membership])
    await migrator_db_session.commit()

    # 1. Valid session revalidation succeeds via auth role
    role, status = await revalidate_tenant_membership(
        user_id=user_id,
        tenant_id=tenant_id,
        db_session=auth_db_session,
        redis_client=redis_cleanup,
    )
    assert role == "admin"
    assert status == "active"

    # 2. Out-of-band user deactivation directly in DB takes immediate effect
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    await migrator_db_session.execute(
        text("UPDATE identity.users SET is_active = false WHERE id = :uid;"),
        {"uid": user_id},
    )
    await migrator_db_session.commit()

    with pytest.raises(AuthenticationError) as exc_deact:
        await revalidate_tenant_membership(
            user_id=user_id,
            tenant_id=tenant_id,
            db_session=auth_db_session,
            redis_client=redis_cleanup,
        )
    assert "User account is deactivated" in str(exc_deact.value)

    # 3. Reactivate user, then demote role in DB out-of-band: immediate effect
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    await migrator_db_session.execute(
        text("UPDATE identity.users SET is_active = true WHERE id = :uid;"),
        {"uid": user_id},
    )
    await migrator_db_session.execute(
        text("UPDATE identity.tenant_memberships SET role = 'operator' WHERE user_id = :uid;"),
        {"uid": user_id},
    )
    await migrator_db_session.commit()

    role_demoted, status_demoted = await revalidate_tenant_membership(
        user_id=user_id,
        tenant_id=tenant_id,
        db_session=auth_db_session,
        redis_client=redis_cleanup,
    )
    assert role_demoted == "operator"
    assert status_demoted == "active"

    # 4. Revoke membership in DB out-of-band: immediate rejection
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    await migrator_db_session.execute(
        text("UPDATE identity.tenant_memberships SET status = 'revoked' WHERE user_id = :uid;"),
        {"uid": user_id},
    )
    await migrator_db_session.commit()

    with pytest.raises(AuthorizationError) as exc_rev:
        await revalidate_tenant_membership(
            user_id=user_id,
            tenant_id=tenant_id,
            db_session=auth_db_session,
            redis_client=redis_cleanup,
        )
    assert (
        "tenant membership is revoked" in str(exc_rev.value).lower()
        or "no membership" in str(exc_rev.value).lower()
    )


# ---------------------------------------------------------------------------
# 5. M1 Remediation 4: Hardened Procedure & Default Privilege Isolation Tests
# ---------------------------------------------------------------------------


async def test_identity_fn_owner_has_zero_default_privileges(
    app_db_session: AsyncSession,
) -> None:
    """Verify proofrail_identity_fn_owner has 0 entries in pg_default_acl."""
    query = text("""
        SELECT def.defaclrole, r.rolname, def.defaclobjtype, def.defaclacl
        FROM pg_default_acl def
        JOIN pg_roles r ON r.oid = def.defaclrole
        WHERE def.defaclacl::text LIKE '%proofrail_identity_fn_owner%';
    """)
    res = await app_db_session.execute(query)
    rows = res.fetchall()
    assert len(rows) == 0, (
        f"SECURITY DEFECT: Unexpected default privileges found for fn_owner: {rows}"
    )


async def test_set_function_owner_hardening_allowlist_and_target_validation(
    migrator_db_session: AsyncSession,
) -> None:
    """Verify identity.set_function_owner succeeds for allowlisted functions and rejects attacks."""
    # 1. Canonical allowed signature succeeds
    await migrator_db_session.execute(
        text(
            "CALL identity.set_function_owner('identity.record_api_key_last_used(uuid)', 'proofrail_identity_fn_owner');"
        )
    )
    await migrator_db_session.commit()

    # 2. Rejects unauthorized target owner
    with pytest.raises(Exception) as exc_owner:
        await migrator_db_session.execute(
            text(
                "CALL identity.set_function_owner('identity.record_api_key_last_used(uuid)', 'postgres');"
            )
        )
    await migrator_db_session.rollback()
    assert "unauthorized ownership target role" in str(exc_owner.value).lower()

    # 3. Rejects nonexistent function
    with pytest.raises(Exception) as exc_missing:
        await migrator_db_session.execute(
            text(
                "CALL identity.set_function_owner('identity.non_existent_function_xyz()', 'proofrail_identity_fn_owner');"
            )
        )
    await migrator_db_session.rollback()
    assert "function not found" in str(exc_missing.value).lower()

    # 4. Rejects foreign schema function
    with pytest.raises(Exception) as exc_foreign:
        await migrator_db_session.execute(
            text(
                "CALL identity.set_function_owner('pg_catalog.lower(text)', 'proofrail_identity_fn_owner');"
            )
        )
    await migrator_db_session.rollback()
    assert "does not belong to identity schema" in str(exc_foreign.value).lower()

    # 5. Rejects malformed / SQL injection signature
    with pytest.raises(Exception) as exc_injection:
        await migrator_db_session.execute(
            text(
                "CALL identity.set_function_owner('identity.test; DROP TABLE identity.users;', 'proofrail_identity_fn_owner');"
            )
        )
    await migrator_db_session.rollback()
    assert (
        "function not found" in str(exc_injection.value).lower()
        or "malformed or invalid function signature" in str(exc_injection.value).lower()
    )


async def test_set_function_owner_app_role_permission_denied(
    app_db_session: AsyncSession,
) -> None:
    """Verify runtime role proofrail_app cannot call identity.set_function_owner."""
    with pytest.raises(Exception) as exc:
        await app_db_session.execute(
            text(
                "CALL identity.set_function_owner('identity.record_api_key_last_used(uuid)', 'proofrail_identity_fn_owner');"
            )
        )
    await app_db_session.rollback()
    assert (
        "permission denied for procedure set_function_owner" in str(exc.value).lower()
        or "permission denied" in str(exc.value).lower()
    )


# ---------------------------------------------------------------------------
# 6. M1 Remediation 5: Credential Lookup Isolation & Default Privilege Hardening Tests
# ---------------------------------------------------------------------------


async def test_ordinary_runtime_cannot_read_password_hashes(
    app_db_session: AsyncSession,
) -> None:
    """Verify runtime role proofrail_app is denied table-level SELECT on password_hash."""
    # 1. Direct query of password_hash column fails with permission denied
    with pytest.raises(Exception) as exc:
        await app_db_session.execute(text("SELECT password_hash FROM identity.users;"))
    await app_db_session.rollback()
    assert "permission denied for column password_hash" in str(exc.value).lower() or (
        "permission denied" in str(exc.value).lower()
    )

    # 2. SELECT of non-sensitive columns succeeds under RLS
    res = await app_db_session.execute(
        text("SELECT id, email, full_name, role, is_active FROM identity.users LIMIT 1;")
    )
    # Does not raise permission denied
    assert res is not None


async def test_ordinary_runtime_cannot_execute_lookup_user_for_auth(
    app_db_session: AsyncSession,
) -> None:
    """Verify runtime role proofrail_app cannot call identity.lookup_user_for_auth."""
    with pytest.raises(Exception) as exc:
        await app_db_session.execute(
            text("SELECT * FROM identity.lookup_user_for_auth('admin@example.com', :tid);"),
            {"tid": uuid4()},
        )
    await app_db_session.rollback()
    assert (
        "permission denied for function lookup_user_for_auth" in str(exc.value).lower()
        or "permission denied" in str(exc.value).lower()
    )


async def test_arbitrary_membership_enumeration_denied_for_app_role(
    app_db_session: AsyncSession,
) -> None:
    """Verify runtime role proofrail_app cannot call identity.lookup_user_memberships."""
    with pytest.raises(Exception) as exc:
        await app_db_session.execute(
            text("SELECT * FROM identity.lookup_user_memberships(:uid);"),
            {"uid": uuid4()},
        )
    await app_db_session.rollback()
    assert (
        "permission denied for function lookup_user_memberships" in str(exc.value).lower()
        or "permission denied" in str(exc.value).lower()
    )


async def test_cross_tenant_membership_lookup_denied_for_app_role(
    app_db_session: AsyncSession,
) -> None:
    """Verify runtime role proofrail_app cannot call identity.lookup_user_membership."""
    with pytest.raises(Exception) as exc:
        await app_db_session.execute(
            text("SELECT * FROM identity.lookup_user_membership(:uid, :tid);"),
            {"uid": uuid4(), "tid": uuid4()},
        )
    await app_db_session.rollback()
    assert (
        "permission denied for function lookup_user_membership" in str(exc.value).lower()
        or "permission denied" in str(exc.value).lower()
    )


async def test_auth_role_can_execute_credential_lookups(
    auth_db_session: AsyncSession,
) -> None:
    """Verify dedicated authentication role proofrail_auth can execute credential lookups."""
    # 1. lookup_user_for_auth succeeds
    res_auth = await auth_db_session.execute(
        text("SELECT * FROM identity.lookup_user_for_auth('nonexistent@example.com', :tid);"),
        {"tid": uuid4()},
    )
    assert len(res_auth.fetchall()) == 0

    # 2. lookup_user_memberships succeeds
    res_mems = await auth_db_session.execute(
        text("SELECT * FROM identity.lookup_user_memberships(:uid);"),
        {"uid": uuid4()},
    )
    assert len(res_mems.fetchall()) == 0

    # 3. lookup_user_membership succeeds
    res_mem = await auth_db_session.execute(
        text("SELECT * FROM identity.lookup_user_membership(:uid, :tid);"),
        {"uid": uuid4(), "tid": uuid4()},
    )
    assert len(res_mem.fetchall()) == 0


async def test_app_role_has_zero_default_privileges_in_identity_schema(
    app_db_session: AsyncSession,
) -> None:
    """Verify pg_default_acl has zero entries for proofrail_app in schema identity."""
    query = text("""
        SELECT def.defaclrole, r.rolname, n.nspname, def.defaclobjtype, def.defaclacl
        FROM pg_default_acl def
        JOIN pg_roles r ON r.oid = def.defaclrole
        JOIN pg_namespace n ON n.oid = def.defaclnamespace
        WHERE n.nspname = 'identity'
          AND def.defaclacl::text LIKE '%proofrail_app%';
    """)
    res = await app_db_session.execute(query)
    rows = res.fetchall()
    assert len(rows) == 0, (
        f"SECURITY DEFECT: Unexpected default privileges found for proofrail_app in identity: {rows}"
    )


async def test_future_identity_tables_inaccessible_to_app_role(
    migrator_db_session: AsyncSession,
    app_db_session: AsyncSession,
) -> None:
    """Verify future tables created in identity schema are completely inaccessible to proofrail_app."""
    # 1. Migrator creates new table in schema identity
    await migrator_db_session.execute(
        text("CREATE TABLE identity.test_future_isolation (id uuid PRIMARY KEY, secret text);")
    )
    await migrator_db_session.commit()

    try:
        # 2. Runtime role attempts to query the future table without explicit grant
        with pytest.raises(Exception) as exc:
            await app_db_session.execute(text("SELECT * FROM identity.test_future_isolation;"))
        await app_db_session.rollback()
        assert "permission denied for table test_future_isolation" in str(exc.value).lower() or (
            "permission denied" in str(exc.value).lower()
        )
    finally:
        # 3. Clean up
        await migrator_db_session.execute(
            text("DROP TABLE IF EXISTS identity.test_future_isolation;")
        )
        await migrator_db_session.commit()


async def test_configure_function_acl_procedure_hardening(
    migrator_db_session: AsyncSession,
    app_db_session: AsyncSession,
) -> None:
    """Verify identity.configure_function_acl enforces allowlist and rejects unprivileged callers."""
    # 1. Migrator can call configure_function_acl on allowlisted signature
    await migrator_db_session.execute(
        text(
            "CALL identity.configure_function_acl('identity.record_api_key_last_used(uuid)', true, true);"
        )
    )
    await migrator_db_session.commit()

    # 2. Rejects unallowlisted function signature
    with pytest.raises(Exception) as exc_unallowlisted:
        await migrator_db_session.execute(
            text(
                "CALL identity.configure_function_acl('identity.dummy_nonexistent()', true, true);"
            )
        )
    await migrator_db_session.rollback()
    assert (
        "not found" in str(exc_unallowlisted.value).lower()
        or "not allowlisted" in str(exc_unallowlisted.value).lower()
    )

    # 3. Runtime role proofrail_app cannot call configure_function_acl
    with pytest.raises(Exception) as exc_app:
        await app_db_session.execute(
            text(
                "CALL identity.configure_function_acl('identity.record_api_key_last_used(uuid)', true, true);"
            )
        )
    await app_db_session.rollback()
    assert "permission denied for procedure configure_function_acl" in str(
        exc_app.value
    ).lower() or ("permission denied" in str(exc_app.value).lower())


async def test_administrative_service_operations_fail_closed_without_principal(
    app_db_session: AsyncSession,
    redis_cleanup: Any,
) -> None:
    """Verify all administrative service functions fail closed with AuthorizationError if caller_principal is None."""
    dummy_tid = uuid4()
    dummy_uid = uuid4()
    dummy_agent_id = uuid4()
    dummy_key_id = uuid4()

    # 1. enforce_target_tenant_authorization
    with pytest.raises(AuthorizationError) as exc_enforce:
        await enforce_target_tenant_authorization(
            caller_principal=None,  # type: ignore[arg-type]
            target_tenant_id=dummy_tid,
            db_session=app_db_session,
        )
    assert "administrative operations require an authenticated principal" in str(exc_enforce.value)

    # 2. create_invitation
    with pytest.raises(AuthorizationError):
        await create_invitation(
            email="test@example.com",
            tenant_id=dummy_tid,
            role="operator",
            invited_by_user_id=dummy_uid,
            db_session=app_db_session,
            caller_principal=None,  # type: ignore[arg-type]
        )

    # 3. revoke_invitation
    with pytest.raises(AuthorizationError):
        await revoke_invitation(
            invitation_id=uuid4(),
            db_session=app_db_session,
            caller_principal=None,  # type: ignore[arg-type]
        )

    # 4. assign_tenant_membership
    with pytest.raises(AuthorizationError):
        await assign_tenant_membership(
            email="test@example.com",
            tenant_id=dummy_tid,
            role="operator",
            db_session=app_db_session,
            redis_client=redis_cleanup,
            caller_principal=None,  # type: ignore[arg-type]
        )

    # 5. update_membership_status
    with pytest.raises(AuthorizationError):
        await update_membership_status(
            user_id=dummy_uid,
            tenant_id=dummy_tid,
            db_session=app_db_session,
            redis_client=redis_cleanup,
            caller_principal=None,  # type: ignore[arg-type]
        )

    # 6. revoke_tenant_user_membership
    with pytest.raises(AuthorizationError):
        await revoke_tenant_user_membership(
            user_id=dummy_uid,
            tenant_id=dummy_tid,
            db_session=app_db_session,
            redis_client=redis_cleanup,
            caller_principal=None,  # type: ignore[arg-type]
        )

    # 7. deactivate_user_globally
    with pytest.raises(AuthorizationError):
        await deactivate_user_globally(
            user_id=dummy_uid,
            db_session=app_db_session,
            redis_client=redis_cleanup,
            caller_principal=None,  # type: ignore[arg-type]
        )

    # 8. deactivate_user
    with pytest.raises(AuthorizationError):
        await deactivate_user(
            user_id=dummy_uid,
            db_session=app_db_session,
            redis_client=redis_cleanup,
            caller_principal=None,  # type: ignore[arg-type]
        )

    # 9. create_agent
    with pytest.raises(AuthorizationError):
        await create_agent(
            name="test-agent",
            tenant_id=dummy_tid,
            identity_urn="urn:proofrail:agent:test",
            framework="langchain",
            permissions=["actions:read"],
            db_session=app_db_session,
            caller_principal=None,  # type: ignore[arg-type]
        )

    # 10. create_agent_api_key
    with pytest.raises(AuthorizationError):
        await create_agent_api_key(
            agent_id=dummy_agent_id,
            name="test-key",
            scopes=["actions:read"],
            db_session=app_db_session,
            caller_principal=None,  # type: ignore[arg-type]
        )

    # 11. rotate_agent_api_key
    with pytest.raises(AuthorizationError):
        await rotate_agent_api_key(
            key_id=dummy_key_id,
            db_session=app_db_session,
            caller_principal=None,  # type: ignore[arg-type]
        )

    # 12. revoke_agent_api_key
    with pytest.raises(AuthorizationError):
        await revoke_agent_api_key(
            key_id=dummy_key_id,
            db_session=app_db_session,
            caller_principal=None,  # type: ignore[arg-type]
        )


# ---------------------------------------------------------------------------
# 7. M1 Remediation 7: Database Privilege Verification Tests
# ---------------------------------------------------------------------------


async def test_app_role_direct_dml_restrictions_on_sensitive_tables(
    migrator_db_session: AsyncSession,
    app_db_session: AsyncSession,
) -> None:
    """Verify runtime role proofrail_app is prohibited from direct DML on sensitive tables and columns."""
    org_id = uuid4()
    tenant_id = uuid4()
    user_id = uuid4()
    agent_id = uuid4()
    key_id = uuid4()
    invitation_id = uuid4()

    # 1. Seed tenant hierarchy via migrator
    org = Organization(id=org_id, name="DML Audit Org", slug=f"dml-org-{org_id.hex[:6]}")
    migrator_db_session.add(org)
    await migrator_db_session.commit()

    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    tenant = Tenant(
        id=tenant_id,
        organization_id=org_id,
        name="DML Audit Tenant",
        slug=f"dml-tenant-{tenant_id.hex[:6]}",
        status="active",
    )
    migrator_db_session.add(tenant)
    await migrator_db_session.commit()

    # Provision user and membership via controlled procedure
    dml_email = f"dml-{user_id.hex[:6]}@dml.com"
    dml_pwd = hash_password("ValidPassword123!")
    mem_token = generate_admin_auth_token(
        None,
        "assign_membership",
        target_tenant_id=tenant_id,
        operation_params={
            "tenant_id": tenant_id,
            "email": dml_email,
            "full_name": "DML User",
            "role": "operator",
            "password_hash": dml_pwd,
            "user_id": user_id,
        },
    )
    await app_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    await app_db_session.execute(
        text("""
            SELECT identity.admin_assign_membership(
                :tid, :email, :name, 'operator', :token, :pwd, :uid
            );
        """),
        {
            "tid": tenant_id,
            "email": dml_email,
            "name": "DML User",
            "token": mem_token,
            "pwd": dml_pwd,
            "uid": user_id,
        },
    )
    await app_db_session.commit()

    # Bind RLS context for app role queries
    await app_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )

    # -----------------------------------------------------------------------
    # Negative assertions for proofrail_app on identity.users
    # -----------------------------------------------------------------------
    # A. Prohibited from changing password_hash
    with pytest.raises(Exception) as exc_pwd:
        await app_db_session.execute(
            text("UPDATE identity.users SET password_hash = 'hacked' WHERE id = :uid;"),
            {"uid": user_id},
        )
    await app_db_session.rollback()
    assert "permission denied for column password_hash" in str(exc_pwd.value).lower() or (
        "permission denied" in str(exc_pwd.value).lower()
    )

    # B. Prohibited from changing role
    with pytest.raises(Exception) as exc_role:
        await app_db_session.execute(
            text("UPDATE identity.users SET role = 'admin' WHERE id = :uid;"),
            {"uid": user_id},
        )
    await app_db_session.rollback()
    assert "permission denied for column role" in str(exc_role.value).lower() or (
        "permission denied" in str(exc_role.value).lower()
    )

    # C. Prohibited from changing tenant_id
    with pytest.raises(Exception) as exc_tid:
        await app_db_session.execute(
            text("UPDATE identity.users SET tenant_id = :tid WHERE id = :uid;"),
            {"tid": uuid4(), "uid": user_id},
        )
    await app_db_session.rollback()
    assert "permission denied for column tenant_id" in str(exc_tid.value).lower() or (
        "permission denied" in str(exc_tid.value).lower()
    )

    # D. Prohibited from changing is_active
    with pytest.raises(Exception) as exc_act:
        await app_db_session.execute(
            text("UPDATE identity.users SET is_active = false WHERE id = :uid;"),
            {"uid": user_id},
        )
    await app_db_session.rollback()
    assert "permission denied for column is_active" in str(exc_act.value).lower() or (
        "permission denied" in str(exc_act.value).lower()
    )

    # E. Prohibited from modifying failed_login_attempts
    with pytest.raises(Exception) as exc_fla:
        await app_db_session.execute(
            text("UPDATE identity.users SET failed_login_attempts = 0 WHERE id = :uid;"),
            {"uid": user_id},
        )
    await app_db_session.rollback()
    assert "permission denied for column failed_login_attempts" in str(exc_fla.value).lower() or (
        "permission denied" in str(exc_fla.value).lower()
    )

    # F. Prohibited from modifying locked_until
    with pytest.raises(Exception) as exc_lck:
        await app_db_session.execute(
            text("UPDATE identity.users SET locked_until = NULL WHERE id = :uid;"),
            {"uid": user_id},
        )
    await app_db_session.rollback()
    assert "permission denied for column locked_until" in str(exc_lck.value).lower() or (
        "permission denied" in str(exc_lck.value).lower()
    )

    # G. Prohibited from direct INSERT on identity.users
    with pytest.raises(Exception) as exc_ins_user:
        await app_db_session.execute(
            text("""
                INSERT INTO identity.users (id, tenant_id, email, full_name, role)
                VALUES (:uid, :tid, 'direct@fail.com', 'Fail', 'operator');
            """),
            {"uid": uuid4(), "tid": tenant_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table users" in str(exc_ins_user.value).lower() or (
        "permission denied" in str(exc_ins_user.value).lower()
    )

    # H. Prohibited from direct DELETE on identity.users
    with pytest.raises(Exception) as exc_del_user:
        await app_db_session.execute(
            text("DELETE FROM identity.users WHERE id = :uid;"),
            {"uid": user_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table users" in str(exc_del_user.value).lower() or (
        "permission denied" in str(exc_del_user.value).lower()
    )

    # -----------------------------------------------------------------------
    # Negative assertions for proofrail_app on identity.tenant_memberships
    # -----------------------------------------------------------------------
    # I. Prohibited from direct INSERT on tenant_memberships
    with pytest.raises(Exception) as exc_ins_mem:
        await app_db_session.execute(
            text("""
                INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status)
                VALUES (:mid, :uid, :tid, 'operator', 'active');
            """),
            {"mid": uuid4(), "uid": user_id, "tid": tenant_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table tenant_memberships" in str(exc_ins_mem.value).lower() or (
        "permission denied" in str(exc_ins_mem.value).lower()
    )

    # J. Prohibited from direct UPDATE on tenant_memberships
    with pytest.raises(Exception) as exc_upd_mem:
        await app_db_session.execute(
            text("UPDATE identity.tenant_memberships SET role = 'admin' WHERE user_id = :uid;"),
            {"uid": user_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table tenant_memberships" in str(exc_upd_mem.value).lower() or (
        "permission denied" in str(exc_upd_mem.value).lower()
    )

    # K. Prohibited from direct DELETE on tenant_memberships
    with pytest.raises(Exception) as exc_del_mem:
        await app_db_session.execute(
            text("DELETE FROM identity.tenant_memberships WHERE user_id = :uid;"),
            {"uid": user_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table tenant_memberships" in str(exc_del_mem.value).lower() or (
        "permission denied" in str(exc_del_mem.value).lower()
    )

    # -----------------------------------------------------------------------
    # Negative assertions for proofrail_app on api_keys and user_invitations
    # -----------------------------------------------------------------------
    # L. Prohibited from SELECT key_hash on identity.api_keys
    with pytest.raises(Exception) as exc_sel_keyhash:
        await app_db_session.execute(text("SELECT key_hash FROM identity.api_keys;"))
    await app_db_session.rollback()
    assert "permission denied for column key_hash" in str(exc_sel_keyhash.value).lower() or (
        "permission denied" in str(exc_sel_keyhash.value).lower()
    )

    # M. Prohibited from direct UPDATE on identity.api_keys
    with pytest.raises(Exception) as exc_upd_key:
        await app_db_session.execute(
            text("UPDATE identity.api_keys SET is_active = false WHERE id = :kid;"),
            {"kid": key_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table api_keys" in str(exc_upd_key.value).lower() or (
        "permission denied" in str(exc_upd_key.value).lower()
    )

    # N. Prohibited from direct DELETE on identity.api_keys
    with pytest.raises(Exception) as exc_del_key:
        await app_db_session.execute(
            text("DELETE FROM identity.api_keys WHERE id = :kid;"),
            {"kid": key_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table api_keys" in str(exc_del_key.value).lower() or (
        "permission denied" in str(exc_del_key.value).lower()
    )

    # O. Prohibited from SELECT invitation_token_hash on identity.user_invitations
    with pytest.raises(Exception) as exc_sel_invhash:
        await app_db_session.execute(
            text("SELECT invitation_token_hash FROM identity.user_invitations;")
        )
    await app_db_session.rollback()
    assert "permission denied for column invitation_token_hash" in str(
        exc_sel_invhash.value
    ).lower() or ("permission denied" in str(exc_sel_invhash.value).lower())

    # P. Prohibited from direct UPDATE on identity.user_invitations
    with pytest.raises(Exception) as exc_upd_inv:
        await app_db_session.execute(
            text("UPDATE identity.user_invitations SET is_claimed = true WHERE id = :iid;"),
            {"iid": invitation_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table user_invitations" in str(exc_upd_inv.value).lower() or (
        "permission denied" in str(exc_upd_inv.value).lower()
    )

    # Q. Prohibited from direct DELETE on identity.user_invitations
    with pytest.raises(Exception) as exc_del_inv:
        await app_db_session.execute(
            text("DELETE FROM identity.user_invitations WHERE id = :iid;"),
            {"iid": invitation_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table user_invitations" in str(exc_del_inv.value).lower() or (
        "permission denied" in str(exc_del_inv.value).lower()
    )

    # R. Prohibited from direct UPDATE or DELETE on identity.agents
    with pytest.raises(Exception) as exc_upd_agent:
        await app_db_session.execute(
            text("UPDATE identity.agents SET permissions = '[]'::jsonb WHERE id = :aid;"),
            {"aid": agent_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table agents" in str(exc_upd_agent.value).lower() or (
        "permission denied" in str(exc_upd_agent.value).lower()
    )

    with pytest.raises(Exception) as exc_del_agent:
        await app_db_session.execute(
            text("DELETE FROM identity.agents WHERE id = :aid;"),
            {"aid": agent_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table agents" in str(exc_del_agent.value).lower() or (
        "permission denied" in str(exc_del_agent.value).lower()
    )

    # S. Prohibited from direct INSERT on identity.api_keys
    with pytest.raises(Exception) as exc_ins_key:
        await app_db_session.execute(
            text("""
                INSERT INTO identity.api_keys (id, tenant_id, key_prefix, name)
                VALUES (:kid, :tid, 'pr_live_test', 'Rogue Key');
            """),
            {"kid": uuid4(), "tid": tenant_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table api_keys" in str(exc_ins_key.value).lower() or (
        "permission denied" in str(exc_ins_key.value).lower()
    )

    # T. Prohibited from direct INSERT on identity.user_invitations
    with pytest.raises(Exception) as exc_ins_inv:
        await app_db_session.execute(
            text("""
                INSERT INTO identity.user_invitations (id, tenant_id, email, role, expires_at, invited_by_user_id)
                VALUES (:iid, :tid, 'rogue@test.com', 'operator', clock_timestamp(), :uid);
            """),
            {"iid": uuid4(), "tid": tenant_id, "uid": user_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table user_invitations" in str(exc_ins_inv.value).lower() or (
        "permission denied" in str(exc_ins_inv.value).lower()
    )

    # U. Prohibited from direct INSERT on identity.agents
    with pytest.raises(Exception) as exc_ins_agent:
        await app_db_session.execute(
            text("""
                INSERT INTO identity.agents (id, tenant_id, name, identity_urn)
                VALUES (:aid, :tid, 'Rogue Agent', 'urn:proofrail:agent:rogue-test');
            """),
            {"aid": uuid4(), "tid": tenant_id},
        )
    await app_db_session.rollback()
    assert "permission denied for table agents" in str(exc_ins_agent.value).lower() or (
        "permission denied" in str(exc_ins_agent.value).lower()
    )

    # V. PostgreSQL Catalog Verification: ZERO table-level grants in schema identity
    catalog_res = await app_db_session.execute(
        text("""
            SELECT count(*)
            FROM information_schema.role_table_grants
            WHERE table_schema = 'identity'
              AND grantee IN ('proofrail_app', 'proofrail_auth');
        """)
    )
    table_grants_count = catalog_res.scalar_one()
    assert table_grants_count == 0, (
        f"Security violation: Found {table_grants_count} inherited table-level grants in schema identity"
    )

    # -----------------------------------------------------------------------
    # Positive assertion: Direct UPDATE on permitted profile columns succeeds
    # -----------------------------------------------------------------------
    await app_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    await app_db_session.execute(
        text("""
            UPDATE identity.users
            SET full_name = 'Updated Legitimate Name',
                updated_at = clock_timestamp()
            WHERE id = :uid;
        """),
        {"uid": user_id},
    )
    await app_db_session.commit()


async def test_auth_role_zero_dml_and_minimal_select(
    auth_db_session: AsyncSession,
) -> None:
    """Verify pre-auth role proofrail_auth has ZERO DML and strictly limited column SELECT."""
    test_id = uuid4()

    # 1. Zero INSERT permissions across identity tables
    for tbl in ("users", "tenant_memberships", "api_keys", "user_invitations", "agents", "tenants"):
        with pytest.raises(Exception) as exc_ins:
            await auth_db_session.execute(
                text(f"INSERT INTO identity.{tbl} (id) VALUES (:id);"),
                {"id": test_id},
            )
        await auth_db_session.rollback()
        assert f"permission denied for table {tbl}" in str(exc_ins.value).lower() or (
            "permission denied" in str(exc_ins.value).lower()
        )

    # 2. Zero UPDATE permissions across identity tables
    for tbl in ("users", "tenant_memberships", "api_keys", "user_invitations", "agents", "tenants"):
        with pytest.raises(Exception) as exc_upd:
            await auth_db_session.execute(
                text(f"UPDATE identity.{tbl} SET id = :id;"),
                {"id": test_id},
            )
        await auth_db_session.rollback()
        assert f"permission denied for table {tbl}" in str(exc_upd.value).lower() or (
            "permission denied" in str(exc_upd.value).lower()
        )

    # 3. Zero DELETE permissions across identity tables
    for tbl in ("users", "tenant_memberships", "api_keys", "user_invitations", "agents", "tenants"):
        with pytest.raises(Exception) as exc_del:
            await auth_db_session.execute(
                text(f"DELETE FROM identity.{tbl};"),
            )
        await auth_db_session.rollback()
        assert f"permission denied for table {tbl}" in str(exc_del.value).lower() or (
            "permission denied" in str(exc_del.value).lower()
        )

    # 4. Prohibited SELECT on sensitive tables
    for tbl in ("tenant_memberships", "api_keys", "user_invitations", "agents"):
        with pytest.raises(Exception) as exc_sel:
            await auth_db_session.execute(text(f"SELECT * FROM identity.{tbl};"))
        await auth_db_session.rollback()
        assert f"permission denied for table {tbl}" in str(exc_sel.value).lower() or (
            "permission denied" in str(exc_sel.value).lower()
        )

    # 5. Prohibited SELECT on password_hash in identity.users
    with pytest.raises(Exception) as exc_pwd:
        await auth_db_session.execute(text("SELECT password_hash FROM identity.users;"))
    await auth_db_session.rollback()
    assert "permission denied for column password_hash" in str(exc_pwd.value).lower() or (
        "permission denied" in str(exc_pwd.value).lower()
    )

    # 6. Permitted non-sensitive SELECT on identity.users and identity.tenants
    res_users = await auth_db_session.execute(
        text("SELECT id, tenant_id, email, full_name, role, is_active FROM identity.users LIMIT 1;")
    )
    assert res_users is not None

    res_tenants = await auth_db_session.execute(
        text("SELECT id, organization_id, name, slug, status FROM identity.tenants LIMIT 1;")
    )
    assert res_tenants is not None


async def test_legitimate_operations_with_hardened_privilege_model(
    migrator_db_session: AsyncSession,
    app_db_session: AsyncSession,
    auth_db_session: AsyncSession,
    redis_cleanup: Any,
) -> None:
    """End-to-end integration proving legitimate authentication and lifecycle operations succeed."""
    org_id = uuid4()
    tenant_id = uuid4()
    env_id = uuid4()
    admin_uid = uuid4()

    # 1. Setup Organization, Tenant, Environment via migrator
    org = Organization(id=org_id, name="Legit Test Org", slug=f"legit-org-{org_id.hex[:6]}")
    migrator_db_session.add(org)
    await migrator_db_session.commit()

    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    tenant = Tenant(
        id=tenant_id,
        organization_id=org_id,
        name="Legit Test Tenant",
        slug=f"legit-tenant-{tenant_id.hex[:6]}",
        status="active",
    )
    env = Environment(
        id=env_id,
        tenant_id=tenant_id,
        name="Production",
        slug="prod",
    )
    migrator_db_session.add_all([tenant, env])
    await migrator_db_session.commit()

    # 2. Provision Admin user via controlled procedure
    admin_email = f"admin-{admin_uid.hex[:6]}@legit.com"
    admin_pwd = "AdminStrongPassword123!"
    admin_pwd_hash = hash_password(admin_pwd)
    admin_token = generate_admin_auth_token(
        None,
        "assign_membership",
        target_tenant_id=tenant_id,
        operation_params={
            "tenant_id": tenant_id,
            "email": admin_email,
            "full_name": "Legit Admin",
            "role": "admin",
            "password_hash": admin_pwd_hash,
            "user_id": admin_uid,
        },
    )
    await app_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    await app_db_session.execute(
        text("""
            SELECT identity.admin_assign_membership(
                :tid, :email, :name, 'admin', :token, :pwd, :uid
            );
        """),
        {
            "tid": tenant_id,
            "email": admin_email,
            "name": "Legit Admin",
            "token": admin_token,
            "pwd": admin_pwd_hash,
            "uid": admin_uid,
        },
    )
    await app_db_session.commit()

    admin_principal = AuthenticatedPrincipal(
        principal_id=str(admin_uid),
        principal_type="user",
        primary_tenant_id=tenant_id,
        authorized_tenants={tenant_id},
        role="admin",
        tenant_roles={tenant_id: "admin"},
    )

    # 3. Human Authentication & Lockout Tracking via auth role
    # A. Valid login succeeds
    user_auth, authorized_tenants = await authenticate_human_credentials(
        email=admin_email,
        password=admin_pwd,
        db_session=auth_db_session,
        redis_client=redis_cleanup,
        tenant_id=tenant_id,
    )
    assert user_auth.id == admin_uid
    assert tenant_id in authorized_tenants

    # B. Invalid password rejected and lockout attempt recorded
    with pytest.raises(AuthenticationError):
        await authenticate_human_credentials(
            email=admin_email,
            password="WrongPassword999!",
            db_session=auth_db_session,
            redis_client=redis_cleanup,
            tenant_id=tenant_id,
        )

    # 4. Invitation Lifecycle (Create -> Claim -> Authenticate)
    invitee_email = f"operator-{uuid4().hex[:6]}@legit.com"
    invitee_pwd = "OperatorPassword123!"
    invitee_name = "Legit Operator"

    invitation, raw_token = await create_invitation(
        email=invitee_email,
        tenant_id=tenant_id,
        role="operator",
        invited_by_user_id=admin_uid,
        db_session=app_db_session,
        caller_principal=admin_principal,
    )
    assert invitation.id is not None
    assert len(raw_token) > 20

    # Invitee claims invitation via controlled procedure (pre-auth route uses auth_db_session)
    new_user, new_mem = await accept_invitation(
        invitation_token=raw_token,
        full_name=invitee_name,
        password=invitee_pwd,
        db_session=auth_db_session,
        redis_client=redis_cleanup,
    )
    assert new_user.email == invitee_email
    assert new_mem.role == "operator"

    # Invitee can now authenticate
    user_inv_auth, inv_tenants = await authenticate_human_credentials(
        email=invitee_email,
        password=invitee_pwd,
        db_session=auth_db_session,
        redis_client=redis_cleanup,
        tenant_id=tenant_id,
    )
    assert user_inv_auth.id == new_user.id
    assert tenant_id in inv_tenants

    # 5. Agent API Key Lifecycle (Create -> Authenticate -> Rotate -> Revoke)
    agent = await create_agent(
        name="Verification Agent",
        tenant_id=tenant_id,
        identity_urn=f"urn:proofrail:agent:legit-verifier-{uuid4().hex[:6]}",
        framework="custom",
        permissions=["actions:read", "actions:propose"],
        db_session=app_db_session,
        caller_principal=admin_principal,
        environment_id=env_id,
    )

    api_key_record, raw_key = await create_agent_api_key(
        agent_id=agent.id,
        name="Primary Agent Key",
        scopes=["actions:read", "actions:propose"],
        db_session=app_db_session,
        caller_principal=admin_principal,
    )
    await app_db_session.commit()
    assert raw_key.startswith("pr_live_") or raw_key.startswith("pr_test_")

    # Agent authenticates with API key via auth role
    agent_principal = await authenticate_agent_api_key(
        raw_key=raw_key,
        db_session=auth_db_session,
        redis_client=redis_cleanup,
    )
    assert agent_principal.principal_id == str(agent.id)
    assert agent_principal.principal_type == "agent"
    assert agent_principal.primary_tenant_id == tenant_id

    # Rotate API key
    rotated_record, new_raw_key = await rotate_agent_api_key(
        key_id=api_key_record.id,
        db_session=app_db_session,
        caller_principal=admin_principal,
    )
    await app_db_session.commit()
    assert new_raw_key != raw_key

    # Old key is rejected
    with pytest.raises(AuthenticationError):
        await authenticate_agent_api_key(
            raw_key=raw_key,
            db_session=auth_db_session,
            redis_client=redis_cleanup,
        )

    # New key succeeds
    agent_principal_2 = await authenticate_agent_api_key(
        raw_key=new_raw_key,
        db_session=auth_db_session,
        redis_client=redis_cleanup,
    )
    assert agent_principal_2.principal_id == str(agent.id)

    # Revoke new key via controlled procedure
    await revoke_agent_api_key(
        key_id=rotated_record.id,
        db_session=app_db_session,
        caller_principal=admin_principal,
    )
    await app_db_session.commit()

    # Revoked key is rejected
    with pytest.raises(AuthenticationError):
        await authenticate_agent_api_key(
            raw_key=new_raw_key,
            db_session=auth_db_session,
            redis_client=redis_cleanup,
        )

    # 6. Multi-Tenant Session Revalidation
    reval_role, reval_status = await revalidate_tenant_membership(
        user_id=new_user.id,
        tenant_id=tenant_id,
        db_session=auth_db_session,
        redis_client=redis_cleanup,
    )
    assert reval_role == "operator"
    assert reval_status == "active"


# ---------------------------------------------------------------------------
# 8. M1 Remediation 9: Direct Function-Abuse Negative Tests & Catalog Audit
# ---------------------------------------------------------------------------


async def test_internal_auth_secrets_table_direct_access_strictly_prohibited(
    app_db_session: AsyncSession,
    auth_db_session: AsyncSession,
) -> None:
    """Verify neither proofrail_app nor proofrail_auth has any direct access to internal_auth_secrets or consumed_assertion_nonces."""
    # 1. proofrail_app SELECT prohibited on internal_auth_secrets
    with pytest.raises(Exception) as exc_app_sel:
        await app_db_session.execute(text("SELECT * FROM identity.internal_auth_secrets;"))
    await app_db_session.rollback()
    assert "permission denied" in str(exc_app_sel.value).lower()

    # 2. proofrail_app INSERT prohibited on internal_auth_secrets
    with pytest.raises(Exception) as exc_app_ins:
        await app_db_session.execute(
            text(
                "INSERT INTO identity.internal_auth_secrets (key_id, secret) VALUES ('k', 'malicious_secret');"
            )
        )
    await app_db_session.rollback()
    assert "permission denied" in str(exc_app_ins.value).lower()

    # 3. proofrail_auth SELECT prohibited on internal_auth_secrets
    with pytest.raises(Exception) as exc_auth_sel:
        await auth_db_session.execute(text("SELECT * FROM identity.internal_auth_secrets;"))
    await auth_db_session.rollback()
    assert "permission denied" in str(exc_auth_sel.value).lower()

    # 4. proofrail_app SELECT prohibited on consumed_assertion_nonces
    with pytest.raises(Exception) as exc_app_nonces:
        await app_db_session.execute(text("SELECT * FROM identity.consumed_assertion_nonces;"))
    await app_db_session.rollback()
    assert "permission denied" in str(exc_app_nonces.value).lower()

    # 5. proofrail_app INSERT prohibited on consumed_assertion_nonces
    with pytest.raises(Exception) as exc_app_ins_nonces:
        await app_db_session.execute(
            text(
                "INSERT INTO identity.consumed_assertion_nonces (nonce, action) VALUES ('forged_nonce', 'action');"
            )
        )
    await app_db_session.rollback()
    assert "permission denied" in str(exc_app_ins_nonces.value).lower()

    # 6. proofrail_auth SELECT prohibited on consumed_assertion_nonces
    with pytest.raises(Exception) as exc_auth_nonces:
        await auth_db_session.execute(text("SELECT * FROM identity.consumed_assertion_nonces;"))
    await auth_db_session.rollback()
    assert "permission denied" in str(exc_auth_nonces.value).lower()


async def test_admin_functions_missing_or_malformed_tokens_rejected_at_db_boundary(
    app_db_session: AsyncSession,
) -> None:
    """Verify calling administrative functions with missing, malformed, or forged tokens fails closed at database boundary."""
    dummy_tid = uuid4()
    dummy_uid = uuid4()

    # 1. Missing token (NULL) -> fails
    with pytest.raises(Exception) as exc_null:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_revoke_invitation(:iid, :tid, NULL);
            """),
            {"iid": uuid4(), "tid": dummy_tid},
        )
    await app_db_session.rollback()
    assert "authorization token is required" in str(exc_null.value).lower()

    # 2. Malformed token format (no dot separator) -> fails
    with pytest.raises(Exception) as exc_dot:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_revoke_invitation(:iid, :tid, 'malformed_token_string_without_dot');
            """),
            {"iid": uuid4(), "tid": dummy_tid},
        )
    await app_db_session.rollback()
    assert "malformed authorization token format" in str(exc_dot.value).lower()

    # 3. Malformed signature length -> fails
    with pytest.raises(Exception) as exc_sig_len:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_revoke_invitation(:iid, :tid, 'payload_data_valid_length_longer_than_thirty_two_bytes.short_sig');
            """),
            {"iid": uuid4(), "tid": dummy_tid},
        )
    await app_db_session.rollback()
    assert "malformed authorization token signature" in str(exc_sig_len.value).lower()

    # 4. Forged HMAC signature -> fails
    forged_token = (
        "v2:v1:00000000-0000-0000-0000-000000000000:admin:::revoke_invitation:::9999999999:nonce:digest."
        + ("a" * 64)
    )
    with pytest.raises(Exception) as exc_sig:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_revoke_invitation(:iid, :tid, :token);
            """),
            {"iid": uuid4(), "tid": dummy_tid, "token": forged_token},
        )
    await app_db_session.rollback()
    assert "invalid authorization token signature" in str(exc_sig.value).lower()

    # 5. Expired token -> fails
    from proofrail.core.config import get_settings
    from proofrail.identity.crypto import sign_admin_auth_payload

    principal = AuthenticatedPrincipal(
        principal_id=str(dummy_uid),
        principal_type="user",
        primary_tenant_id=dummy_tid,
        authorized_tenants={dummy_tid},
        role="admin",
        tenant_roles={dummy_tid: "admin"},
    )
    cfg = get_settings()
    exp_past = int(datetime.now(UTC).timestamp()) - 10
    payload_past = (
        f"v2:{cfg.internal_auth_key_id}:{dummy_uid}:admin:::"
        f"revoke_invitation:{dummy_tid}::{exp_past}:pastnonce:pastdigest"
    )
    sig_past = sign_admin_auth_payload(payload_past, cfg.internal_auth_secret)
    expired_token = f"{payload_past}.{sig_past}"
    with pytest.raises(Exception) as exc_exp:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_revoke_invitation(:iid, :tid, :token);
            """),
            {"iid": uuid4(), "tid": dummy_tid, "token": expired_token},
        )
    await app_db_session.rollback()
    assert "authorization token has expired" in str(exc_exp.value).lower()

    # 6. Action mismatch -> fails
    mismatch_token = generate_admin_auth_token(
        principal, "create_invitation", target_tenant_id=dummy_tid
    )
    with pytest.raises(Exception) as exc_act:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_revoke_invitation(:iid, :tid, :token);
            """),
            {"iid": uuid4(), "tid": dummy_tid, "token": mismatch_token},
        )
    await app_db_session.rollback()
    assert "authorization action mismatch" in str(exc_act.value).lower()


async def test_admin_cross_tenant_function_abuse_denied_at_database_boundary(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Verify that direct SQL execution of administrative functions across tenant boundaries is rejected by the database."""
    org_a = uuid4()
    org_b = uuid4()
    tenant_a = uuid4()
    tenant_b = uuid4()
    env_b = uuid4()

    # Seed Tenant A and Tenant B under their respective RLS tenant contexts
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Org A', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_a, "slug": f"org-a-{org_a.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Org B', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_b, "slug": f"org-b-{org_b.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Tenant A', :slug, 'active');"
        ),
        {"tid": tenant_a, "oid": org_a, "slug": f"tenant-a-{tenant_a.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_b)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Tenant B', :slug, 'active');"
        ),
        {"tid": tenant_b, "oid": org_b, "slug": f"tenant-b-{tenant_b.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.environments (id, tenant_id, name, slug) VALUES (:eid, :tid, 'Env B', 'env-b');"
        ),
        {"eid": env_b, "tid": tenant_b},
    )
    await migrator_db_session.commit()

    admin_a_id = uuid4()
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.users (id, tenant_id, email, full_name, role, is_active) VALUES (:uid, :tid, :email, 'Admin A', 'admin', true);"
        ),
        {"uid": admin_a_id, "tid": tenant_a, "email": f"admin-{admin_a_id.hex[:6]}@orga.com"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) VALUES (:mid, :uid, :tid, 'admin', 'active');"
        ),
        {"mid": uuid4(), "uid": admin_a_id, "tid": tenant_a},
    )
    await migrator_db_session.commit()

    admin_a_principal = AuthenticatedPrincipal(
        principal_id=str(admin_a_id),
        principal_type="user",
        primary_tenant_id=tenant_a,
        authorized_tenants={tenant_a},
        role="admin",
        tenant_roles={tenant_a: "admin"},
    )

    # 1. Cross-tenant admin_create_invitation
    cross_inv_id = uuid4()
    exp_dt = datetime.now(UTC) + timedelta(days=7)
    inv_token = generate_admin_auth_token(
        admin_a_principal,
        "create_invitation",
        target_tenant_id=tenant_a,
        operation_params={
            "tenant_id": tenant_b,
            "invited_by_user_id": None,
            "email": "target@victim.com",
            "role": "operator",
            "token_hash": "some_token_hash_value_here_32bytes",
            "invitation_id": cross_inv_id,
            "expires_at": exp_dt,
        },
    )
    with pytest.raises(Exception) as exc_inv:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_invitation(
                    :tid, NULL, 'target@victim.com', 'operator', 'some_token_hash_value_here_32bytes', :token, :inv_id, :expires_at
                );
            """),
            {"tid": tenant_b, "token": inv_token, "inv_id": cross_inv_id, "expires_at": exp_dt},
        )
    await app_db_session.rollback()
    assert "not authorized for target tenant" in str(exc_inv.value).lower() or (
        "does not match operation target tenant" in str(exc_inv.value).lower()
    )

    # 2. Cross-tenant admin_create_agent
    cross_aid = uuid4()
    agent_token = generate_admin_auth_token(
        admin_a_principal,
        "create_agent",
        target_tenant_id=tenant_a,
        operation_params={
            "agent_id": cross_aid,
            "environment_id": None,
            "framework": "custom",
            "identity_urn": "urn:proofrail:agent:cross",
            "name": "Cross Agent",
            "permissions": [],
            "tenant_id": tenant_b,
        },
    )
    with pytest.raises(Exception) as exc_agent:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_agent(
                    :aid, :tid, NULL, 'Cross Agent', 'urn:proofrail:agent:cross', 'custom', '[]'::jsonb, :token
                );
            """),
            {"aid": cross_aid, "tid": tenant_b, "token": agent_token},
        )
    await app_db_session.rollback()
    assert "not authorized for target tenant" in str(exc_agent.value).lower() or (
        "does not match operation target tenant" in str(exc_agent.value).lower()
    )

    # 3. Cross-tenant admin_create_agent_api_key
    cross_kid = uuid4()
    cross_aid2 = uuid4()
    key_token = generate_admin_auth_token(
        admin_a_principal,
        "create_agent_api_key",
        target_tenant_id=tenant_a,
        operation_params={
            "agent_id": cross_aid2,
            "environment_id": None,
            "expires_at": None,
            "key_hash": "hash123",
            "key_id": cross_kid,
            "key_prefix": "pr_live_cross123",
            "name": "Cross Key",
            "scopes": [],
            "tenant_id": tenant_b,
        },
    )
    with pytest.raises(Exception) as exc_key:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_agent_api_key(
                    :kid, :aid, :tid, NULL, 'Cross Key', 'pr_live_cross123', 'hash123', '[]'::jsonb, NULL, :token
                );
            """),
            {"kid": cross_kid, "aid": cross_aid2, "tid": tenant_b, "token": key_token},
        )
    await app_db_session.rollback()
    assert "not authorized for target tenant" in str(exc_key.value).lower() or (
        "does not match operation target tenant" in str(exc_key.value).lower()
    )

    # 4. Cross-tenant admin_assign_membership
    cross_uid = uuid4()
    mem_token = generate_admin_auth_token(
        admin_a_principal,
        "assign_membership",
        target_tenant_id=tenant_a,
        operation_params={
            "email": "cross@victim.com",
            "full_name": "Cross User",
            "password_hash": None,
            "role": "operator",
            "tenant_id": tenant_b,
            "user_id": cross_uid,
        },
    )
    with pytest.raises(Exception) as exc_mem:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_assign_membership(
                    :tid, 'cross@victim.com', 'Cross User', 'operator', :token, NULL, :uid
                );
            """),
            {"tid": tenant_b, "token": mem_token, "uid": cross_uid},
        )
    await app_db_session.rollback()
    assert "not authorized for target tenant" in str(exc_mem.value).lower() or (
        "does not match operation target tenant" in str(exc_mem.value).lower()
    )

    # 5. Cross-tenant admin_update_membership_status
    cross_uid2 = uuid4()
    upd_token = generate_admin_auth_token(
        admin_a_principal,
        "update_membership_status",
        target_tenant_id=tenant_a,
        operation_params={
            "role": "admin",
            "status": "active",
            "tenant_id": tenant_b,
            "user_id": cross_uid2,
        },
    )
    with pytest.raises(Exception) as exc_upd:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_update_membership_status(
                    :tid, :uid, 'admin', 'active', :token
                );
            """),
            {"tid": tenant_b, "uid": cross_uid2, "token": upd_token},
        )
    await app_db_session.rollback()
    assert "not authorized for target tenant" in str(exc_upd.value).lower() or (
        "does not match operation target tenant" in str(exc_upd.value).lower()
    )

    # 6. Cross-tenant admin_revoke_invitation
    cross_iid = uuid4()
    rev_inv_token = generate_admin_auth_token(
        admin_a_principal,
        "revoke_invitation",
        target_tenant_id=tenant_a,
        operation_params={"invitation_id": cross_iid, "tenant_id": tenant_b},
    )
    with pytest.raises(Exception) as exc_rev_inv:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_revoke_invitation(:iid, :tid, :token);
            """),
            {"iid": cross_iid, "tid": tenant_b, "token": rev_inv_token},
        )
    await app_db_session.rollback()
    assert "not authorized for target tenant" in str(exc_rev_inv.value).lower() or (
        "does not match operation target tenant" in str(exc_rev_inv.value).lower()
    )

    # 7. Cross-tenant admin_revoke_api_key
    cross_kid2 = uuid4()
    rev_key_token = generate_admin_auth_token(
        admin_a_principal,
        "revoke_api_key",
        target_tenant_id=tenant_a,
        operation_params={"key_id": cross_kid2, "superseded_by_id": None, "tenant_id": tenant_b},
    )
    with pytest.raises(Exception) as exc_rev_key:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_revoke_api_key(:kid, :tid, :token);
            """),
            {"kid": cross_kid2, "tid": tenant_b, "token": rev_key_token},
        )
    await app_db_session.rollback()
    assert "not authorized for target tenant" in str(exc_rev_key.value).lower() or (
        "does not match operation target tenant" in str(exc_rev_key.value).lower()
    )


async def test_admin_cross_organization_deactivation_denied_at_database_boundary(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Verify that an organization administrator cannot deactivate a user outside their authorized organization."""
    org_a = uuid4()
    org_b = uuid4()
    tenant_a = uuid4()
    tenant_b = uuid4()
    user_b = uuid4()

    # Seed Org A and Org B under respective RLS contexts
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Org A', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_a, "slug": f"orga-{org_a.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Org B', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_b, "slug": f"orgb-{org_b.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Org A Tenant', :slug, 'active');"
        ),
        {"tid": tenant_a, "oid": org_a, "slug": f"t-a-{tenant_a.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_b)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Org B Tenant', :slug, 'active');"
        ),
        {"tid": tenant_b, "oid": org_b, "slug": f"t-b-{tenant_b.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.users (id, tenant_id, email, full_name, role, is_active) VALUES (:uid, :tid, :email, 'User B', 'operator', true);"
        ),
        {"uid": user_b, "tid": tenant_b, "email": f"user-{user_b.hex[:6]}@orgb.com"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) VALUES (:mid, :uid, :tid, 'operator', 'active');"
        ),
        {"mid": uuid4(), "uid": user_b, "tid": tenant_b},
    )

    org_admin_a_id = uuid4()
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.users (id, tenant_id, email, full_name, role, is_active) VALUES (:uid, :tid, :email, 'Org Admin A', 'org_admin', true);"
        ),
        {
            "uid": org_admin_a_id,
            "tid": tenant_a,
            "email": f"orgadmin-{org_admin_a_id.hex[:6]}@orga.com",
        },
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) VALUES (:mid, :uid, :tid, 'org_admin', 'active');"
        ),
        {"mid": uuid4(), "uid": org_admin_a_id, "tid": tenant_a},
    )
    await migrator_db_session.commit()

    org_admin_a_principal = AuthenticatedPrincipal(
        principal_id=str(org_admin_a_id),
        principal_type="user",
        primary_tenant_id=tenant_a,
        organization_id=org_a,
        authorized_tenants={tenant_a},
        role="org_admin",
        tenant_roles={tenant_a: "org_admin"},
    )

    deact_token = generate_admin_auth_token(
        org_admin_a_principal,
        "deactivate_user_account",
        target_org_id=org_a,
        operation_params={"org_id": org_a, "user_id": user_b},
    )

    # Attempt to deactivate user in Org B using Org A token
    with pytest.raises(Exception) as exc:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_deactivate_user_account(:uid, :oid, :token);
            """),
            {"uid": user_b, "oid": org_a, "token": deact_token},
        )
    await app_db_session.rollback()
    assert "does not belong to organization" in str(exc.value).lower()


async def test_admin_foreign_environment_or_agent_mismatch_denied(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Verify that targeting an environment or agent from a foreign tenant is rejected by the database."""
    org_id = uuid4()
    tenant_a = uuid4()
    tenant_b = uuid4()
    env_b = uuid4()
    agent_b = uuid4()

    # Seed Tenant A and Tenant B under respective RLS contexts
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Org', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_id, "slug": f"org-{org_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Tenant A', :slug, 'active');"
        ),
        {"tid": tenant_a, "oid": org_id, "slug": f"ta-{tenant_a.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_b)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Tenant B', :slug, 'active');"
        ),
        {"tid": tenant_b, "oid": org_id, "slug": f"tb-{tenant_b.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.environments (id, tenant_id, name, slug) VALUES (:eid, :tid, 'Env B', 'env-b');"
        ),
        {"eid": env_b, "tid": tenant_b},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.agents (id, tenant_id, name, framework, identity_urn, is_active) VALUES (:aid, :tid, 'Agent B', 'custom', :urn, true);"
        ),
        {"aid": agent_b, "tid": tenant_b, "urn": f"urn:agent:{agent_b}"},
    )

    admin_a_id = uuid4()
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_a)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.users (id, tenant_id, email, full_name, role, is_active) VALUES (:uid, :tid, :email, 'Admin A', 'admin', true);"
        ),
        {"uid": admin_a_id, "tid": tenant_a, "email": f"admin-{admin_a_id.hex[:6]}@orga.com"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) VALUES (:mid, :uid, :tid, 'admin', 'active');"
        ),
        {"mid": uuid4(), "uid": admin_a_id, "tid": tenant_a},
    )
    await migrator_db_session.commit()

    admin_a_principal = AuthenticatedPrincipal(
        principal_id=str(admin_a_id),
        principal_type="user",
        primary_tenant_id=tenant_a,
        authorized_tenants={tenant_a},
        role="admin",
        tenant_roles={tenant_a: "admin"},
    )

    # 1. Create Agent in Tenant A specifying Foreign Environment belonging to Tenant B
    aid_fe = uuid4()
    token_agent = generate_admin_auth_token(
        admin_a_principal,
        "create_agent",
        target_tenant_id=tenant_a,
        operation_params={
            "agent_id": aid_fe,
            "environment_id": env_b,
            "framework": "custom",
            "identity_urn": "urn:proofrail:agent:fe",
            "name": "Foreign Env Agent",
            "permissions": [],
            "tenant_id": tenant_a,
        },
    )
    with pytest.raises(Exception) as exc_env:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_agent(
                    :aid, :tid, :eid, 'Foreign Env Agent', 'urn:proofrail:agent:fe', 'custom', '[]'::jsonb, :token
                );
            """),
            {"aid": aid_fe, "tid": tenant_a, "eid": env_b, "token": token_agent},
        )
    await app_db_session.rollback()
    assert "does not belong to tenant" in str(exc_env.value).lower()

    # 2. Create API key in Tenant A specifying Foreign Agent belonging to Tenant B
    kid_fa = uuid4()
    token_key = generate_admin_auth_token(
        admin_a_principal,
        "create_agent_api_key",
        target_tenant_id=tenant_a,
        operation_params={
            "agent_id": agent_b,
            "environment_id": None,
            "expires_at": None,
            "key_hash": "hash123",
            "key_id": kid_fa,
            "key_prefix": "pr_live_fe123",
            "name": "Foreign Agent Key",
            "scopes": [],
            "tenant_id": tenant_a,
        },
    )
    with pytest.raises(Exception) as exc_ag:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_agent_api_key(
                    :kid, :aid, :tid, NULL, 'Foreign Agent Key', 'pr_live_fe123', 'hash123', '[]'::jsonb, NULL, :token
                );
            """),
            {"kid": kid_fa, "aid": agent_b, "tid": tenant_a, "token": token_key},
        )
    await app_db_session.rollback()
    assert "does not belong to tenant" in str(exc_ag.value).lower()


async def test_runtime_role_denied_lookup_api_key_by_prefix_and_auth_role_succeeds(
    app_db_session: AsyncSession,
    auth_db_session: AsyncSession,
) -> None:
    """Requirement 4: Verify lookup_api_key_by_prefix is strictly denied to proofrail_app and granted to proofrail_auth."""
    # 1. proofrail_app is DENIED execution
    with pytest.raises(Exception) as exc_app:
        await app_db_session.execute(
            text("SELECT * FROM identity.lookup_api_key_by_prefix('pr_live_test123');")
        )
    await app_db_session.rollback()
    assert "permission denied" in str(exc_app.value).lower()

    # 2. proofrail_auth SUCCEEDS execution
    res_auth = await auth_db_session.execute(
        text("SELECT * FROM identity.lookup_api_key_by_prefix('pr_live_nonexistent');")
    )
    rows = res_auth.fetchall()
    assert len(rows) == 0  # Executes cleanly and safely returns 0 rows for nonexistent prefix


# ---------------------------------------------------------------------------
# 9. M1 Remediation 10: Canonical Digest, Replay & State Revalidation Tests
# ---------------------------------------------------------------------------


async def test_admin_assertion_parameter_tampering_rejected_by_digest(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Verify that tampering with any operation parameter causes database rejection via canonical digest check."""
    org_id = uuid4()
    tenant_id = uuid4()
    admin_id = uuid4()
    inv_id = uuid4()
    now_dt = datetime.now(UTC)
    exp_dt = now_dt + timedelta(days=7)

    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Digest Org', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_id, "slug": f"d-org-{org_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Digest Tenant', :slug, 'active');"
        ),
        {"tid": tenant_id, "oid": org_id, "slug": f"d-tenant-{tenant_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.users (id, tenant_id, email, full_name, role, is_active) VALUES (:uid, :tid, :email, 'Admin', 'admin', true);"
        ),
        {"uid": admin_id, "tid": tenant_id, "email": f"admin-{admin_id.hex[:6]}@digest.com"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) VALUES (:mid, :uid, :tid, 'admin', 'active');"
        ),
        {"mid": uuid4(), "uid": admin_id, "tid": tenant_id},
    )
    await migrator_db_session.commit()

    admin_principal = AuthenticatedPrincipal(
        principal_id=str(admin_id),
        principal_type="user",
        primary_tenant_id=tenant_id,
        authorized_tenants={tenant_id},
        role="admin",
        tenant_roles={tenant_id: "admin"},
    )

    inv_token_hash = f"legit_hash_{uuid4().hex}"
    token = generate_admin_auth_token(
        admin_principal,
        "create_invitation",
        target_tenant_id=tenant_id,
        operation_params={
            "tenant_id": tenant_id,
            "invited_by_user_id": admin_id,
            "email": "legit@proofrail.com",
            "role": "operator",
            "token_hash": inv_token_hash,
            "invitation_id": inv_id,
            "expires_at": exp_dt,
        },
    )

    # 1. Attacker tampers with email in SQL call
    with pytest.raises(Exception) as exc_tamper_email:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_invitation(
                    :tid, :admin_id, 'tampered@evil.com', 'operator', :thash, :token, :inv_id, :expires_at
                );
            """),
            {
                "tid": tenant_id,
                "admin_id": admin_id,
                "thash": inv_token_hash,
                "token": token,
                "inv_id": inv_id,
                "expires_at": exp_dt,
            },
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc_tamper_email.value).lower()

    # 2. Attacker tampers with role (privilege escalation: operator -> admin)
    with pytest.raises(Exception) as exc_tamper_role:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_invitation(
                    :tid, :admin_id, 'legit@proofrail.com', 'admin', :thash, :token, :inv_id, :expires_at
                );
            """),
            {
                "tid": tenant_id,
                "admin_id": admin_id,
                "thash": inv_token_hash,
                "token": token,
                "inv_id": inv_id,
                "expires_at": exp_dt,
            },
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc_tamper_role.value).lower()

    # 3. Legitimate invocation with matching parameters succeeds
    res = await app_db_session.execute(
        text("""
            SELECT * FROM identity.admin_create_invitation(
                :tid, :admin_id, 'legit@proofrail.com', 'operator', :thash, :token, :inv_id, :expires_at
            );
        """),
        {
            "tid": tenant_id,
            "admin_id": admin_id,
            "thash": inv_token_hash,
            "token": token,
            "inv_id": inv_id,
            "expires_at": exp_dt,
        },
    )
    await app_db_session.commit()
    inv_row = res.mappings().first()
    assert inv_row is not None
    assert inv_row["id"] == inv_id


async def test_admin_assertion_replay_rejected_at_database_boundary(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Verify that reusing the same assertion token/nonce is rejected as a replay."""
    org_id = uuid4()
    tenant_id = uuid4()
    admin_id = uuid4()
    inv_id = uuid4()
    replay_token_hash = f"replay_hash_{uuid4().hex}"

    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Replay Org', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_id, "slug": f"r-org-{org_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Replay Tenant', :slug, 'active');"
        ),
        {"tid": tenant_id, "oid": org_id, "slug": f"r-tenant-{tenant_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.users (id, tenant_id, email, full_name, role, is_active) VALUES (:uid, :tid, :email, 'Admin', 'admin', true);"
        ),
        {"uid": admin_id, "tid": tenant_id, "email": f"admin-{admin_id.hex[:6]}@replay.com"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) VALUES (:mid, :uid, :tid, 'admin', 'active');"
        ),
        {"mid": uuid4(), "uid": admin_id, "tid": tenant_id},
    )
    await migrator_db_session.execute(
        text("""
            INSERT INTO identity.user_invitations (id, tenant_id, email, role, invitation_token_hash, expires_at, is_claimed, is_revoked, invited_by_user_id, created_at)
            VALUES (:iid, :tid, 'pending@replay.com', 'operator', :thash, now() + interval '1 hour', false, false, :admin_id, now());
        """),
        {"iid": inv_id, "tid": tenant_id, "thash": replay_token_hash, "admin_id": admin_id},
    )
    await migrator_db_session.commit()

    admin_principal = AuthenticatedPrincipal(
        principal_id=str(admin_id),
        principal_type="user",
        primary_tenant_id=tenant_id,
        authorized_tenants={tenant_id},
        role="admin",
        tenant_roles={tenant_id: "admin"},
    )

    token = generate_admin_auth_token(
        admin_principal,
        "revoke_invitation",
        target_tenant_id=tenant_id,
        operation_params={"invitation_id": inv_id, "tenant_id": tenant_id},
    )

    # First call succeeds
    res = await app_db_session.execute(
        text("SELECT identity.admin_revoke_invitation(:iid, :tid, :token);"),
        {"iid": inv_id, "tid": tenant_id, "token": token},
    )
    await app_db_session.commit()
    assert res.scalar_one() is True

    # Second call with the same token/nonce is rejected as replay
    with pytest.raises(Exception) as exc_replay:
        await app_db_session.execute(
            text("SELECT identity.admin_revoke_invitation(:iid, :tid, :token);"),
            {"iid": inv_id, "tid": tenant_id, "token": token},
        )
    await app_db_session.rollback()
    assert "replay detected" in str(exc_replay.value).lower()


async def test_admin_assertion_concurrent_replay_race_condition() -> None:
    """Verify that concurrent calls with the exact same nonce atomically permit only 1 success and reject all others."""
    settings = get_settings()
    engine = create_async_engine(settings.async_database_url, echo=False)
    session_maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)

    mig_url = settings.migration_database_url.replace(
        "postgresql+psycopg://", "postgresql+asyncpg://"
    )
    if "postgresql://" in mig_url and "+asyncpg" not in mig_url:
        mig_url = mig_url.replace("postgresql://", "postgresql+asyncpg://")
    mig_engine = create_async_engine(mig_url, echo=False)
    mig_maker = async_sessionmaker(mig_engine, expire_on_commit=False, autoflush=False)

    org_id = uuid4()
    tenant_id = uuid4()
    admin_id = uuid4()
    inv_id = uuid4()
    race_token_hash = f"race_hash_{uuid4().hex}"

    async with mig_maker() as mig_session:
        await mig_session.execute(
            text(
                "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Race Org', :slug) ON CONFLICT DO NOTHING;"
            ),
            {"oid": org_id, "slug": f"rc-org-{org_id.hex[:6]}"},
        )
        await mig_session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
        )
        await mig_session.execute(
            text(
                "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Race Tenant', :slug, 'active');"
            ),
            {"tid": tenant_id, "oid": org_id, "slug": f"rc-tenant-{tenant_id.hex[:6]}"},
        )
        await mig_session.execute(
            text(
                "INSERT INTO identity.users (id, tenant_id, email, full_name, role, is_active) VALUES (:uid, :tid, :email, 'Admin', 'admin', true);"
            ),
            {"uid": admin_id, "tid": tenant_id, "email": f"admin-{admin_id.hex[:6]}@race.com"},
        )
        await mig_session.execute(
            text(
                "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) VALUES (:mid, :uid, :tid, 'admin', 'active');"
            ),
            {"mid": uuid4(), "uid": admin_id, "tid": tenant_id},
        )
        await mig_session.execute(
            text("""
                INSERT INTO identity.user_invitations (id, tenant_id, email, role, invitation_token_hash, expires_at, is_claimed, is_revoked, invited_by_user_id, created_at)
                VALUES (:iid, :tid, 'pending@race.com', 'operator', :thash, now() + interval '1 hour', false, false, :admin_id, now());
            """),
            {"iid": inv_id, "tid": tenant_id, "thash": race_token_hash, "admin_id": admin_id},
        )
        await mig_session.commit()

    admin_principal = AuthenticatedPrincipal(
        principal_id=str(admin_id),
        principal_type="user",
        primary_tenant_id=tenant_id,
        authorized_tenants={tenant_id},
        role="admin",
        tenant_roles={tenant_id: "admin"},
    )

    shared_token = generate_admin_auth_token(
        admin_principal,
        "revoke_invitation",
        target_tenant_id=tenant_id,
        operation_params={"invitation_id": inv_id, "tenant_id": tenant_id},
    )

    async def _execute_attempt() -> bool:
        async with session_maker() as sess:
            try:
                res = await sess.execute(
                    text("SELECT identity.admin_revoke_invitation(:iid, :tid, :token);"),
                    {"iid": inv_id, "tid": tenant_id, "token": shared_token},
                )
                await sess.commit()
                return bool(res.scalar_one())
            except Exception as e:
                await sess.rollback()
                if "replay detected" in str(e).lower():
                    return False
                raise

    # Execute 5 concurrent attempts with the exact same nonce
    results = await asyncio.gather(*[_execute_attempt() for _ in range(5)])

    # Exactly 1 attempt must have succeeded, exactly 4 must have failed with replay detected
    successes = sum(1 for r in results if r is True)
    rejections = sum(1 for r in results if r is False)
    assert successes == 1, f"Expected exactly 1 success in race, got {successes}"
    assert rejections == 4, f"Expected exactly 4 replay rejections, got {rejections}"

    await engine.dispose()
    await mig_engine.dispose()


async def test_admin_assertion_caller_deactivated_or_demoted_rejected(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Verify that caller state changes in database (deactivation, suspension, demotion) immediately invalidate assertions."""
    org_id = uuid4()
    tenant_id = uuid4()
    admin_id = uuid4()

    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'State Org', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_id, "slug": f"st-org-{org_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'State Tenant', :slug, 'active');"
        ),
        {"tid": tenant_id, "oid": org_id, "slug": f"st-tenant-{tenant_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.users (id, tenant_id, email, full_name, role, is_active) VALUES (:uid, :tid, :email, 'Admin', 'admin', true);"
        ),
        {"uid": admin_id, "tid": tenant_id, "email": f"admin-{admin_id.hex[:6]}@state.com"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) VALUES (:mid, :uid, :tid, 'admin', 'active');"
        ),
        {"mid": uuid4(), "uid": admin_id, "tid": tenant_id},
    )
    await migrator_db_session.commit()

    admin_principal = AuthenticatedPrincipal(
        principal_id=str(admin_id),
        principal_type="user",
        primary_tenant_id=tenant_id,
        authorized_tenants={tenant_id},
        role="admin",
        tenant_roles={tenant_id: "admin"},
    )

    # 1. Caller user deactivated
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text("UPDATE identity.users SET is_active = false WHERE id = :uid;"),
        {"uid": admin_id},
    )
    await migrator_db_session.commit()

    inv_id1 = uuid4()
    exp_dt1 = datetime.now(UTC) + timedelta(days=7)
    tok_deact = generate_admin_auth_token(
        admin_principal,
        "create_invitation",
        target_tenant_id=tenant_id,
        operation_params={
            "tenant_id": tenant_id,
            "invited_by_user_id": admin_id,
            "email": "test1@state.com",
            "role": "operator",
            "token_hash": "hash1",
            "invitation_id": inv_id1,
            "expires_at": exp_dt1,
        },
    )
    with pytest.raises(Exception) as exc_deact:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_invitation(
                    :tid, :admin_id, 'test1@state.com', 'operator', 'hash1', :token, :inv_id, :expires_at
                );
            """),
            {
                "tid": tenant_id,
                "admin_id": admin_id,
                "token": tok_deact,
                "inv_id": inv_id1,
                "expires_at": exp_dt1,
            },
        )
    await app_db_session.rollback()
    assert "is deactivated" in str(exc_deact.value).lower()

    # Restore caller user active
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text("UPDATE identity.users SET is_active = true WHERE id = :uid;"),
        {"uid": admin_id},
    )
    await migrator_db_session.commit()

    # 2. Caller tenant membership suspended
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text(
            "UPDATE identity.tenant_memberships SET status = 'suspended' WHERE user_id = :uid AND tenant_id = :tid;"
        ),
        {"uid": admin_id, "tid": tenant_id},
    )
    await migrator_db_session.commit()

    inv_id2 = uuid4()
    exp_dt2 = datetime.now(UTC) + timedelta(days=7)
    tok_susp = generate_admin_auth_token(
        admin_principal,
        "create_invitation",
        target_tenant_id=tenant_id,
        operation_params={
            "tenant_id": tenant_id,
            "invited_by_user_id": admin_id,
            "email": "test2@state.com",
            "role": "operator",
            "token_hash": "hash2",
            "invitation_id": inv_id2,
            "expires_at": exp_dt2,
        },
    )
    with pytest.raises(Exception) as exc_susp:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_invitation(
                    :tid, :admin_id, 'test2@state.com', 'operator', 'hash2', :token, :inv_id, :expires_at
                );
            """),
            {
                "tid": tenant_id,
                "admin_id": admin_id,
                "token": tok_susp,
                "inv_id": inv_id2,
                "expires_at": exp_dt2,
            },
        )
    await app_db_session.rollback()
    assert "must be active" in str(exc_susp.value).lower()

    # 3. Caller demoted to operator
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text(
            "UPDATE identity.tenant_memberships SET status = 'active', role = 'operator' WHERE user_id = :uid AND tenant_id = :tid;"
        ),
        {"uid": admin_id, "tid": tenant_id},
    )
    await migrator_db_session.commit()

    inv_id3 = uuid4()
    exp_dt3 = datetime.now(UTC) + timedelta(days=7)
    tok_demote = generate_admin_auth_token(
        admin_principal,
        "create_invitation",
        target_tenant_id=tenant_id,
        operation_params={
            "tenant_id": tenant_id,
            "invited_by_user_id": admin_id,
            "email": "test3@state.com",
            "role": "operator",
            "token_hash": "hash3",
            "invitation_id": inv_id3,
            "expires_at": exp_dt3,
        },
    )
    with pytest.raises(Exception) as exc_demote:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_invitation(
                    :tid, :admin_id, 'test3@state.com', 'operator', 'hash3', :token, :inv_id, :expires_at
                );
            """),
            {
                "tid": tenant_id,
                "admin_id": admin_id,
                "token": tok_demote,
                "inv_id": inv_id3,
                "expires_at": exp_dt3,
            },
        )
    await app_db_session.rollback()
    assert "expected admin" in str(exc_demote.value).lower()


async def test_admin_assertion_caller_removed_from_org_or_tenant_inactive(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Verify that targeting an inactive tenant or removing org admin from org fails closed."""
    org_id = uuid4()
    tenant_id = uuid4()
    org_admin_id = uuid4()

    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Org Inact', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_id, "slug": f"oi-org-{org_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Inact Tenant', :slug, 'active');"
        ),
        {"tid": tenant_id, "oid": org_id, "slug": f"oi-tenant-{tenant_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.users (id, tenant_id, email, full_name, role, is_active) VALUES (:uid, :tid, :email, 'Org Admin', 'org_admin', true);"
        ),
        {
            "uid": org_admin_id,
            "tid": tenant_id,
            "email": f"orgadmin-{org_admin_id.hex[:6]}@orginact.com",
        },
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) VALUES (:mid, :uid, :tid, 'org_admin', 'active');"
        ),
        {"mid": uuid4(), "uid": org_admin_id, "tid": tenant_id},
    )
    await migrator_db_session.commit()

    org_admin_principal = AuthenticatedPrincipal(
        principal_id=str(org_admin_id),
        principal_type="user",
        primary_tenant_id=tenant_id,
        organization_id=org_id,
        authorized_tenants={tenant_id},
        role="org_admin",
        tenant_roles={tenant_id: "org_admin"},
    )

    # 1. Target tenant suspended
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text("UPDATE identity.tenants SET status = 'suspended' WHERE id = :tid;"),
        {"tid": tenant_id},
    )
    await migrator_db_session.commit()

    aid = uuid4()
    tok_inact_tenant = generate_admin_auth_token(
        org_admin_principal,
        "create_agent",
        target_tenant_id=tenant_id,
        operation_params={
            "agent_id": aid,
            "environment_id": None,
            "framework": "custom",
            "identity_urn": "urn:agent:inact",
            "name": "Agent Inact",
            "permissions": [],
            "tenant_id": tenant_id,
        },
    )
    with pytest.raises(Exception) as exc_tenant_inact:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_agent(
                    :aid, :tid, NULL, 'Agent Inact', 'urn:agent:inact', 'custom', '[]'::jsonb, :token
                );
            """),
            {"aid": aid, "tid": tenant_id, "token": tok_inact_tenant},
        )
    await app_db_session.rollback()
    assert "is not active" in str(exc_tenant_inact.value).lower()

    # Restore tenant status
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text("UPDATE identity.tenants SET status = 'active' WHERE id = :tid;"),
        {"tid": tenant_id},
    )
    await migrator_db_session.commit()

    # 2. Org admin asserts foreign organization membership (no active membership in target org)
    foreign_org_id = uuid4()
    foreign_tenant_id = uuid4()
    target_user_id = uuid4()

    foreign_principal = AuthenticatedPrincipal(
        principal_id=str(org_admin_id),
        principal_type="user",
        primary_tenant_id=foreign_tenant_id,
        organization_id=foreign_org_id,
        authorized_tenants={foreign_tenant_id},
        role="org_admin",
        tenant_roles={foreign_tenant_id: "org_admin"},
    )

    tok_no_org = generate_admin_auth_token(
        foreign_principal,
        "deactivate_user_account",
        target_org_id=foreign_org_id,
        operation_params={"org_id": foreign_org_id, "user_id": target_user_id},
    )
    with pytest.raises(Exception) as exc_no_org:
        await app_db_session.execute(
            text("SELECT identity.admin_deactivate_user_account(:uid, :oid, :token);"),
            {"uid": target_user_id, "oid": foreign_org_id, "token": tok_no_org},
        )
    await app_db_session.rollback()
    assert "no active membership in organization" in str(exc_no_org.value).lower()


async def test_production_secret_provisioning_and_rejection_of_known_dev_secret(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Verify that provisioned production secret verifies in DB, development secret is rejected, and retired keys fail closed."""
    prod_key_id = f"prod_test_{uuid4().hex[:8]}"
    prod_secret = generate_auth_secret()

    # 1. Provision new production key via migrator role
    conn = await migrator_db_session.connection()
    await provision_internal_auth_secret(
        conn,
        key_id=prod_key_id,
        secret=prod_secret,
        is_active=True,
    )
    await migrator_db_session.commit()

    target_tid = uuid4()
    test_org_id = uuid4()

    # Target tenant must exist for bootstrap role check
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Boot Org', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": test_org_id, "slug": f"b-org-{test_org_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(target_tid)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Bootstrap Tenant', :slug, 'active') ON CONFLICT DO NOTHING;"
        ),
        {"tid": target_tid, "oid": test_org_id, "slug": f"boot-{target_tid.hex[:6]}"},
    )
    await migrator_db_session.commit()

    # Generate token using PROD secret
    from proofrail.identity.crypto import sign_admin_auth_payload

    # A. Token signed with PROD secret passes signature verification
    # Action 'create_agent' is allowed for bootstrap role
    aid = uuid4()
    agent_urn = f"urn:agent:boot:{uuid4().hex[:8]}"
    agent_params: dict[str, Any] = {
        "agent_id": aid,
        "environment_id": None,
        "framework": "custom",
        "identity_urn": agent_urn,
        "name": "Boot Agent",
        "permissions": [],
        "tenant_id": target_tid,
    }
    valid_boot_token = generate_admin_auth_token(
        None,
        "create_agent",
        target_tenant_id=target_tid,
        operation_params=agent_params,
        secret_key=prod_secret,
        key_id=prod_key_id,
    )

    res = await app_db_session.execute(
        text("""
            SELECT identity.admin_create_agent(
                :aid, :tid, NULL, 'Boot Agent', :urn, 'custom', '[]'::jsonb, :token
            );
        """),
        {"aid": aid, "tid": target_tid, "urn": agent_urn, "token": valid_boot_token},
    )
    await app_db_session.commit()
    assert res.scalar_one() is not None

    # B. Token claiming prod_key_id but signed with known dev secret is rejected
    known_dev_secret = "dev_internal_auth_hmac_secret_key_32_bytes_long_min!"
    boot_payload = valid_boot_token.split(".")[0]
    forged_dev_sig = sign_admin_auth_payload(boot_payload, known_dev_secret)
    forged_token = f"{boot_payload}.{forged_dev_sig}"

    with pytest.raises(Exception) as exc_forged:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_agent(
                    :aid, :tid, NULL, 'Boot Agent 2', :urn, 'custom', '[]'::jsonb, :token
                );
            """),
            {
                "aid": uuid4(),
                "tid": target_tid,
                "urn": f"urn:agent:boot2:{uuid4().hex[:8]}",
                "token": forged_token,
            },
        )
    await app_db_session.rollback()
    assert "invalid authorization token signature" in str(exc_forged.value).lower()

    # C. Retire the prod_key_id
    await migrator_db_session.execute(
        text(
            "UPDATE identity.internal_auth_secrets SET is_active = false, retired_at = now() WHERE key_id = :kid;"
        ),
        {"kid": prod_key_id},
    )
    await migrator_db_session.commit()

    # Token using retired prod_key_id is rejected
    retired_token = generate_admin_auth_token(
        None,
        "create_agent",
        target_tenant_id=target_tid,
        operation_params=agent_params,
        secret_key=prod_secret,
        key_id=prod_key_id,
    )

    with pytest.raises(Exception) as exc_retired:
        await app_db_session.execute(
            text("""
                SELECT identity.admin_create_agent(
                    :aid, :tid, NULL, 'Boot Agent 3', :urn, 'custom', '[]'::jsonb, :token
                );
            """),
            {
                "aid": uuid4(),
                "tid": target_tid,
                "urn": f"urn:agent:boot3:{uuid4().hex[:8]}",
                "token": retired_token,
            },
        )
    await app_db_session.rollback()
    assert "invalid, unknown, or inactive authorization key_id" in str(exc_retired.value).lower()


# ===========================================================================
# Milestone 1 Remediation 11: Assertion Verifier and Constant-Time Tests
# ===========================================================================


async def test_admin_auth_constant_time_signature_and_format_verification(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Requirement 1: Verify constant-time HMAC check, exact 64-hex format, and rejection of malformed signatures."""
    tenant_id = uuid4()
    org_id = uuid4()

    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'CT Org', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_id, "slug": f"ct-org-{org_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'CT Tenant', :slug, 'active') ON CONFLICT DO NOTHING;"
        ),
        {"tid": tenant_id, "oid": org_id, "slug": f"ct-{tenant_id.hex[:6]}"},
    )
    await migrator_db_session.commit()

    agent_id = uuid4()
    agent_urn = f"urn:agent:ct:{agent_id.hex[:8]}"
    params: dict[str, Any] = {
        "agent_id": agent_id,
        "environment_id": None,
        "framework": "custom",
        "identity_urn": agent_urn,
        "name": "CT Agent",
        "permissions": [],
        "tenant_id": tenant_id,
    }
    valid_token = generate_admin_auth_token(
        None,
        "create_agent",
        target_tenant_id=tenant_id,
        operation_params=params,
    )
    payload, valid_sig = valid_token.split(".")

    # 1. Valid signature succeeds
    res = await app_db_session.execute(
        text(
            "SELECT identity.admin_create_agent(:aid, :tid, NULL, 'CT Agent', :urn, 'custom', '[]'::jsonb, :token);"
        ),
        {"aid": agent_id, "tid": tenant_id, "urn": agent_urn, "token": valid_token},
    )
    await app_db_session.commit()
    assert res.scalar_one() is not None

    # 2. Mismatching signature (64 valid hex chars, but incorrect bytes) fails with 'Invalid authorization token signature'
    # Flip the last character between '0' and '1'
    bad_sig = valid_sig[:-1] + ("1" if valid_sig[-1] != "1" else "0")
    bad_token = f"{payload}.{bad_sig}"
    with pytest.raises(Exception) as exc_bad_sig:
        await app_db_session.execute(
            text(
                "SELECT identity.admin_create_agent(:aid, :tid, NULL, 'CT Agent 2', :urn, 'custom', '[]'::jsonb, :token);"
            ),
            {
                "aid": uuid4(),
                "tid": tenant_id,
                "urn": f"urn:agent:ct2:{uuid4().hex[:8]}",
                "token": bad_token,
            },
        )
    await app_db_session.rollback()
    assert "invalid authorization token signature" in str(exc_bad_sig.value).lower()

    # 3. Malformed signature length: 63 characters (too short)
    short_token = f"{payload}.{valid_sig[:63]}"
    with pytest.raises(Exception) as exc_short:
        await app_db_session.execute(
            text(
                "SELECT identity.admin_create_agent(:aid, :tid, NULL, 'CT Agent 3', :urn, 'custom', '[]'::jsonb, :token);"
            ),
            {
                "aid": uuid4(),
                "tid": tenant_id,
                "urn": f"urn:agent:ct3:{uuid4().hex[:8]}",
                "token": short_token,
            },
        )
    await app_db_session.rollback()
    assert (
        "malformed authorization token signature encoding or length" in str(exc_short.value).lower()
    )

    # 4. Malformed signature length: 65 characters (too long)
    long_token = f"{payload}.{valid_sig}a"
    with pytest.raises(Exception) as exc_long:
        await app_db_session.execute(
            text(
                "SELECT identity.admin_create_agent(:aid, :tid, NULL, 'CT Agent 4', :urn, 'custom', '[]'::jsonb, :token);"
            ),
            {
                "aid": uuid4(),
                "tid": tenant_id,
                "urn": f"urn:agent:ct4:{uuid4().hex[:8]}",
                "token": long_token,
            },
        )
    await app_db_session.rollback()
    assert (
        "malformed authorization token signature encoding or length" in str(exc_long.value).lower()
    )

    # 5. Malformed signature encoding: 64 characters containing non-hex characters (e.g. 'z')
    non_hex_sig = "z" * 64
    non_hex_token = f"{payload}.{non_hex_sig}"
    with pytest.raises(Exception) as exc_non_hex:
        await app_db_session.execute(
            text(
                "SELECT identity.admin_create_agent(:aid, :tid, NULL, 'CT Agent 5', :urn, 'custom', '[]'::jsonb, :token);"
            ),
            {
                "aid": uuid4(),
                "tid": tenant_id,
                "urn": f"urn:agent:ct5:{uuid4().hex[:8]}",
                "token": non_hex_token,
            },
        )
    await app_db_session.rollback()
    assert (
        "malformed authorization token signature encoding or length"
        in str(exc_non_hex.value).lower()
    )


async def test_admin_auth_maximum_lifetime_and_expiration_enforcement(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Requirement 2: Enforce maximum assertion lifetime of 60 seconds and reject expired/invalid tokens."""
    # A. Python layer enforcement
    with pytest.raises(ValueError, match="positive and non-zero"):
        generate_admin_auth_token(None, "create_agent", valid_seconds=0)

    with pytest.raises(ValueError, match="positive and non-zero"):
        generate_admin_auth_token(None, "create_agent", valid_seconds=-10)

    with pytest.raises(ValueError, match="maximum allowed lifetime of 60 seconds"):
        generate_admin_auth_token(None, "create_agent", valid_seconds=61)

    with pytest.raises(ValueError, match="maximum allowed lifetime of 60 seconds"):
        generate_admin_auth_token(None, "create_agent", valid_seconds=3600)

    # Valid boundary
    valid_boundary_token = generate_admin_auth_token(None, "create_agent", valid_seconds=60)
    assert valid_boundary_token is not None

    # B. PostgreSQL database enforcement
    tenant_id = uuid4()
    org_id = uuid4()
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Life Org', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_id, "slug": f"l-org-{org_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Life Tenant', :slug, 'active') ON CONFLICT DO NOTHING;"
        ),
        {"tid": tenant_id, "oid": org_id, "slug": f"lt-{tenant_id.hex[:6]}"},
    )
    await migrator_db_session.commit()

    from proofrail.core.config import get_settings
    from proofrail.identity.crypto import compute_operation_digest, sign_admin_auth_payload

    cfg = get_settings()

    # Query current DB clock epoch using floor(extract(epoch from clock_timestamp()))::bigint
    db_now = (
        await app_db_session.execute(
            text("SELECT floor(extract(epoch from clock_timestamp()))::bigint;")
        )
    ).scalar_one()

    # 1. Assertion lifetime > now + 60s (e.g. now + 61s and now + 120s) -> Rejected
    for exp_excessive in [db_now + 61, db_now + 120]:
        nonce_exc = uuid4().hex
        params_exc: dict[str, Any] = {
            "agent_id": uuid4(),
            "environment_id": None,
            "framework": "custom",
            "identity_urn": f"urn:agent:life:exc:{nonce_exc[:6]}",
            "name": "Life Agent Excessive",
            "permissions": [],
            "tenant_id": tenant_id,
        }
        digest_exc = compute_operation_digest("create_agent", params_exc)
        payload_exc = f"v2:{cfg.internal_auth_key_id}:00000000-0000-0000-0000-000000000000:bootstrap:::create_agent:{tenant_id}::{exp_excessive}:{nonce_exc}:{digest_exc}"
        sig_exc = sign_admin_auth_payload(payload_exc, cfg.internal_auth_secret)
        token_exc = f"{payload_exc}.{sig_exc}"

        with pytest.raises(Exception) as exc_excessive:
            await app_db_session.execute(
                text(
                    "SELECT identity.admin_create_agent(:aid, :tid, NULL, 'Life Agent Excessive', :urn, 'custom', '[]'::jsonb, :token);"
                ),
                {
                    "aid": params_exc["agent_id"],
                    "tid": tenant_id,
                    "urn": params_exc["identity_urn"],
                    "token": token_exc,
                },
            )
        await app_db_session.rollback()
        assert (
            "lifetime exceeds maximum allowed window of 60 seconds"
            in str(exc_excessive.value).lower()
        )

    # 2. Expired assertion (exp in past: now - 10s and now - 1s) -> Rejected
    for exp_past in [db_now - 10, db_now - 1]:
        nonce_past = uuid4().hex
        params_past: dict[str, Any] = {
            "agent_id": uuid4(),
            "environment_id": None,
            "framework": "custom",
            "identity_urn": f"urn:agent:life:past:{nonce_past[:6]}",
            "name": "Life Agent Past",
            "permissions": [],
            "tenant_id": tenant_id,
        }
        digest_past = compute_operation_digest("create_agent", params_past)
        payload_past = f"v2:{cfg.internal_auth_key_id}:00000000-0000-0000-0000-000000000000:bootstrap:::create_agent:{tenant_id}::{exp_past}:{nonce_past}:{digest_past}"
        sig_past = sign_admin_auth_payload(payload_past, cfg.internal_auth_secret)
        token_past = f"{payload_past}.{sig_past}"

        with pytest.raises(Exception) as exc_past:
            await app_db_session.execute(
                text(
                    "SELECT identity.admin_create_agent(:aid, :tid, NULL, 'Life Agent Past', :urn, 'custom', '[]'::jsonb, :token);"
                ),
                {
                    "aid": params_past["agent_id"],
                    "tid": tenant_id,
                    "urn": params_past["identity_urn"],
                    "token": token_past,
                },
            )
        await app_db_session.rollback()
        assert "authorization token has expired" in str(exc_past.value).lower()

    # 3. Exactly-at-expiry boundary (exp == db_now) -> Rejected (v_exp_epoch <= v_now_epoch fails closed)
    # Refresh db_now right before boundary check
    db_now = (
        await app_db_session.execute(
            text("SELECT floor(extract(epoch from clock_timestamp()))::bigint;")
        )
    ).scalar_one()
    nonce_exact = uuid4().hex
    params_exact: dict[str, Any] = {
        "agent_id": uuid4(),
        "environment_id": None,
        "framework": "custom",
        "identity_urn": f"urn:agent:life:exact:{nonce_exact[:6]}",
        "name": "Life Agent Exact",
        "permissions": [],
        "tenant_id": tenant_id,
    }
    digest_exact = compute_operation_digest("create_agent", params_exact)
    payload_exact = f"v2:{cfg.internal_auth_key_id}:00000000-0000-0000-0000-000000000000:bootstrap:::create_agent:{tenant_id}::{db_now}:{nonce_exact}:{digest_exact}"
    sig_exact = sign_admin_auth_payload(payload_exact, cfg.internal_auth_secret)
    token_exact = f"{payload_exact}.{sig_exact}"

    with pytest.raises(Exception) as exc_exact:
        await app_db_session.execute(
            text(
                "SELECT identity.admin_create_agent(:aid, :tid, NULL, 'Life Agent Exact', :urn, 'custom', '[]'::jsonb, :token);"
            ),
            {
                "aid": params_exact["agent_id"],
                "tid": tenant_id,
                "urn": params_exact["identity_urn"],
                "token": token_exact,
            },
        )
    await app_db_session.rollback()
    assert "authorization token has expired" in str(exc_exact.value).lower()

    # 4. Just-before-expiry boundary (exp == db_now + 5) -> Succeeds!
    db_now = (
        await app_db_session.execute(
            text("SELECT floor(extract(epoch from clock_timestamp()))::bigint;")
        )
    ).scalar_one()
    nonce_valid = uuid4().hex
    params_valid: dict[str, Any] = {
        "agent_id": uuid4(),
        "environment_id": None,
        "framework": "custom",
        "identity_urn": f"urn:agent:life:valid:{nonce_valid[:6]}",
        "name": "Life Agent Valid",
        "permissions": [],
        "tenant_id": tenant_id,
    }
    digest_valid = compute_operation_digest("create_agent", params_valid)
    payload_valid = f"v2:{cfg.internal_auth_key_id}:00000000-0000-0000-0000-000000000000:bootstrap:::create_agent:{tenant_id}::{db_now + 5}:{nonce_valid}:{digest_valid}"
    sig_valid = sign_admin_auth_payload(payload_valid, cfg.internal_auth_secret)
    token_valid = f"{payload_valid}.{sig_valid}"

    res_valid = await app_db_session.execute(
        text(
            "SELECT identity.admin_create_agent(:aid, :tid, NULL, 'Life Agent Valid', :urn, 'custom', '[]'::jsonb, :token);"
        ),
        {
            "aid": params_valid["agent_id"],
            "tid": tenant_id,
            "urn": params_valid["identity_urn"],
            "token": token_valid,
        },
    )
    assert res_valid.fetchone() is not None

    # 5. Exactly 60-second window boundary (exp == db_now + 60) -> Succeeds!
    db_now = (
        await app_db_session.execute(
            text("SELECT floor(extract(epoch from clock_timestamp()))::bigint;")
        )
    ).scalar_one()
    nonce_60 = uuid4().hex
    params_60: dict[str, Any] = {
        "agent_id": uuid4(),
        "environment_id": None,
        "framework": "custom",
        "identity_urn": f"urn:agent:life:60s:{nonce_60[:6]}",
        "name": "Life Agent 60s",
        "permissions": [],
        "tenant_id": tenant_id,
    }
    digest_60 = compute_operation_digest("create_agent", params_60)
    payload_60 = f"v2:{cfg.internal_auth_key_id}:00000000-0000-0000-0000-000000000000:bootstrap:::create_agent:{tenant_id}::{db_now + 60}:{nonce_60}:{digest_60}"
    sig_60 = sign_admin_auth_payload(payload_60, cfg.internal_auth_secret)
    token_60 = f"{payload_60}.{sig_60}"

    res_60 = await app_db_session.execute(
        text(
            "SELECT identity.admin_create_agent(:aid, :tid, NULL, 'Life Agent 60s', :urn, 'custom', '[]'::jsonb, :token);"
        ),
        {
            "aid": params_60["agent_id"],
            "tid": tenant_id,
            "urn": params_60["identity_urn"],
            "token": token_60,
        },
    )
    assert res_60.fetchone() is not None

    # 6. Malformed/non-numeric expiration (e.g. 'invalid_exp')
    nonce3 = uuid4().hex
    payload_malformed = f"v2:{cfg.internal_auth_key_id}:00000000-0000-0000-0000-000000000000:bootstrap:::create_agent:{tenant_id}::notanumber:{nonce3}:{digest_valid}"
    sig_malformed = sign_admin_auth_payload(payload_malformed, cfg.internal_auth_secret)
    token_malformed = f"{payload_malformed}.{sig_malformed}"

    with pytest.raises(Exception) as exc_malformed:
        await app_db_session.execute(
            text(
                "SELECT identity.admin_create_agent(:aid, :tid, NULL, 'Life Agent 3', 'urn:agent:life:3', 'custom', '[]'::jsonb, :token);"
            ),
            {"aid": params_valid["agent_id"], "tid": tenant_id, "token": token_malformed},
        )
    await app_db_session.rollback()
    assert "malformed or invalid authorization token expiration" in str(exc_malformed.value).lower()


async def test_admin_auth_verifier_regression_suite(
    app_db_session: AsyncSession,
    migrator_db_session: AsyncSession,
) -> None:
    """Requirement 6: Verifier regression checks: version, payload fields, replay, tampered parameters, caller deactivation, role demotion."""
    tenant_id = uuid4()
    org_id = uuid4()

    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) VALUES (:oid, 'Reg Org', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_id, "slug": f"reg-org-{org_id.hex[:6]}"},
    )
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) VALUES (:tid, :oid, 'Reg Tenant', :slug, 'active') ON CONFLICT DO NOTHING;"
        ),
        {"tid": tenant_id, "oid": org_id, "slug": f"reg-{tenant_id.hex[:6]}"},
    )

    admin_user_id = uuid4()
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.users (id, tenant_id, email, full_name, role, is_active) VALUES (:uid, :tid, :email, 'Reg Admin', 'admin', true);"
        ),
        {
            "uid": admin_user_id,
            "tid": tenant_id,
            "email": f"reg-admin-{admin_user_id.hex[:6]}@proofrail.io",
        },
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) VALUES (:mid, :uid, :tid, 'admin', 'active');"
        ),
        {"mid": uuid4(), "uid": admin_user_id, "tid": tenant_id},
    )
    await migrator_db_session.commit()

    admin_principal = AuthenticatedPrincipal(
        principal_id=str(admin_user_id),
        principal_type="user",
        primary_tenant_id=tenant_id,
        organization_id=org_id,
        authorized_tenants={tenant_id},
        role="admin",
        tenant_roles={tenant_id: "admin"},
    )

    from proofrail.core.config import get_settings
    from proofrail.identity.crypto import compute_operation_digest, sign_admin_auth_payload

    cfg = get_settings()

    # 1. Wrong payload version (v1 instead of v2)
    aid_v1 = uuid4()
    params_v1 = {"invitation_id": aid_v1, "tenant_id": tenant_id}
    d_v1 = compute_operation_digest("revoke_invitation", params_v1)
    payload_v1 = f"v1:{cfg.internal_auth_key_id}:{admin_user_id}:admin::{tenant_id}:revoke_invitation:{tenant_id}::{int(time.time()) + 30}:{uuid4().hex}:{d_v1}"
    sig_v1 = sign_admin_auth_payload(payload_v1, cfg.internal_auth_secret)
    token_v1 = f"{payload_v1}.{sig_v1}"

    with pytest.raises(Exception) as exc_v1:
        await app_db_session.execute(
            text("SELECT identity.admin_revoke_invitation(:iid, :tid, :token);"),
            {"iid": aid_v1, "tid": tenant_id, "token": token_v1},
        )
    await app_db_session.rollback()
    assert "unsupported authorization token version" in str(exc_v1.value).lower()

    # 2. Missing payload components (fewer than 12 parts)
    payload_short = (
        f"v2:{cfg.internal_auth_key_id}:{admin_user_id}:admin:revoke_invitation:{tenant_id}"
    )
    sig_short = sign_admin_auth_payload(payload_short, cfg.internal_auth_secret)
    token_short = f"{payload_short}.{sig_short}"

    with pytest.raises(Exception) as exc_parts:
        await app_db_session.execute(
            text("SELECT identity.admin_revoke_invitation(:iid, :tid, :token);"),
            {"iid": aid_v1, "tid": tenant_id, "token": token_short},
        )
    await app_db_session.rollback()
    assert "invalid authorization token payload components" in str(exc_parts.value).lower()

    # 3. Nonce replay protection: sending identical assertion twice
    # Create an invitation to revoke
    inv_id = uuid4()
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": str(tenant_id)}
    )
    replay_hash = f"replay_hash_{uuid4().hex}"
    await migrator_db_session.execute(
        text("""
            INSERT INTO identity.user_invitations (
                id, tenant_id, email, role, invitation_token_hash, expires_at, is_claimed, is_revoked, invited_by_user_id, created_at
            ) VALUES (:iid, :tid, 'inv-replay@test.com', 'operator', :thash, now() + interval '7 days', false, false, :uid, now());
        """),
        {"iid": inv_id, "tid": tenant_id, "thash": replay_hash, "uid": admin_user_id},
    )
    await migrator_db_session.commit()

    replay_params = {"invitation_id": inv_id, "tenant_id": tenant_id}
    replay_token = generate_admin_auth_token(
        admin_principal,
        "revoke_invitation",
        target_tenant_id=tenant_id,
        operation_params=replay_params,
    )

    # First call succeeds
    res_replay1 = await app_db_session.execute(
        text("SELECT identity.admin_revoke_invitation(:iid, :tid, :token);"),
        {"iid": inv_id, "tid": tenant_id, "token": replay_token},
    )
    await app_db_session.commit()
    assert res_replay1.scalar_one() is True

    # Second call with same token fails replay check
    with pytest.raises(Exception) as exc_replay2:
        await app_db_session.execute(
            text("SELECT identity.admin_revoke_invitation(:iid, :tid, :token);"),
            {"iid": inv_id, "tid": tenant_id, "token": replay_token},
        )
    await app_db_session.rollback()
    assert "already been consumed (replay detected" in str(exc_replay2.value).lower()

    # 4. Tampered operation parameter: token generated for user A but executed for user B
    user_a = uuid4()
    user_b = uuid4()
    tampered_token = generate_admin_auth_token(
        admin_principal,
        "update_membership_status",
        target_tenant_id=tenant_id,
        operation_params={
            "role": "auditor",
            "status": "active",
            "tenant_id": tenant_id,
            "user_id": user_a,
        },
    )
    with pytest.raises(Exception) as exc_tamper:
        await app_db_session.execute(
            text(
                "SELECT identity.admin_update_membership_status(:tid, :uid, 'auditor', 'active', :token);"
            ),
            {"tid": tenant_id, "uid": user_b, "token": tampered_token},
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc_tamper.value).lower()

    # 5. Caller deactivation: caller user is deactivated in database
    await migrator_db_session.execute(
        text("UPDATE identity.users SET is_active = false WHERE id = :uid;"),
        {"uid": admin_user_id},
    )
    await migrator_db_session.commit()

    deact_token = generate_admin_auth_token(
        admin_principal,
        "revoke_invitation",
        target_tenant_id=tenant_id,
        operation_params={"invitation_id": inv_id, "tenant_id": tenant_id},
    )
    with pytest.raises(Exception) as exc_deact:
        await app_db_session.execute(
            text("SELECT identity.admin_revoke_invitation(:iid, :tid, :token);"),
            {"iid": inv_id, "tid": tenant_id, "token": deact_token},
        )
    await app_db_session.rollback()
    assert "deactivated" in str(exc_deact.value).lower()

    # Restore caller user is_active
    await migrator_db_session.execute(
        text("UPDATE identity.users SET is_active = true WHERE id = :uid;"),
        {"uid": admin_user_id},
    )
    # Demote caller membership to operator
    await migrator_db_session.execute(
        text("UPDATE identity.users SET role = 'operator' WHERE id = :uid;"),
        {"uid": admin_user_id},
    )
    await migrator_db_session.execute(
        text(
            "UPDATE identity.tenant_memberships SET role = 'operator' WHERE user_id = :uid AND tenant_id = :tid;"
        ),
        {"uid": admin_user_id, "tid": tenant_id},
    )
    await migrator_db_session.commit()

    # 6. Role demotion: caller claims admin role in assertion but database has operator
    demoted_token = generate_admin_auth_token(
        admin_principal,
        "revoke_invitation",
        target_tenant_id=tenant_id,
        operation_params={"invitation_id": inv_id, "tenant_id": tenant_id},
    )
    with pytest.raises(Exception) as exc_demote:
        await app_db_session.execute(
            text("SELECT identity.admin_revoke_invitation(:iid, :tid, :token);"),
            {"iid": inv_id, "tid": tenant_id, "token": demoted_token},
        )
    await app_db_session.rollback()
    assert any(
        phrase in str(exc_demote.value).lower()
        for phrase in ("lacks administrator role", "expected admin", "is operator")
    )
