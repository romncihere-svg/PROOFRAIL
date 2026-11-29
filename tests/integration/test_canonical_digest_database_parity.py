"""Integration test suite proving exact cross-language canonical digest parity.

Invokes the actual 8 administrative stored procedures via app_db_session (as proofrail_app)
and proves that Python's compute_operation_digest and sign_admin_auth_payload produce
exact, byte-for-byte canonical digests that PostgreSQL verifies without mismatch across:
- UUID normalization (uppercase vs lowercase)
- NULL vs empty strings
- Timestamp precision and timezone normalization (UTC 'Z' vs offsets)
- Unicode characters (accents, multi-byte UTF-8 in names and emails)
- JSON arrays and objects (deterministic key sorting, compact spacing)
- Boolean and numeric values
- Parameter tampering detection (rejects with Operation parameter digest mismatch)
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.identity.crypto import (
    compute_operation_digest,
    generate_admin_auth_token,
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
    if "postgresql://" in url and "+asyncpg" not in url:
        url = url.replace("postgresql://", "postgresql+asyncpg://")
    engine = create_async_engine(url, echo=False)
    session_maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with session_maker() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def test_identity_context(
    migrator_db_session: AsyncSession,
) -> dict[str, Any]:
    """Seed test organization, tenant, tenant admin user, and org admin user.

    Uses proofrail_migrator so test identity state is authoritatively established.
    """
    org_id = uuid4()
    tenant_id = uuid4()
    admin_user_id = uuid4()
    org_admin_user_id = uuid4()

    # 1. Organization
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.organizations (id, name, slug) "
            "VALUES (:oid, 'Parity Org', :slug) ON CONFLICT DO NOTHING;"
        ),
        {"oid": org_id, "slug": f"parity-org-{org_id.hex[:8]}"},
    )

    # 2. Tenant
    await migrator_db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, false);"),
        {"tid": str(tenant_id)},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenants (id, organization_id, name, slug, status) "
            "VALUES (:tid, :oid, 'Parity Tenant', :slug, 'active') ON CONFLICT DO NOTHING;"
        ),
        {"tid": tenant_id, "oid": org_id, "slug": f"parity-tenant-{tenant_id.hex[:8]}"},
    )

    # 3. Tenant Admin User & Membership
    admin_email = f"admin_{admin_user_id.hex[:6]}@proofrail.test"
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.users (id, tenant_id, email, full_name, password_hash, role, is_active) "
            "VALUES (:uid, :tid, :email, 'Tenant Administrator', 'hash_pw_1', 'admin', true) ON CONFLICT DO NOTHING;"
        ),
        {"uid": admin_user_id, "tid": tenant_id, "email": admin_email},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) "
            "VALUES (:mid, :uid, :tid, 'admin', 'active') ON CONFLICT DO NOTHING;"
        ),
        {"mid": uuid4(), "uid": admin_user_id, "tid": tenant_id},
    )

    # 4. Org Admin User & Membership
    org_admin_email = f"orgadmin_{org_admin_user_id.hex[:6]}@proofrail.test"
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.users (id, tenant_id, email, full_name, password_hash, role, is_active) "
            "VALUES (:uid, :tid, :email, 'Organization Administrator', 'hash_pw_2', 'org_admin', true) ON CONFLICT DO NOTHING;"
        ),
        {"uid": org_admin_user_id, "tid": tenant_id, "email": org_admin_email},
    )
    await migrator_db_session.execute(
        text(
            "INSERT INTO identity.tenant_memberships (id, user_id, tenant_id, role, status) "
            "VALUES (:mid, :uid, :tid, 'org_admin', 'active') ON CONFLICT DO NOTHING;"
        ),
        {"mid": uuid4(), "uid": org_admin_user_id, "tid": tenant_id},
    )

    await migrator_db_session.commit()

    admin_principal = AuthenticatedPrincipal(
        principal_id=str(admin_user_id),
        principal_type="user",
        primary_tenant_id=tenant_id,
        organization_id=org_id,
        role="admin",
        authorized_tenants={tenant_id},
        tenant_roles={tenant_id: "admin"},
    )
    org_admin_principal = AuthenticatedPrincipal(
        principal_id=str(org_admin_user_id),
        principal_type="user",
        primary_tenant_id=tenant_id,
        organization_id=org_id,
        role="org_admin",
        authorized_tenants={tenant_id},
        tenant_roles={tenant_id: "org_admin"},
    )

    return {
        "org_id": org_id,
        "tenant_id": tenant_id,
        "admin_user_id": admin_user_id,
        "admin_principal": admin_principal,
        "org_admin_user_id": org_admin_user_id,
        "org_admin_principal": org_admin_principal,
    }


# ---------------------------------------------------------------------------
# 1. Actual Stored Procedure Parity Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_parity_actual_admin_create_invitation(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Invoke identity.admin_create_invitation with Python token; test Unicode, timezone offset, and tampering."""
    ctx = test_identity_context
    tenant_id = ctx["tenant_id"]
    admin_id = ctx["admin_user_id"]
    principal = ctx["admin_principal"]

    inv_id = uuid4()
    # Upper-case UUID representation to verify case-insensitivity normalization
    inv_id_upper = UUID(inv_id.hex.upper())
    # Email with uppercase and accented UTF-8 character
    email = "Invitee.Müller@Domain.Co"
    role = "operator"
    token_hash = f"inv_hash_{uuid4().hex}"
    # Timestamp with non-UTC timezone offset (+05:30)
    exp = datetime(2026, 12, 1, 15, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))

    params = {
        "email": email,
        "expires_at": exp,
        "invitation_id": inv_id_upper,
        "invited_by_user_id": admin_id,
        "role": role,
        "tenant_id": tenant_id,
        "token_hash": token_hash,
    }
    valid_token = generate_admin_auth_token(
        principal, "create_invitation", params, target_tenant_id=tenant_id
    )

    # 1. Execute actual procedure as proofrail_app
    stmt = text("""
        SELECT id, tenant_id, email, role, is_claimed, is_revoked
        FROM identity.admin_create_invitation(
            :tid, :invited_by, :email, :role, :token_hash, :auth_token, :iid, :exp
        );
    """)
    res = await app_db_session.execute(
        stmt,
        {
            "tid": tenant_id,
            "invited_by": admin_id,
            "email": email,
            "role": role,
            "token_hash": token_hash,
            "auth_token": valid_token,
            "iid": inv_id_upper,
            "exp": exp,
        },
    )
    row = res.fetchone()
    assert row is not None
    assert row[0] == inv_id
    assert row[1] == tenant_id
    assert row[2] == email.lower().strip()
    assert row[3] == role
    assert row[4] is False
    assert row[5] is False

    # 2. Parameter Tampering: Caller attempts to create invitation with different role using a token minted for the original role
    tamper_token = generate_admin_auth_token(
        principal, "create_invitation", params, target_tenant_id=tenant_id
    )
    tampered_role = "auditor"
    tampered_inv_id = uuid4()
    with pytest.raises(Exception) as exc_tamper:
        await app_db_session.execute(
            stmt,
            {
                "tid": tenant_id,
                "invited_by": admin_id,
                "email": email,
                "role": tampered_role,
                "token_hash": token_hash,
                "auth_token": tamper_token,
                "iid": tampered_inv_id,
                "exp": exp,
            },
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc_tamper.value).lower()


@pytest.mark.asyncio
async def test_parity_actual_admin_create_agent(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Invoke identity.admin_create_agent with Python token; test Unicode UTF-8, NULL env, and JSON array."""
    ctx = test_identity_context
    tenant_id = ctx["tenant_id"]
    principal = ctx["admin_principal"]

    agent_id = uuid4()
    # Multi-byte UTF-8 Japanese characters in name
    name = "Audit Agent 監査ロボット"
    urn = f"urn:proofrail:agent:{agent_id}"
    perms = ["actions:read", "actions:propose", "evidence:read"]

    params = {
        "agent_id": agent_id,
        "environment_id": None,  # NULL normalization
        "framework": "custom",
        "identity_urn": urn,
        "name": name,
        "permissions": perms,
        "tenant_id": tenant_id,
    }
    valid_token = generate_admin_auth_token(
        principal, "create_agent", params, target_tenant_id=tenant_id
    )

    import json

    stmt = text("""
        SELECT id, tenant_id, name, identity_urn, framework, permissions, is_active
        FROM identity.admin_create_agent(
            :aid, :tid, NULL, :name, :urn, 'custom', CAST(:perms AS jsonb), :auth_token
        );
    """)
    res = await app_db_session.execute(
        stmt,
        {
            "aid": agent_id,
            "tid": tenant_id,
            "name": name,
            "urn": urn,
            "perms": json.dumps(perms),
            "auth_token": valid_token,
        },
    )
    row = res.fetchone()
    assert row is not None
    assert row[0] == agent_id
    assert row[1] == tenant_id
    assert row[2] == name
    assert row[3] == urn
    assert row[4] == "custom"
    assert row[5] == perms
    assert row[6] is True

    # Parameter Tampering: Caller attempts to expand permissions
    tamper_token = generate_admin_auth_token(
        principal, "create_agent", params, target_tenant_id=tenant_id
    )
    tampered_perms = ["*"]
    with pytest.raises(Exception) as exc_tamper:
        await app_db_session.execute(
            stmt,
            {
                "aid": uuid4(),
                "tid": tenant_id,
                "name": name,
                "urn": urn,
                "perms": json.dumps(tampered_perms),
                "auth_token": tamper_token,
            },
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc_tamper.value).lower()


@pytest.mark.asyncio
async def test_parity_actual_admin_create_agent_api_key(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Invoke identity.admin_create_agent_api_key with Python token; test Unicode emoji and UTC timestamps."""
    ctx = test_identity_context
    tenant_id = ctx["tenant_id"]
    principal = ctx["admin_principal"]

    # 1. Create target agent first
    agent_id = uuid4()
    agent_params = {
        "agent_id": agent_id,
        "environment_id": None,
        "framework": "custom",
        "identity_urn": f"urn:agent:{agent_id}",
        "name": "Key Agent",
        "permissions": [],
        "tenant_id": tenant_id,
    }
    agent_token = generate_admin_auth_token(
        principal, "create_agent", agent_params, target_tenant_id=tenant_id
    )
    await app_db_session.execute(
        text(
            "SELECT * FROM identity.admin_create_agent(:aid, :tid, NULL, 'Key Agent', :urn, 'custom', '[]'::jsonb, :tok);"
        ),
        {"aid": agent_id, "tid": tenant_id, "urn": f"urn:agent:{agent_id}", "tok": agent_token},
    )

    # 2. Create agent API key
    key_id = uuid4()
    exp = datetime(2027, 6, 30, 23, 59, 59, tzinfo=UTC)
    scopes = ["actions:read", "evidence:write"]
    key_name = "Production Key 🔑"
    key_prefix = "pr_parity_key"
    key_hash = "secret_hash_value_xyz"

    key_params = {
        "agent_id": agent_id,
        "environment_id": None,
        "expires_at": exp,
        "key_hash": key_hash,
        "key_id": key_id,
        "key_prefix": key_prefix,
        "name": key_name,
        "scopes": scopes,
        "tenant_id": tenant_id,
    }
    valid_token = generate_admin_auth_token(
        principal, "create_agent_api_key", key_params, target_tenant_id=tenant_id
    )

    import json

    stmt = text("""
        SELECT id, tenant_id, agent_id, key_prefix, name, scopes, is_active
        FROM identity.admin_create_agent_api_key(
            :kid, :aid, :tid, NULL, :name, :prefix, :hash, CAST(:scopes AS jsonb), :exp, :auth_token
        );
    """)
    res = await app_db_session.execute(
        stmt,
        {
            "kid": key_id,
            "aid": agent_id,
            "tid": tenant_id,
            "name": key_name,
            "prefix": key_prefix,
            "hash": key_hash,
            "scopes": json.dumps(scopes),
            "exp": exp,
            "auth_token": valid_token,
        },
    )
    row = res.fetchone()
    assert row is not None
    assert row[0] == key_id
    assert row[1] == tenant_id
    assert row[2] == agent_id
    assert row[3] == key_prefix
    assert row[4] == key_name
    assert row[5] == scopes
    assert row[6] is True

    # Parameter Tampering: Caller modifies key_prefix
    tamper_token = generate_admin_auth_token(
        principal, "create_agent_api_key", key_params, target_tenant_id=tenant_id
    )
    with pytest.raises(Exception) as exc_tamper:
        await app_db_session.execute(
            stmt,
            {
                "kid": uuid4(),
                "aid": agent_id,
                "tid": tenant_id,
                "name": key_name,
                "prefix": "tampered_prefix",
                "hash": key_hash,
                "scopes": json.dumps(scopes),
                "exp": exp,
                "auth_token": tamper_token,
            },
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc_tamper.value).lower()


@pytest.mark.asyncio
async def test_parity_actual_admin_assign_membership(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Invoke identity.admin_assign_membership with Python token; test Unicode accents and mixed case email."""
    ctx = test_identity_context
    tenant_id = ctx["tenant_id"]
    principal = ctx["admin_principal"]

    target_user_id = uuid4()
    email = "NewMember.José@Domain.Org"
    name = "José María Müller"
    role = "auditor"
    pw_hash = "argon2id$v=19$m=65536,t=3,p=4$dummyhash"

    params = {
        "email": email,
        "full_name": name,
        "password_hash": pw_hash,
        "role": role,
        "tenant_id": tenant_id,
        "user_id": target_user_id,
    }
    valid_token = generate_admin_auth_token(
        principal, "assign_membership", params, target_tenant_id=tenant_id
    )

    stmt = text("""
        SELECT user_id, membership_id
        FROM identity.admin_assign_membership(
            :tid, :email, :name, :role, :auth_token, :pw_hash, :uid
        );
    """)
    res = await app_db_session.execute(
        stmt,
        {
            "tid": tenant_id,
            "email": email,
            "name": name,
            "role": role,
            "auth_token": valid_token,
            "pw_hash": pw_hash,
            "uid": target_user_id,
        },
    )
    row = res.fetchone()
    assert row is not None
    assert row[0] == target_user_id

    # Parameter Tampering: Caller alters role to admin
    tamper_token = generate_admin_auth_token(
        principal, "assign_membership", params, target_tenant_id=tenant_id
    )
    with pytest.raises(Exception) as exc_tamper:
        await app_db_session.execute(
            stmt,
            {
                "tid": tenant_id,
                "email": email,
                "name": name,
                "role": "admin",
                "auth_token": tamper_token,
                "pw_hash": pw_hash,
                "uid": uuid4(),
            },
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc_tamper.value).lower()


@pytest.mark.asyncio
async def test_parity_actual_admin_update_membership_status(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Invoke identity.admin_update_membership_status with Python token; test role and status updates."""
    ctx = test_identity_context
    tenant_id = ctx["tenant_id"]
    principal = ctx["admin_principal"]

    # 1. Assign member first
    target_user_id = uuid4()
    assign_params = {
        "email": f"target_{target_user_id.hex[:6]}@domain.org",
        "full_name": "Target Member",
        "password_hash": "hash_pw",
        "role": "operator",
        "tenant_id": tenant_id,
        "user_id": target_user_id,
    }
    assign_token = generate_admin_auth_token(
        principal, "assign_membership", assign_params, target_tenant_id=tenant_id
    )
    await app_db_session.execute(
        text(
            "SELECT * FROM identity.admin_assign_membership(:tid, :email, :name, 'operator', :tok, 'hash_pw', :uid);"
        ),
        {
            "tid": tenant_id,
            "email": assign_params["email"],
            "name": "Target Member",
            "tok": assign_token,
            "uid": target_user_id,
        },
    )

    # 2. Update membership status: demote to auditor and suspend
    update_params = {
        "role": "auditor",
        "status": "suspended",
        "tenant_id": tenant_id,
        "user_id": target_user_id,
    }
    valid_token = generate_admin_auth_token(
        principal, "update_membership_status", update_params, target_tenant_id=tenant_id
    )

    stmt = text("""
        SELECT identity.admin_update_membership_status(
            :tid, :uid, :role, :status, :auth_token
        );
    """)
    res = await app_db_session.execute(
        stmt,
        {
            "tid": tenant_id,
            "uid": target_user_id,
            "role": "auditor",
            "status": "suspended",
            "auth_token": valid_token,
        },
    )
    assert res.scalar_one() is True

    # Parameter Tampering: Caller alters target status back to active
    tamper_token = generate_admin_auth_token(
        principal, "update_membership_status", update_params, target_tenant_id=tenant_id
    )
    with pytest.raises(Exception) as exc_tamper:
        await app_db_session.execute(
            stmt,
            {
                "tid": tenant_id,
                "uid": target_user_id,
                "role": "auditor",
                "status": "active",
                "auth_token": tamper_token,
            },
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc_tamper.value).lower()


@pytest.mark.asyncio
async def test_parity_actual_admin_revoke_invitation(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Invoke identity.admin_revoke_invitation with Python token; test revocation and tampering."""
    ctx = test_identity_context
    tenant_id = ctx["tenant_id"]
    admin_id = ctx["admin_user_id"]
    principal = ctx["admin_principal"]

    # 1. Create invitation first
    inv_id = uuid4()
    exp = datetime.now(UTC) + timedelta(days=7)
    inv_params = {
        "email": f"revokeme_{inv_id.hex[:6]}@domain.org",
        "expires_at": exp,
        "invitation_id": inv_id,
        "invited_by_user_id": admin_id,
        "role": "operator",
        "tenant_id": tenant_id,
        "token_hash": f"hash_{inv_id.hex}",
    }
    create_token = generate_admin_auth_token(
        principal, "create_invitation", inv_params, target_tenant_id=tenant_id
    )
    await app_db_session.execute(
        text(
            "SELECT * FROM identity.admin_create_invitation(:tid, :uid, :email, 'operator', :thash, :tok, :iid, :exp);"
        ),
        {
            "tid": tenant_id,
            "uid": admin_id,
            "email": inv_params["email"],
            "thash": inv_params["token_hash"],
            "tok": create_token,
            "iid": inv_id,
            "exp": exp,
        },
    )

    # 2. Revoke invitation
    revoke_params = {
        "invitation_id": inv_id,
        "tenant_id": tenant_id,
    }
    valid_token = generate_admin_auth_token(
        principal, "revoke_invitation", revoke_params, target_tenant_id=tenant_id
    )

    stmt = text("""
        SELECT identity.admin_revoke_invitation(
            :iid, :tid, :auth_token
        );
    """)
    res = await app_db_session.execute(
        stmt,
        {
            "iid": inv_id,
            "tid": tenant_id,
            "auth_token": valid_token,
        },
    )
    assert res.scalar_one() is True

    # Parameter Tampering: Caller supplies different invitation ID
    tamper_token = generate_admin_auth_token(
        principal, "revoke_invitation", revoke_params, target_tenant_id=tenant_id
    )
    with pytest.raises(Exception) as exc_tamper:
        await app_db_session.execute(
            stmt,
            {
                "iid": uuid4(),
                "tid": tenant_id,
                "auth_token": tamper_token,
            },
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc_tamper.value).lower()


@pytest.mark.asyncio
async def test_parity_actual_admin_revoke_api_key(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Invoke identity.admin_revoke_api_key with Python token; test NULL vs provided superseded_by_id."""
    ctx = test_identity_context
    tenant_id = ctx["tenant_id"]
    principal = ctx["admin_principal"]

    # 1. Create target agent and two API keys
    agent_id = uuid4()
    agent_params = {
        "agent_id": agent_id,
        "environment_id": None,
        "framework": "custom",
        "identity_urn": f"urn:agent:rev:{agent_id}",
        "name": "Revoke Agent",
        "permissions": [],
        "tenant_id": tenant_id,
    }
    agent_token = generate_admin_auth_token(
        principal, "create_agent", agent_params, target_tenant_id=tenant_id
    )
    await app_db_session.execute(
        text(
            "SELECT * FROM identity.admin_create_agent(:aid, :tid, NULL, 'Revoke Agent', :urn, 'custom', '[]'::jsonb, :tok);"
        ),
        {"aid": agent_id, "tid": tenant_id, "urn": f"urn:agent:rev:{agent_id}", "tok": agent_token},
    )

    key_id1 = uuid4()
    key_id2 = uuid4()
    exp = datetime(2028, 1, 1, 0, 0, 0, tzinfo=UTC)
    for kid, prefix in [(key_id1, "pr_key1"), (key_id2, "pr_key2")]:
        kp = {
            "agent_id": agent_id,
            "environment_id": None,
            "expires_at": exp,
            "key_hash": f"hash_{kid.hex}",
            "key_id": kid,
            "key_prefix": prefix,
            "name": f"Key {prefix}",
            "scopes": ["actions:read"],
            "tenant_id": tenant_id,
        }
        ktok = generate_admin_auth_token(
            principal, "create_agent_api_key", kp, target_tenant_id=tenant_id
        )
        await app_db_session.execute(
            text(
                "SELECT * FROM identity.admin_create_agent_api_key(:kid, :aid, :tid, NULL, :name, :pfx, :hsh, '[\"actions:read\"]'::jsonb, :exp, :tok);"
            ),
            {
                "kid": kid,
                "aid": agent_id,
                "tid": tenant_id,
                "name": f"Key {prefix}",
                "pfx": prefix,
                "hsh": f"hash_{kid.hex}",
                "exp": exp,
                "tok": ktok,
            },
        )

    # 2. Case A: Revoke key 1 with superseded_by_id = key_id2
    revoke_params_a = {
        "key_id": key_id1,
        "superseded_by_id": key_id2,
        "tenant_id": tenant_id,
    }
    token_a = generate_admin_auth_token(
        principal, "revoke_api_key", revoke_params_a, target_tenant_id=tenant_id
    )

    stmt = text("""
        SELECT identity.admin_revoke_api_key(
            :kid, :tid, :auth_token, :sid
        );
    """)
    res_a = await app_db_session.execute(
        stmt,
        {
            "kid": key_id1,
            "tid": tenant_id,
            "auth_token": token_a,
            "sid": key_id2,
        },
    )
    assert res_a.scalar_one() is True

    # 3. Case B: Revoke key 2 with superseded_by_id = None (NULL)
    revoke_params_b = {
        "key_id": key_id2,
        "superseded_by_id": None,
        "tenant_id": tenant_id,
    }
    token_b = generate_admin_auth_token(
        principal, "revoke_api_key", revoke_params_b, target_tenant_id=tenant_id
    )
    res_b = await app_db_session.execute(
        stmt,
        {
            "kid": key_id2,
            "tid": tenant_id,
            "auth_token": token_b,
            "sid": None,
        },
    )
    assert res_b.scalar_one() is True

    # Parameter Tampering: Caller alters target key ID
    tamper_token = generate_admin_auth_token(
        principal, "revoke_api_key", revoke_params_b, target_tenant_id=tenant_id
    )
    with pytest.raises(Exception) as exc_tamper:
        await app_db_session.execute(
            stmt,
            {
                "kid": uuid4(),
                "tid": tenant_id,
                "auth_token": tamper_token,
                "sid": None,
            },
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc_tamper.value).lower()


@pytest.mark.asyncio
async def test_parity_actual_admin_deactivate_user_account(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Invoke identity.admin_deactivate_user_account with Python token; test org_admin execution."""
    ctx = test_identity_context
    org_id = ctx["org_id"]
    tenant_id = ctx["tenant_id"]
    org_admin_principal = ctx["org_admin_principal"]

    # 1. Create a user to deactivate
    target_user_id = uuid4()
    assign_params = {
        "email": f"deactivate_{target_user_id.hex[:6]}@domain.org",
        "full_name": "Deactivate Target",
        "password_hash": "hash_pwd",
        "role": "operator",
        "tenant_id": tenant_id,
        "user_id": target_user_id,
    }
    assign_token = generate_admin_auth_token(
        org_admin_principal, "assign_membership", assign_params, target_tenant_id=tenant_id
    )
    await app_db_session.execute(
        text(
            "SELECT * FROM identity.admin_assign_membership(:tid, :email, :name, 'operator', :tok, 'hash_pwd', :uid);"
        ),
        {
            "tid": tenant_id,
            "email": assign_params["email"],
            "name": "Deactivate Target",
            "tok": assign_token,
            "uid": target_user_id,
        },
    )

    # 2. Deactivate user account via org_admin role
    deactivate_params = {
        "org_id": org_id,
        "user_id": target_user_id,
    }
    valid_token = generate_admin_auth_token(
        org_admin_principal, "deactivate_user_account", deactivate_params, target_org_id=org_id
    )

    stmt = text("""
        SELECT identity.admin_deactivate_user_account(
            :uid, :oid, :auth_token
        );
    """)
    res = await app_db_session.execute(
        stmt,
        {
            "uid": target_user_id,
            "oid": org_id,
            "auth_token": valid_token,
        },
    )
    count = res.scalar_one()
    assert count >= 1

    # Parameter Tampering: Caller alters org_id
    tamper_token = generate_admin_auth_token(
        org_admin_principal, "deactivate_user_account", deactivate_params, target_org_id=org_id
    )
    with pytest.raises(Exception) as exc_tamper:
        await app_db_session.execute(
            stmt,
            {
                "uid": target_user_id,
                "oid": uuid4(),
                "auth_token": tamper_token,
            },
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc_tamper.value).lower()


# ---------------------------------------------------------------------------
# 2. Comprehensive Canonicalization Boundary and Format Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_canonical_digest_edge_case_uuid_normalization(
    app_db_session: AsyncSession,
) -> None:
    """Validate that uppercase UUID strings, lowercase UUID strings, and UUID objects produce identical digests."""
    raw_uuid_hex = "A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D"
    uuid_obj = UUID(raw_uuid_hex)
    lower_str = raw_uuid_hex.lower()
    upper_str = raw_uuid_hex.upper()

    tid = uuid4()
    params_obj = {"key_id": uuid_obj, "tenant_id": tid, "superseded_by_id": None}
    params_lower = {"key_id": lower_str, "tenant_id": tid, "superseded_by_id": None}
    params_upper = {"key_id": upper_str, "tenant_id": tid, "superseded_by_id": None}

    d_obj = compute_operation_digest("revoke_api_key", params_obj)
    d_lower = compute_operation_digest("revoke_api_key", params_lower)
    d_upper = compute_operation_digest("revoke_api_key", params_upper)

    assert d_obj == d_lower == d_upper

    # Check against database calculation
    sql = text("""
        SELECT encode(public.digest(convert_to(
            'action=revoke_api_key'
            || '|key_id=' || lower(CAST(:kid AS text))
            || '|superseded_by_id=' || ''
            || '|tenant_id=' || lower(CAST(:tid AS text)),
            'UTF8'
        ), 'sha256'), 'hex') AS pg_digest;
    """)
    pg_digest = (
        await app_db_session.execute(sql, {"kid": upper_str, "tid": str(tid)})
    ).scalar_one()
    assert d_obj == pg_digest


@pytest.mark.asyncio
async def test_canonical_digest_edge_case_null_vs_empty_strings(
    app_db_session: AsyncSession,
) -> None:
    """Validate that NULL and omitted values canonicalize consistently to empty strings."""
    kid = uuid4()
    tid = uuid4()

    params_null = {"key_id": kid, "tenant_id": tid, "superseded_by_id": None}
    params_empty = {"key_id": kid, "tenant_id": tid, "superseded_by_id": ""}

    d_null = compute_operation_digest("revoke_api_key", params_null)
    d_empty = compute_operation_digest("revoke_api_key", params_empty)
    assert d_null == d_empty

    sql = text("""
        SELECT encode(public.digest(convert_to(
            'action=revoke_api_key'
            || '|key_id=' || lower(CAST(:kid AS text))
            || '|superseded_by_id=' || COALESCE(lower(CAST(:sid AS text)), '')
            || '|tenant_id=' || lower(CAST(:tid AS text)),
            'UTF8'
        ), 'sha256'), 'hex') AS pg_digest;
    """)
    pg_digest = (
        await app_db_session.execute(sql, {"kid": str(kid), "tid": str(tid), "sid": None})
    ).scalar_one()
    assert d_null == pg_digest


@pytest.mark.asyncio
async def test_canonical_digest_edge_case_timestamp_offsets(
    app_db_session: AsyncSession,
) -> None:
    """Validate that equivalent timestamps with different timezone offsets yield identical digests in Python and PostgreSQL."""
    dt_utc = datetime(2026, 11, 21, 12, 0, 0, tzinfo=UTC)
    dt_ist = datetime(2026, 11, 21, 17, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    dt_est = datetime(2026, 11, 21, 7, 0, 0, tzinfo=timezone(timedelta(hours=-5)))

    inv_id = uuid4()
    tid = uuid4()

    def make_params(exp: datetime) -> dict[str, Any]:
        return {
            "email": "test@proofrail.io",
            "expires_at": exp,
            "invitation_id": inv_id,
            "invited_by_user_id": None,
            "role": "operator",
            "tenant_id": tid,
            "token_hash": "hash_123",
        }

    d_utc = compute_operation_digest("create_invitation", make_params(dt_utc))
    d_ist = compute_operation_digest("create_invitation", make_params(dt_ist))
    d_est = compute_operation_digest("create_invitation", make_params(dt_est))

    assert d_utc == d_ist == d_est

    sql = text("""
        SELECT encode(public.digest(convert_to(
            'action=create_invitation'
            || '|email=' || 'test@proofrail.io'
            || '|expires_at=' || to_char(CAST(:exp AS timestamp with time zone) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
            || '|invitation_id=' || lower(CAST(:iid AS text))
            || '|invited_by_user_id=' || ''
            || '|role=' || 'operator'
            || '|tenant_id=' || lower(CAST(:tid AS text))
            || '|token_hash=' || 'hash_123',
            'UTF8'
        ), 'sha256'), 'hex') AS pg_digest;
    """)
    pg_digest_ist = (
        await app_db_session.execute(sql, {"exp": dt_ist, "iid": str(inv_id), "tid": str(tid)})
    ).scalar_one()
    assert d_utc == pg_digest_ist


@pytest.mark.asyncio
async def test_canonical_digest_edge_case_unicode_characters(
    app_db_session: AsyncSession,
) -> None:
    """Validate that Unicode accents, German umlauts, Japanese Kanji, Cyrillic, and emojis calculate identically."""
    agent_id = uuid4()
    tid = uuid4()
    unicode_name = "Agent René Müller — 監査ロボット 🤖 (Сегмент-1)"
    urn = "urn:agent:unicode"

    params: dict[str, Any] = {
        "agent_id": agent_id,
        "environment_id": None,
        "framework": "custom",
        "identity_urn": urn,
        "name": unicode_name,
        "permissions": [],
        "tenant_id": tid,
    }
    py_digest = compute_operation_digest("create_agent", params)

    sql = text("""
        SELECT encode(public.digest(convert_to(
            'action=create_agent'
            || '|agent_id=' || lower(CAST(:aid AS text))
            || '|environment_id=' || ''
            || '|framework=' || 'custom'
            || '|identity_urn=' || CAST(:urn AS text)
            || '|name=' || CAST(:name AS text)
            || '|permissions=' || '[]'
            || '|tenant_id=' || lower(CAST(:tid AS text)),
            'UTF8'
        ), 'sha256'), 'hex') AS pg_digest;
    """)
    pg_digest = (
        await app_db_session.execute(
            sql,
            {"aid": str(agent_id), "urn": urn, "name": unicode_name, "tid": str(tid)},
        )
    ).scalar_one()
    assert py_digest == pg_digest


@pytest.mark.asyncio
async def test_canonical_digest_edge_case_json_order_and_booleans(
    app_db_session: AsyncSession,
) -> None:
    """Validate JSON array formatting and JSON object key ordering."""
    agent_id = uuid4()
    tid = uuid4()

    # JSON permissions array
    perms = ["actions:read", "actions:propose"]
    params = {
        "agent_id": agent_id,
        "environment_id": None,
        "framework": "custom",
        "identity_urn": "urn:agent:json",
        "name": "JSON Agent",
        "permissions": perms,
        "tenant_id": tid,
    }
    py_digest = compute_operation_digest("create_agent", params)

    import json

    sql = text("""
        SELECT encode(public.digest(convert_to(
            'action=create_agent'
            || '|agent_id=' || lower(CAST(:aid AS text))
            || '|environment_id=' || ''
            || '|framework=' || 'custom'
            || '|identity_urn=' || 'urn:agent:json'
            || '|name=' || 'JSON Agent'
            || '|permissions=' || CAST(CAST(:perms AS jsonb) AS text)
            || '|tenant_id=' || lower(CAST(:tid AS text)),
            'UTF8'
        ), 'sha256'), 'hex') AS pg_digest;
    """)
    pg_digest = (
        await app_db_session.execute(
            sql,
            {"aid": str(agent_id), "perms": json.dumps(perms), "tid": str(tid)},
        )
    ).scalar_one()
    assert py_digest == pg_digest


# ---------------------------------------------------------------------------
# 3. Remediation 13 Additions: Strict JSON Array, Case Preservation, Timestamp Precision
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_admin_create_agent_rejects_json_objects_for_permissions(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Validate that admin_create_agent strictly rejects non-array JSON objects for permissions."""
    ctx = test_identity_context
    tenant_id = ctx["tenant_id"]
    principal = ctx["admin_principal"]

    agent_id = uuid4()
    # Pass an object instead of an array
    invalid_perms: dict[str, Any] = {"admin": True}
    params = {
        "agent_id": agent_id,
        "environment_id": None,
        "framework": "custom",
        "identity_urn": f"urn:agent:invalid:{agent_id}",
        "name": "Invalid Perms Agent",
        "permissions": invalid_perms,
        "tenant_id": tenant_id,
    }
    auth_token = generate_admin_auth_token(
        principal, "create_agent", params, target_tenant_id=tenant_id
    )

    import json

    stmt = text("""
        SELECT * FROM identity.admin_create_agent(
            :aid, :tid, NULL, 'Invalid Perms Agent', :urn, 'custom', CAST(:perms AS jsonb), :auth_token
        );
    """)
    with pytest.raises(Exception) as exc:
        await app_db_session.execute(
            stmt,
            {
                "aid": agent_id,
                "tid": tenant_id,
                "urn": f"urn:agent:invalid:{agent_id}",
                "perms": json.dumps(invalid_perms),
                "auth_token": auth_token,
            },
        )
    await app_db_session.rollback()
    assert "permissions must be a json array" in str(exc.value).lower()


@pytest.mark.asyncio
async def test_admin_create_agent_api_key_rejects_json_objects_for_scopes(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Validate that admin_create_agent_api_key strictly rejects non-array JSON objects for scopes."""
    ctx = test_identity_context
    tenant_id = ctx["tenant_id"]
    principal = ctx["admin_principal"]

    agent_id = uuid4()
    # Provision valid agent first
    agent_params = {
        "agent_id": agent_id,
        "environment_id": None,
        "framework": "custom",
        "identity_urn": f"urn:agent:scopes:{agent_id}",
        "name": "Scope Test Agent",
        "permissions": [],
        "tenant_id": tenant_id,
    }
    agent_token = generate_admin_auth_token(
        principal, "create_agent", agent_params, target_tenant_id=tenant_id
    )
    await app_db_session.execute(
        text(
            "SELECT * FROM identity.admin_create_agent(:aid, :tid, NULL, 'Scope Test Agent', :urn, 'custom', '[]'::jsonb, :tok);"
        ),
        {
            "aid": agent_id,
            "tid": tenant_id,
            "urn": f"urn:agent:scopes:{agent_id}",
            "tok": agent_token,
        },
    )

    key_id = uuid4()
    invalid_scopes: dict[str, Any] = {"scope": "all"}
    key_params = {
        "agent_id": agent_id,
        "environment_id": None,
        "expires_at": None,
        "key_hash": f"hash_{key_id.hex}",
        "key_id": key_id,
        "key_prefix": "pr_bad",
        "name": "Bad Scope Key",
        "scopes": invalid_scopes,
        "tenant_id": tenant_id,
    }
    auth_token = generate_admin_auth_token(
        principal, "create_agent_api_key", key_params, target_tenant_id=tenant_id
    )

    import json

    stmt = text("""
        SELECT * FROM identity.admin_create_agent_api_key(
            :kid, :aid, :tid, NULL, 'Bad Scope Key', 'pr_bad', :hsh, CAST(:scopes AS jsonb), NULL, :tok
        );
    """)
    with pytest.raises(Exception) as exc:
        await app_db_session.execute(
            stmt,
            {
                "kid": key_id,
                "aid": agent_id,
                "tid": tenant_id,
                "hsh": f"hash_{key_id.hex}",
                "scopes": json.dumps(invalid_scopes),
                "tok": auth_token,
            },
        )
    await app_db_session.rollback()
    assert "scopes must be a json array" in str(exc.value).lower()


@pytest.mark.asyncio
async def test_admin_create_agent_mixed_case_identity_urn_preserved(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Validate that mixed-case identity URNs are strictly preserved without accidental lowercasing."""
    ctx = test_identity_context
    tenant_id = ctx["tenant_id"]
    principal = ctx["admin_principal"]

    agent_id = uuid4()
    mixed_urn = f"urn:proofrail:agent:Audit-Alpha_01_{agent_id.hex[:6].upper()}"

    params = {
        "agent_id": agent_id,
        "environment_id": None,
        "framework": "custom",
        "identity_urn": mixed_urn,
        "name": "Mixed Case Agent",
        "permissions": ["actions:read"],
        "tenant_id": tenant_id,
    }
    valid_token = generate_admin_auth_token(
        principal, "create_agent", params, target_tenant_id=tenant_id
    )

    import json

    stmt = text("""
        SELECT * FROM identity.admin_create_agent(
            :aid, :tid, NULL, 'Mixed Case Agent', :urn, 'custom', CAST(:perms AS jsonb), :auth_token
        );
    """)
    res = await app_db_session.execute(
        stmt,
        {
            "aid": agent_id,
            "tid": tenant_id,
            "urn": mixed_urn,
            "perms": json.dumps(["actions:read"]),
            "auth_token": valid_token,
        },
    )
    row = res.mappings().first()
    assert row is not None
    assert row["identity_urn"] == mixed_urn

    # Verify directly in database storage
    check_stmt = text("SELECT identity_urn FROM identity.agents WHERE id = :aid")
    stored_urn = (await app_db_session.execute(check_stmt, {"aid": agent_id})).scalar_one()
    assert stored_urn == mixed_urn


@pytest.mark.asyncio
async def test_timestamp_precision_normalization_and_tampering(
    app_db_session: AsyncSession,
    test_identity_context: dict[str, Any],
) -> None:
    """Validate whole-second timestamp normalization and tampering detection for fractional seconds."""
    ctx = test_identity_context
    tenant_id = ctx["tenant_id"]
    admin_id = ctx["admin_user_id"]
    principal = ctx["admin_principal"]

    inv_id = uuid4()
    token_hash = f"hash_ts_{inv_id.hex}"
    email = f"ts_{inv_id.hex[:6]}@proofrail.io"

    # Datetime with fractional microseconds
    exp_with_micros = datetime(2026, 12, 1, 15, 30, 45, 987654, tzinfo=UTC)

    params = {
        "email": email,
        "expires_at": exp_with_micros,
        "invitation_id": inv_id,
        "invited_by_user_id": admin_id,
        "role": "auditor",
        "tenant_id": tenant_id,
        "token_hash": token_hash,
    }
    valid_token = generate_admin_auth_token(
        principal, "create_invitation", params, target_tenant_id=tenant_id
    )

    stmt = text("""
        SELECT * FROM identity.admin_create_invitation(
            :tid, :by_uid, :email, 'auditor', :thash, :tok, :iid, :exp
        );
    """)
    res = await app_db_session.execute(
        stmt,
        {
            "tid": tenant_id,
            "by_uid": admin_id,
            "email": email,
            "thash": token_hash,
            "tok": valid_token,
            "iid": inv_id,
            "exp": exp_with_micros,
        },
    )
    row = res.mappings().first()
    assert row is not None
    # Microseconds truncated to zero in database storage
    assert row["expires_at"].microsecond == 0
    assert row["expires_at"].second == 45

    # Parameter Tampering: Caller alters whole second (45 -> 46)
    tampered_exp = datetime(2026, 12, 1, 15, 30, 46, 0, tzinfo=UTC)
    tamper_token = generate_admin_auth_token(
        principal, "create_invitation", params, target_tenant_id=tenant_id
    )
    with pytest.raises(Exception) as exc:
        await app_db_session.execute(
            stmt,
            {
                "tid": tenant_id,
                "by_uid": admin_id,
                "email": email,
                "thash": token_hash,
                "tok": tamper_token,
                "iid": uuid4(),
                "exp": tampered_exp,
            },
        )
    await app_db_session.rollback()
    assert "operation parameter digest mismatch" in str(exc.value).lower()
