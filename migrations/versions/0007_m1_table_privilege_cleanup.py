"""M1 Security Remediation 8: Complete Table-Level Privilege Revocation.

Revokes all inherited and remaining table-level privileges on identity tables:
1. Replaces direct INSERT on identity.api_keys, identity.user_invitations, and identity.agents
   with controlled database procedures:
   - identity.admin_create_invitation
   - identity.admin_create_agent
   - identity.admin_create_agent_api_key
   Owned by proofrail_identity_fn_owner with fixed search_path = identity, pg_temp.
2. Explicitly revokes ALL table-level privileges from proofrail_app, proofrail_auth, and PUBLIC
   across all 8 tables in schema identity.
3. Regrants strictly column-level permissions for required operational access, ensuring
   zero table-level entries in information_schema.role_table_grants for schema identity.
4. Revokes all sequence privileges in schema identity.

Revision ID: 0007_m1_privilege_cleanup
Revises: 0006_m1_privilege_hardening
Create Date: 2026-11-21 18:25:00.000000
"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0007_m1_privilege_cleanup"
down_revision: str | None = "0006_m1_privilege_hardening"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Define Controlled Provisioning Functions
    op.execute(
        """
        -- Controlled user invitation creation
        DROP FUNCTION IF EXISTS identity.admin_create_invitation(uuid, uuid, character varying, character varying, character varying, uuid, timestamp with time zone);
        CREATE OR REPLACE FUNCTION identity.admin_create_invitation(
            p_tenant_id uuid,
            p_invited_by_user_id uuid,
            p_email character varying,
            p_role character varying,
            p_token_hash character varying,
            p_invitation_id uuid DEFAULT NULL,
            p_expires_at timestamp with time zone DEFAULT NULL
        )
        RETURNS TABLE (
            id uuid,
            tenant_id uuid,
            email character varying,
            role character varying,
            expires_at timestamp with time zone,
            is_claimed boolean,
            claimed_at timestamp with time zone,
            claimed_by_user_id uuid,
            is_revoked boolean,
            revoked_at timestamp with time zone,
            revoked_by_user_id uuid,
            invited_by_user_id uuid,
            created_at timestamp with time zone
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        DECLARE
            v_id uuid;
            v_expires_at timestamp with time zone;
            v_now timestamp with time zone := clock_timestamp();
        BEGIN
            IF p_tenant_id IS NULL OR p_email IS NULL OR p_role IS NULL OR p_token_hash IS NULL THEN
                RAISE EXCEPTION 'tenant_id, email, role, and token_hash are required';
            END IF;

            IF NOT EXISTS (SELECT 1 FROM identity.tenants t WHERE t.id = p_tenant_id AND t.status = 'active') THEN
                RAISE EXCEPTION 'Target tenant % does not exist or is not active', p_tenant_id;
            END IF;

            IF p_role NOT IN ('admin', 'operator', 'auditor', 'org_admin') THEN
                RAISE EXCEPTION 'Invalid role: %', p_role;
            END IF;

            IF p_invited_by_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM identity.users u WHERE u.id = p_invited_by_user_id) THEN
                RAISE EXCEPTION 'Inviting user % does not exist', p_invited_by_user_id;
            END IF;

            v_id := COALESCE(p_invitation_id, gen_random_uuid());
            v_expires_at := COALESCE(p_expires_at, v_now + interval '7 days');

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            INSERT INTO identity.user_invitations (
                id, tenant_id, email, role, invitation_token_hash, expires_at,
                is_claimed, is_revoked, invited_by_user_id, created_at
            ) VALUES (
                v_id, p_tenant_id, lower(p_email), p_role, p_token_hash, v_expires_at,
                FALSE, FALSE, p_invited_by_user_id, v_now
            );

            RETURN QUERY
            SELECT ui.id, ui.tenant_id, ui.email, ui.role, ui.expires_at,
                   ui.is_claimed, ui.claimed_at, ui.claimed_by_user_id,
                   ui.is_revoked, ui.revoked_at, ui.revoked_by_user_id,
                   ui.invited_by_user_id, ui.created_at
            FROM identity.user_invitations ui
            WHERE ui.id = v_id;
        END;
        $$;

        -- Controlled agent creation
        DROP FUNCTION IF EXISTS identity.admin_create_agent(uuid, uuid, uuid, character varying, character varying, character varying, jsonb);
        CREATE OR REPLACE FUNCTION identity.admin_create_agent(
            p_agent_id uuid,
            p_tenant_id uuid,
            p_environment_id uuid,
            p_name character varying,
            p_identity_urn character varying,
            p_framework character varying,
            p_permissions jsonb
        )
        RETURNS TABLE (
            id uuid,
            tenant_id uuid,
            environment_id uuid,
            name character varying,
            framework character varying,
            identity_urn character varying,
            permissions jsonb,
            is_active boolean,
            created_at timestamp with time zone,
            updated_at timestamp with time zone
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        DECLARE
            v_id uuid;
            v_now timestamp with time zone := clock_timestamp();
            v_perms jsonb;
        BEGIN
            IF p_tenant_id IS NULL OR p_name IS NULL OR p_identity_urn IS NULL THEN
                RAISE EXCEPTION 'tenant_id, name, and identity_urn are required';
            END IF;

            IF NOT EXISTS (SELECT 1 FROM identity.tenants t WHERE t.id = p_tenant_id AND t.status = 'active') THEN
                RAISE EXCEPTION 'Target tenant % does not exist or is not active', p_tenant_id;
            END IF;

            IF p_environment_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM identity.environments e WHERE e.id = p_environment_id AND e.tenant_id = p_tenant_id
            ) THEN
                RAISE EXCEPTION 'Environment % does not belong to tenant %', p_environment_id, p_tenant_id;
            END IF;

            v_id := COALESCE(p_agent_id, gen_random_uuid());
            v_perms := COALESCE(p_permissions, '[]'::jsonb);

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            INSERT INTO identity.agents (
                id, tenant_id, environment_id, name, framework,
                identity_urn, permissions, is_active, created_at, updated_at
            ) VALUES (
                v_id, p_tenant_id, p_environment_id, p_name, COALESCE(p_framework, 'custom'),
                p_identity_urn, v_perms, TRUE, v_now, v_now
            );

            RETURN QUERY
            SELECT a.id, a.tenant_id, a.environment_id, a.name, a.framework,
                   a.identity_urn, a.permissions, a.is_active, a.created_at, a.updated_at
            FROM identity.agents a
            WHERE a.id = v_id;
        END;
        $$;

        -- Controlled agent API key creation
        DROP FUNCTION IF EXISTS identity.admin_create_agent_api_key(uuid, uuid, uuid, uuid, character varying, character varying, character varying, jsonb, timestamp with time zone);
        CREATE OR REPLACE FUNCTION identity.admin_create_agent_api_key(
            p_key_id uuid,
            p_agent_id uuid,
            p_tenant_id uuid,
            p_environment_id uuid,
            p_name character varying,
            p_key_prefix character varying,
            p_key_hash character varying,
            p_scopes jsonb,
            p_expires_at timestamp with time zone
        )
        RETURNS TABLE (
            id uuid,
            tenant_id uuid,
            agent_id uuid,
            environment_id uuid,
            key_prefix character varying,
            name character varying,
            scopes jsonb,
            is_active boolean,
            expires_at timestamp with time zone,
            revoked_at timestamp with time zone,
            superseded_by_id uuid,
            last_used_at timestamp with time zone,
            created_at timestamp with time zone
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        DECLARE
            v_id uuid;
            v_now timestamp with time zone := clock_timestamp();
            v_scopes jsonb;
        BEGIN
            IF p_tenant_id IS NULL OR p_agent_id IS NULL OR p_key_prefix IS NULL OR p_key_hash IS NULL THEN
                RAISE EXCEPTION 'tenant_id, agent_id, key_prefix, and key_hash are required';
            END IF;

            IF NOT EXISTS (SELECT 1 FROM identity.tenants t WHERE t.id = p_tenant_id AND t.status = 'active') THEN
                RAISE EXCEPTION 'Target tenant % does not exist or is not active', p_tenant_id;
            END IF;

            IF NOT EXISTS (SELECT 1 FROM identity.agents a WHERE a.id = p_agent_id AND a.tenant_id = p_tenant_id) THEN
                RAISE EXCEPTION 'Agent % does not belong to tenant %', p_agent_id, p_tenant_id;
            END IF;

            IF p_environment_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM identity.environments e WHERE e.id = p_environment_id AND e.tenant_id = p_tenant_id
            ) THEN
                RAISE EXCEPTION 'Environment % does not belong to tenant %', p_environment_id, p_tenant_id;
            END IF;

            v_id := COALESCE(p_key_id, gen_random_uuid());
            v_scopes := COALESCE(p_scopes, '["actions:propose", "actions:read"]'::jsonb);

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            INSERT INTO identity.api_keys (
                id, tenant_id, agent_id, environment_id, key_prefix, key_hash,
                name, scopes, is_active, expires_at, created_at
            ) VALUES (
                v_id, p_tenant_id, p_agent_id, p_environment_id, p_key_prefix, p_key_hash,
                COALESCE(p_name, 'Agent API Key'), v_scopes, TRUE, p_expires_at, v_now
            );

            RETURN QUERY
            SELECT k.id, k.tenant_id, k.agent_id, k.environment_id, k.key_prefix,
                   k.name, k.scopes, k.is_active, k.expires_at, k.revoked_at,
                   k.superseded_by_id, k.last_used_at, k.created_at
            FROM identity.api_keys k
            WHERE k.id = v_id;
        END;
        $$;
        """
    )

    # 2. Transfer Function Ownership and Configure ACLs
    op.execute(
        """
        CALL identity.set_function_owner('identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,uuid,timestamp with time zone)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone)', 'proofrail_identity_fn_owner');

        CALL identity.configure_function_acl('identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,uuid,timestamp with time zone)', true, false);
        CALL identity.configure_function_acl('identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb)', true, false);
        CALL identity.configure_function_acl('identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone)', true, false);

        GRANT EXECUTE ON FUNCTION identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,uuid,timestamp with time zone) TO proofrail_migrator;
        GRANT EXECUTE ON FUNCTION identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb) TO proofrail_migrator;
        GRANT EXECUTE ON FUNCTION identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone) TO proofrail_migrator;
        """
    )

    # 3. Exhaustive Table-Level Revocation across all 8 Identity Tables
    op.execute(
        """
        -- Revoke all table-level privileges from application runtime and authentication roles
        REVOKE ALL PRIVILEGES ON identity.users FROM proofrail_app, proofrail_auth, PUBLIC;
        REVOKE ALL PRIVILEGES ON identity.api_keys FROM proofrail_app, proofrail_auth, PUBLIC;
        REVOKE ALL PRIVILEGES ON identity.agents FROM proofrail_app, proofrail_auth, PUBLIC;
        REVOKE ALL PRIVILEGES ON identity.tenant_memberships FROM proofrail_app, proofrail_auth, PUBLIC;
        REVOKE ALL PRIVILEGES ON identity.user_invitations FROM proofrail_app, proofrail_auth, PUBLIC;
        REVOKE ALL PRIVILEGES ON identity.tenants FROM proofrail_app, proofrail_auth, PUBLIC;
        REVOKE ALL PRIVILEGES ON identity.organizations FROM proofrail_app, proofrail_auth, PUBLIC;
        REVOKE ALL PRIVILEGES ON identity.environments FROM proofrail_app, proofrail_auth, PUBLIC;

        -- Revoke sequence access in schema identity
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA identity FROM proofrail_app, proofrail_auth, PUBLIC;
        ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA identity REVOKE ALL ON TABLES FROM proofrail_app, proofrail_auth, PUBLIC;
        ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA identity REVOKE ALL ON SEQUENCES FROM proofrail_app, proofrail_auth, PUBLIC;
        """
    )

    # 4. Strictly Scoped Column-Level Grants
    op.execute(
        """
        -- 1. identity.users: Non-sensitive SELECT for both; narrow UPDATE for profile fields only
        GRANT SELECT (
            id, tenant_id, email, full_name, role, is_active, last_login_at, created_at, updated_at
        ) ON identity.users TO proofrail_app, proofrail_auth;
        GRANT UPDATE (full_name, updated_at) ON identity.users TO proofrail_app;

        -- 2. identity.api_keys: Non-sensitive SELECT only (key_hash excluded); ZERO direct DML
        GRANT SELECT (
            id, tenant_id, agent_id, environment_id, key_prefix, name, scopes, is_active,
            expires_at, revoked_at, superseded_by_id, last_used_at, created_at
        ) ON identity.api_keys TO proofrail_app;

        -- 3. identity.agents: Non-sensitive SELECT only; ZERO direct DML
        GRANT SELECT (
            id, tenant_id, environment_id, name, framework, identity_urn,
            permissions, is_active, created_at, updated_at
        ) ON identity.agents TO proofrail_app;

        -- 4. identity.tenant_memberships: Non-sensitive SELECT only; ZERO direct DML
        GRANT SELECT (
            id, tenant_id, user_id, role, status, created_at, updated_at
        ) ON identity.tenant_memberships TO proofrail_app;

        -- 5. identity.user_invitations: Non-sensitive SELECT only (token_hash excluded); ZERO direct DML
        GRANT SELECT (
            id, tenant_id, email, role, expires_at, is_claimed, claimed_at, claimed_by_user_id,
            is_revoked, revoked_at, revoked_by_user_id, invited_by_user_id, created_at
        ) ON identity.user_invitations TO proofrail_app;

        -- 6. identity.tenants: Scoped SELECT and INSERT
        GRANT SELECT (
            id, organization_id, name, slug, status, quotas, created_at, updated_at
        ), INSERT (
            id, organization_id, name, slug, status, quotas, created_at, updated_at
        ) ON identity.tenants TO proofrail_app;
        GRANT SELECT (
            id, organization_id, name, slug, status
        ) ON identity.tenants TO proofrail_auth;

        -- 7. identity.organizations: Scoped SELECT and INSERT
        GRANT SELECT (
            id, name, slug, billing_tier, created_at, updated_at
        ), INSERT (
            id, name, slug, billing_tier, created_at, updated_at
        ) ON identity.organizations TO proofrail_app;

        -- 8. identity.environments: Scoped SELECT and INSERT
        GRANT SELECT (
            id, tenant_id, name, slug, is_production, created_at
        ), INSERT (
            id, tenant_id, name, slug, is_production, created_at
        ) ON identity.environments TO proofrail_app;
        """
    )


def downgrade() -> None:
    # Downgrade leaves strict least-privilege security boundaries intact
    pass
