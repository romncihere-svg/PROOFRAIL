"""M1 Security Remediation 5 & 6: Credential Isolation, DML Privilege Elimination, and Controlled State Transitions.

Revision ID: 0005_m1_credential_isolation
Revises: 0004_m1_function_security
Create Date: 2026-11-21 16:30:00.000000

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0005_m1_credential_isolation"
down_revision: str | None = "0004_m1_function_security"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Ensure schema usage on proofrail_auth and proofrail_identity_fn_owner
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_auth') THEN
                GRANT USAGE ON SCHEMA identity TO proofrail_auth;
            END IF;
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_identity_fn_owner') THEN
                GRANT USAGE ON SCHEMA identity TO proofrail_identity_fn_owner;
            END IF;
        END $$;
        """
    )

    # 2. Principle of Least Privilege: Zero default privileges in schema identity for proofrail_app
    op.execute(
        """
        ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA identity
            REVOKE ALL ON TABLES FROM proofrail_app;
        ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA identity
            REVOKE ALL ON SEQUENCES FROM proofrail_app;
        """
    )

    # 3. Grant full table execution privileges to proofrail_identity_fn_owner for controlled functions
    op.execute(
        """
        GRANT SELECT, INSERT, UPDATE, DELETE ON identity.tenant_memberships TO proofrail_identity_fn_owner;
        GRANT SELECT, INSERT, UPDATE ON identity.users TO proofrail_identity_fn_owner;
        GRANT SELECT, INSERT, UPDATE ON identity.user_invitations TO proofrail_identity_fn_owner;
        GRANT SELECT, INSERT, UPDATE ON identity.api_keys TO proofrail_identity_fn_owner;
        GRANT SELECT, INSERT, UPDATE ON identity.agents TO proofrail_identity_fn_owner;
        GRANT SELECT ON identity.tenants, identity.organizations, identity.environments TO proofrail_identity_fn_owner;
        """
    )

    # 4. Define Controlled Security Definer Functions for Security-Sensitive State Transitions
    op.execute(
        """
        -- Overloaded claim_user_invitation supporting atomic user provisioning, password setting, and membership activation
        DROP FUNCTION IF EXISTS identity.claim_user_invitation(VARCHAR, UUID, VARCHAR, UUID, VARCHAR, VARCHAR);
        CREATE OR REPLACE FUNCTION identity.claim_user_invitation(
            p_invitation_token_hash VARCHAR,
            p_user_id UUID,
            p_email VARCHAR,
            p_tenant_id UUID,
            p_full_name VARCHAR,
            p_password_hash VARCHAR
        )
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        DECLARE
            v_inv_role VARCHAR;
            v_user_exists BOOLEAN;
            v_mem_id UUID;
        BEGIN
            IF p_invitation_token_hash IS NULL OR p_user_id IS NULL OR p_email IS NULL OR p_tenant_id IS NULL THEN
                RETURN FALSE;
            END IF;

            -- 1. Find valid invitation atomically
            SELECT role INTO v_inv_role
            FROM identity.user_invitations
            WHERE invitation_token_hash = p_invitation_token_hash
              AND lower(email) = lower(p_email)
              AND tenant_id = p_tenant_id
              AND is_claimed = FALSE
              AND is_revoked = FALSE
              AND expires_at > clock_timestamp();

            IF NOT FOUND THEN
                RETURN FALSE;
            END IF;

            -- 2. Bind current tenant context for RLS compliance
            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            -- 3. Provision or link user record FIRST (satisfying fk_user_invitations_claimed_by)
            SELECT EXISTS(SELECT 1 FROM identity.users WHERE id = p_user_id) INTO v_user_exists;
            IF NOT v_user_exists THEN
                INSERT INTO identity.users (
                    id, tenant_id, email, full_name, role, password_hash, is_active, created_at, updated_at
                ) VALUES (
                    p_user_id, p_tenant_id, p_email, p_full_name, v_inv_role, p_password_hash, TRUE, clock_timestamp(), clock_timestamp()
                );
            ELSE
                UPDATE identity.users
                SET full_name = COALESCE(p_full_name, full_name),
                    password_hash = COALESCE(p_password_hash, password_hash),
                    updated_at = clock_timestamp()
                WHERE id = p_user_id;
            END IF;

            -- 4. Mark invitation claimed
            UPDATE identity.user_invitations
            SET is_claimed = TRUE,
                claimed_at = clock_timestamp(),
                claimed_by_user_id = p_user_id
            WHERE invitation_token_hash = p_invitation_token_hash
              AND lower(email) = lower(p_email)
              AND tenant_id = p_tenant_id
              AND is_claimed = FALSE;

            -- 4. Establish or update tenant membership
            SELECT id INTO v_mem_id
            FROM identity.tenant_memberships
            WHERE user_id = p_user_id AND tenant_id = p_tenant_id;

            IF v_mem_id IS NULL THEN
                INSERT INTO identity.tenant_memberships (
                    id, user_id, tenant_id, role, status, created_at, updated_at
                ) VALUES (
                    gen_random_uuid(), p_user_id, p_tenant_id, v_inv_role, 'active', clock_timestamp(), clock_timestamp()
                );
            ELSE
                UPDATE identity.tenant_memberships
                SET role = v_inv_role,
                    status = 'active',
                    updated_at = clock_timestamp()
                WHERE id = v_mem_id;
            END IF;

            RETURN TRUE;
        END;
        $$;

        -- Admin membership assignment and user provisioning
        DROP FUNCTION IF EXISTS identity.admin_assign_membership(UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID);
        CREATE OR REPLACE FUNCTION identity.admin_assign_membership(
            p_tenant_id UUID,
            p_email VARCHAR,
            p_full_name VARCHAR,
            p_role VARCHAR,
            p_password_hash VARCHAR DEFAULT NULL,
            p_user_id UUID DEFAULT NULL
        )
        RETURNS TABLE (user_id UUID, membership_id UUID)
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        DECLARE
            v_user_id UUID;
            v_mem_id UUID;
        BEGIN
            IF p_tenant_id IS NULL OR p_email IS NULL OR p_role IS NULL THEN
                RAISE EXCEPTION 'tenant_id, email, and role are required';
            END IF;

            IF NOT EXISTS (SELECT 1 FROM identity.tenants WHERE id = p_tenant_id AND status = 'active') THEN
                RAISE EXCEPTION 'Target tenant % does not exist or is not active', p_tenant_id;
            END IF;

            IF p_role NOT IN ('admin', 'operator', 'auditor', 'org_admin') THEN
                RAISE EXCEPTION 'Invalid role: %', p_role;
            END IF;

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            -- Find or create user
            SELECT id INTO v_user_id FROM identity.users WHERE lower(email) = lower(p_email);
            IF v_user_id IS NULL THEN
                v_user_id := COALESCE(p_user_id, gen_random_uuid());
                INSERT INTO identity.users (
                    id, tenant_id, email, full_name, role, password_hash, is_active, created_at, updated_at
                ) VALUES (
                    v_user_id, p_tenant_id, p_email, p_full_name, p_role, p_password_hash, TRUE, clock_timestamp(), clock_timestamp()
                );
            ELSE
                UPDATE identity.users
                SET full_name = COALESCE(p_full_name, full_name),
                    password_hash = COALESCE(p_password_hash, password_hash),
                    updated_at = clock_timestamp()
                WHERE id = v_user_id;
            END IF;

            -- Provision or update membership
            SELECT tm.id INTO v_mem_id
            FROM identity.tenant_memberships tm
            WHERE tm.user_id = v_user_id AND tm.tenant_id = p_tenant_id;

            IF v_mem_id IS NULL THEN
                v_mem_id := gen_random_uuid();
                INSERT INTO identity.tenant_memberships (
                    id, user_id, tenant_id, role, status, created_at, updated_at
                ) VALUES (
                    v_mem_id, v_user_id, p_tenant_id, p_role, 'active', clock_timestamp(), clock_timestamp()
                );
            ELSE
                UPDATE identity.tenant_memberships tm
                SET role = p_role,
                    status = 'active',
                    updated_at = clock_timestamp()
                WHERE tm.id = v_mem_id;
            END IF;

            RETURN QUERY SELECT v_user_id, v_mem_id;
        END;
        $$;

        -- Admin membership status or role update
        DROP FUNCTION IF EXISTS identity.admin_update_membership_status(UUID, UUID, VARCHAR, VARCHAR);
        CREATE OR REPLACE FUNCTION identity.admin_update_membership_status(
            p_tenant_id UUID,
            p_user_id UUID,
            p_role VARCHAR,
            p_status VARCHAR
        )
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        BEGIN
            IF p_tenant_id IS NULL OR p_user_id IS NULL THEN
                RETURN FALSE;
            END IF;

            IF p_role IS NOT NULL AND p_role NOT IN ('admin', 'operator', 'auditor', 'org_admin') THEN
                RAISE EXCEPTION 'Invalid role: %', p_role;
            END IF;

            IF p_status IS NOT NULL AND p_status NOT IN ('active', 'suspended', 'revoked') THEN
                RAISE EXCEPTION 'Invalid status: %', p_status;
            END IF;

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            UPDATE identity.tenant_memberships
            SET role = COALESCE(p_role, role),
                status = COALESCE(p_status, status),
                updated_at = clock_timestamp()
            WHERE user_id = p_user_id AND tenant_id = p_tenant_id;

            RETURN FOUND;
        END;
        $$;

        -- Admin global user deactivation and membership revocation within organization scope
        DROP FUNCTION IF EXISTS identity.admin_deactivate_user_account(UUID, UUID);
        CREATE OR REPLACE FUNCTION identity.admin_deactivate_user_account(
            p_user_id UUID,
            p_org_id UUID
        )
        RETURNS INT
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        DECLARE
            v_revoked INT := 0;
        BEGIN
            IF p_user_id IS NULL OR p_org_id IS NULL THEN
                RETURN 0;
            END IF;

            -- 1. Deactivate global user record
            UPDATE identity.users
            SET is_active = FALSE,
                updated_at = clock_timestamp()
            WHERE id = p_user_id;

            -- 2. Revoke all memberships within organization boundary
            UPDATE identity.tenant_memberships
            SET status = 'revoked',
                updated_at = clock_timestamp()
            WHERE user_id = p_user_id
              AND tenant_id IN (SELECT id FROM identity.tenants WHERE organization_id = p_org_id);

            GET DIAGNOSTICS v_revoked = ROW_COUNT;
            RETURN v_revoked;
        END;
        $$;

        -- Admin invitation revocation
        DROP FUNCTION IF EXISTS identity.admin_revoke_invitation(UUID, UUID);
        CREATE OR REPLACE FUNCTION identity.admin_revoke_invitation(
            p_invitation_id UUID,
            p_tenant_id UUID
        )
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        DECLARE
            v_updated INT;
        BEGIN
            IF p_invitation_id IS NULL OR p_tenant_id IS NULL THEN
                RETURN FALSE;
            END IF;

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            UPDATE identity.user_invitations
            SET is_revoked = TRUE,
                revoked_at = clock_timestamp()
            WHERE id = p_invitation_id
              AND tenant_id = p_tenant_id
              AND is_claimed = FALSE;

            GET DIAGNOSTICS v_updated = ROW_COUNT;
            RETURN v_updated > 0;
        END;
        $$;

        -- Admin API key revocation and lifecycle management
        DROP FUNCTION IF EXISTS identity.admin_revoke_api_key(UUID, UUID, UUID);
        CREATE OR REPLACE FUNCTION identity.admin_revoke_api_key(
            p_key_id UUID,
            p_tenant_id UUID,
            p_superseded_by_id UUID DEFAULT NULL
        )
        RETURNS BOOLEAN
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        DECLARE
            v_updated INT;
        BEGIN
            IF p_key_id IS NULL OR p_tenant_id IS NULL THEN
                RETURN FALSE;
            END IF;

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            UPDATE identity.api_keys
            SET is_active = FALSE,
                revoked_at = clock_timestamp(),
                superseded_by_id = p_superseded_by_id
            WHERE id = p_key_id
              AND tenant_id = p_tenant_id;

            GET DIAGNOSTICS v_updated = ROW_COUNT;
            RETURN v_updated > 0;
        END;
        $$;
        """
    )

    # 5. Set function ownership to proofrail_identity_fn_owner via set_function_owner
    op.execute(
        """
        CALL identity.set_function_owner('identity.claim_user_invitation(character varying,uuid,character varying,uuid,character varying,character varying)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_assign_membership(uuid,character varying,character varying,character varying,character varying,uuid)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_update_membership_status(uuid,uuid,character varying,character varying)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_deactivate_user_account(uuid,uuid)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_revoke_invitation(uuid,uuid)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_revoke_api_key(uuid,uuid,uuid)', 'proofrail_identity_fn_owner');
        """
    )

    # 6. Configure function execution ACLs
    op.execute(
        """
        -- Pre-auth and credential lookups: strictly proofrail_auth ONLY
        CALL identity.configure_function_acl('identity.lookup_user_for_auth(character varying,uuid)', false, true);
        CALL identity.configure_function_acl('identity.lookup_user_memberships(uuid)', false, true);
        CALL identity.configure_function_acl('identity.lookup_user_membership(uuid,uuid)', false, true);

        -- Shared lookups and counters
        CALL identity.configure_function_acl('identity.record_user_login_attempt(uuid,uuid,boolean)', true, true);
        CALL identity.configure_function_acl('identity.lookup_api_key_by_prefix(character varying)', true, true);
        CALL identity.configure_function_acl('identity.record_api_key_last_used(uuid)', true, true);
        CALL identity.configure_function_acl('identity.lookup_invitation_by_token_hash(character varying)', true, true);
        CALL identity.configure_function_acl('identity.claim_user_invitation(character varying,uuid,character varying,uuid)', true, true);
        CALL identity.configure_function_acl('identity.claim_user_invitation(character varying,uuid,character varying,uuid,character varying,character varying)', true, true);

        -- Administrative state transitions: proofrail_app ONLY (auth role strictly DENIED)
        CALL identity.configure_function_acl('identity.admin_assign_membership(uuid,character varying,character varying,character varying,character varying,uuid)', true, false);
        CALL identity.configure_function_acl('identity.admin_update_membership_status(uuid,uuid,character varying,character varying)', true, false);
        CALL identity.configure_function_acl('identity.admin_deactivate_user_account(uuid,uuid)', true, false);
        CALL identity.configure_function_acl('identity.admin_revoke_invitation(uuid,uuid)', true, false);
        CALL identity.configure_function_acl('identity.admin_revoke_api_key(uuid,uuid,uuid)', true, false);
        """
    )

    # 7. Elimination of Direct Table-Level DML Privileges and Narrow Column Grants
    op.execute(
        """
        -- Reset all direct table permissions on identity schema for both roles
        REVOKE ALL PRIVILEGES ON
            identity.users,
            identity.tenant_memberships,
            identity.user_invitations,
            identity.api_keys,
            identity.agents,
            identity.tenants,
            identity.environments,
            identity.organizations
        FROM proofrail_app, proofrail_auth;

        -- -------------------------------------------------------------------
        -- PRIVILEGES FOR DEDICATED PRE-AUTH ROLE (proofrail_auth)
        -- -------------------------------------------------------------------
        -- proofrail_auth receives ZERO DML permissions across all identity tables.
        -- Permitted direct operations: read-only column projections strictly required for authentication.
        GRANT SELECT (
            id, tenant_id, email, full_name, role, is_active, last_login_at, created_at, updated_at
        ) ON identity.users TO proofrail_auth;
        GRANT SELECT (
            id, organization_id, name, slug, status
        ) ON identity.tenants TO proofrail_auth;

        -- -------------------------------------------------------------------
        -- PRIVILEGES FOR APPLICATION RUNTIME ROLE (proofrail_app)
        -- -------------------------------------------------------------------
        -- users: ZERO direct INSERT. ZERO direct DELETE.
        -- No direct UPDATE on password_hash, role, tenant_id, is_active, failed_login_attempts, locked_until.
        -- Direct UPDATE allowed exclusively on benign profile columns: full_name, updated_at.
        -- User provisioning and credential management handled strictly through controlled database functions.
        GRANT SELECT (
            id, tenant_id, email, full_name, role, is_active, last_login_at, created_at, updated_at
        ) ON identity.users TO proofrail_app;
        GRANT UPDATE (
            full_name, updated_at
        ) ON identity.users TO proofrail_app;

        -- tenant_memberships: ZERO direct INSERT, UPDATE, or DELETE permissions.
        -- All membership creation, role changes, and status transitions go through controlled functions.
        GRANT SELECT (
            id, tenant_id, user_id, role, status, created_at, updated_at
        ) ON identity.tenant_memberships TO proofrail_app;

        -- user_invitations: ZERO direct UPDATE or DELETE permissions.
        -- invitation_token_hash is excluded from SELECT (only readable by security definer functions).
        GRANT SELECT (
            id, tenant_id, email, role, expires_at, is_claimed, claimed_at, claimed_by_user_id,
            is_revoked, revoked_at, revoked_by_user_id, invited_by_user_id, created_at
        ) ON identity.user_invitations TO proofrail_app;
        GRANT INSERT ON identity.user_invitations TO proofrail_app;

        -- api_keys: ZERO direct UPDATE or DELETE permissions.
        -- key_hash is excluded from SELECT (cannot enumerate hashes directly).
        GRANT SELECT (
            id, tenant_id, agent_id, environment_id, key_prefix, name, scopes, is_active,
            expires_at, revoked_at, superseded_by_id, last_used_at, created_at
        ) ON identity.api_keys TO proofrail_app;
        GRANT INSERT ON identity.api_keys TO proofrail_app;

        -- agents: ZERO direct UPDATE or DELETE permissions.
        GRANT SELECT (
            id, tenant_id, environment_id, name, framework, identity_urn, permissions, is_active, created_at, updated_at
        ) ON identity.agents TO proofrail_app;
        GRANT INSERT (
            id, tenant_id, environment_id, name, framework, identity_urn, permissions, is_active, created_at, updated_at
        ) ON identity.agents TO proofrail_app;

        -- tenants, environments, organizations: Read-only + insert for setup. ZERO direct UPDATE or DELETE.
        GRANT SELECT, INSERT ON identity.tenants TO proofrail_app;
        GRANT SELECT, INSERT ON identity.environments TO proofrail_app;
        GRANT SELECT, INSERT ON identity.organizations TO proofrail_app;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        -- Reset grants on downgrade
        REVOKE ALL PRIVILEGES ON
            identity.users,
            identity.tenant_memberships,
            identity.user_invitations,
            identity.api_keys,
            identity.agents,
            identity.tenants,
            identity.environments,
            identity.organizations
        FROM proofrail_app, proofrail_auth;

        -- Drop admin functions
        DROP FUNCTION IF EXISTS identity.admin_assign_membership(UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR, UUID);
        DROP FUNCTION IF EXISTS identity.admin_update_membership_status(UUID, UUID, VARCHAR, VARCHAR);
        DROP FUNCTION IF EXISTS identity.admin_deactivate_user_account(UUID, UUID);
        DROP FUNCTION IF EXISTS identity.admin_revoke_invitation(UUID, UUID);
        DROP FUNCTION IF EXISTS identity.admin_revoke_api_key(UUID, UUID, UUID);
        DROP FUNCTION IF EXISTS identity.claim_user_invitation(VARCHAR, UUID, VARCHAR, UUID, VARCHAR, VARCHAR);
        """
    )
