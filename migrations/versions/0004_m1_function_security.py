"""M1 Security Remediation 3: Function Owner Role, Dedicated Privileges, Validated Interfaces.

Revision ID: 0004_m1_function_security
Revises: 0003_m1_security_remediation
Create Date: 2026-11-20 20:30:00.000000

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0004_m1_function_security"
down_revision: str | None = "0003_m1_security_remediation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Grant schema and table privileges to proofrail_identity_fn_owner (role created in PostgreSQL bootstrap)
    op.execute(
        """
        GRANT USAGE ON SCHEMA identity TO proofrail_identity_fn_owner;
        GRANT SELECT ON identity.api_keys, identity.agents, identity.tenants, identity.users, identity.tenant_memberships, identity.user_invitations TO proofrail_identity_fn_owner;
        GRANT UPDATE (last_used_at) ON identity.api_keys TO proofrail_identity_fn_owner;
        GRANT UPDATE (failed_login_attempts, locked_until, last_login_at, updated_at) ON identity.users TO proofrail_identity_fn_owner;
        GRANT UPDATE (is_claimed, claimed_at, claimed_by_user_id) ON identity.user_invitations TO proofrail_identity_fn_owner;
        """
    )

    # 2. Add RLS policies scoped specifically to proofrail_identity_fn_owner
    op.execute(
        """
        DROP POLICY IF EXISTS fn_owner_select_api_keys ON identity.api_keys;
        CREATE POLICY fn_owner_select_api_keys ON identity.api_keys FOR SELECT TO proofrail_identity_fn_owner USING (true);

        DROP POLICY IF EXISTS fn_owner_update_api_keys ON identity.api_keys;
        CREATE POLICY fn_owner_update_api_keys ON identity.api_keys FOR UPDATE TO proofrail_identity_fn_owner USING (true) WITH CHECK (true);

        DROP POLICY IF EXISTS fn_owner_select_agents ON identity.agents;
        CREATE POLICY fn_owner_select_agents ON identity.agents FOR SELECT TO proofrail_identity_fn_owner USING (true);

        DROP POLICY IF EXISTS fn_owner_select_tenants ON identity.tenants;
        CREATE POLICY fn_owner_select_tenants ON identity.tenants FOR SELECT TO proofrail_identity_fn_owner USING (true);

        DROP POLICY IF EXISTS fn_owner_select_users ON identity.users;
        CREATE POLICY fn_owner_select_users ON identity.users FOR SELECT TO proofrail_identity_fn_owner USING (true);

        DROP POLICY IF EXISTS fn_owner_update_users ON identity.users;
        CREATE POLICY fn_owner_update_users ON identity.users FOR UPDATE TO proofrail_identity_fn_owner USING (true) WITH CHECK (true);

        DROP POLICY IF EXISTS fn_owner_select_memberships ON identity.tenant_memberships;
        CREATE POLICY fn_owner_select_memberships ON identity.tenant_memberships FOR SELECT TO proofrail_identity_fn_owner USING (true);

        DROP POLICY IF EXISTS fn_owner_select_invitations ON identity.user_invitations;
        CREATE POLICY fn_owner_select_invitations ON identity.user_invitations FOR SELECT TO proofrail_identity_fn_owner USING (true);

        DROP POLICY IF EXISTS fn_owner_update_invitations ON identity.user_invitations;
        CREATE POLICY fn_owner_update_invitations ON identity.user_invitations FOR UPDATE TO proofrail_identity_fn_owner USING (true) WITH CHECK (true);
        """
    )

    # 3. Drop legacy signatures and define validated functions
    op.execute(
        """
        DROP FUNCTION IF EXISTS identity.lookup_api_key_by_prefix(VARCHAR);
        CREATE OR REPLACE FUNCTION identity.lookup_api_key_by_prefix(p_key_prefix VARCHAR)
        RETURNS TABLE (
            id UUID,
            tenant_id UUID,
            agent_id UUID,
            environment_id UUID,
            key_prefix VARCHAR,
            key_hash VARCHAR,
            scopes JSONB,
            is_active BOOLEAN,
            expires_at TIMESTAMPTZ,
            revoked_at TIMESTAMPTZ,
            agent_is_active BOOLEAN,
            tenant_status VARCHAR
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        BEGIN
            IF p_key_prefix IS NULL OR length(p_key_prefix) < 8 OR length(p_key_prefix) > 16 THEN
                RETURN;
            END IF;

            RETURN QUERY
            SELECT
                k.id,
                k.tenant_id,
                k.agent_id,
                k.environment_id,
                k.key_prefix,
                k.key_hash,
                k.scopes,
                k.is_active,
                k.expires_at,
                k.revoked_at,
                COALESCE(a.is_active, true) AS agent_is_active,
                t.status AS tenant_status
            FROM identity.api_keys k
            LEFT JOIN identity.agents a ON a.id = k.agent_id
            JOIN identity.tenants t ON t.id = k.tenant_id
            WHERE k.key_prefix = p_key_prefix
            LIMIT 1;
        END;
        $$;

        DROP FUNCTION IF EXISTS identity.record_api_key_last_used(UUID);
        CREATE OR REPLACE FUNCTION identity.record_api_key_last_used(p_key_id UUID)
        RETURNS VOID
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        BEGIN
            IF p_key_id IS NULL THEN
                RETURN;
            END IF;

            UPDATE identity.api_keys
            SET last_used_at = clock_timestamp()
            WHERE id = p_key_id
              AND is_active = true
              AND revoked_at IS NULL;
        END;
        $$;

        DROP FUNCTION IF EXISTS identity.lookup_user_for_auth(VARCHAR, UUID);
        DROP FUNCTION IF EXISTS identity.lookup_user_for_auth(VARCHAR);
        CREATE OR REPLACE FUNCTION identity.lookup_user_for_auth(p_email VARCHAR, p_tenant_id UUID)
        RETURNS TABLE (
            id UUID,
            tenant_id UUID,
            email VARCHAR,
            full_name VARCHAR,
            role VARCHAR,
            password_hash VARCHAR,
            failed_login_attempts INT,
            locked_until TIMESTAMPTZ,
            is_active BOOLEAN,
            tenant_status VARCHAR
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        BEGIN
            IF p_email IS NULL OR p_tenant_id IS NULL THEN
                RETURN;
            END IF;

            RETURN QUERY
            SELECT
                u.id,
                u.tenant_id,
                u.email,
                u.full_name,
                COALESCE(m.role, u.role)::VARCHAR AS role,
                u.password_hash,
                u.failed_login_attempts,
                u.locked_until,
                u.is_active,
                t.status AS tenant_status
            FROM identity.users u
            JOIN identity.tenants t ON t.id = p_tenant_id
            JOIN identity.tenant_memberships m ON m.user_id = u.id AND m.tenant_id = p_tenant_id
            WHERE lower(u.email) = lower(p_email)
              AND m.status = 'active'
            LIMIT 1;
        END;
        $$;

        DROP FUNCTION IF EXISTS identity.record_user_login_attempt(UUID, INT, TIMESTAMPTZ, BOOLEAN);
        DROP FUNCTION IF EXISTS identity.record_user_login_attempt(UUID, UUID, BOOLEAN);
        CREATE OR REPLACE FUNCTION identity.record_user_login_attempt(
            p_user_id UUID,
            p_tenant_id UUID,
            p_success BOOLEAN
        )
        RETURNS VOID
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        DECLARE
            v_current_failed INT;
        BEGIN
            IF p_user_id IS NULL OR p_tenant_id IS NULL THEN
                RETURN;
            END IF;

            IF p_success THEN
                UPDATE identity.users
                SET
                    failed_login_attempts = 0,
                    locked_until = NULL,
                    last_login_at = clock_timestamp(),
                    updated_at = clock_timestamp()
                WHERE id = p_user_id AND tenant_id = p_tenant_id;
            ELSE
                SELECT failed_login_attempts INTO v_current_failed
                FROM identity.users
                WHERE id = p_user_id AND tenant_id = p_tenant_id;

                IF FOUND THEN
                    v_current_failed := v_current_failed + 1;
                    UPDATE identity.users
                    SET
                        failed_login_attempts = v_current_failed,
                        locked_until = CASE
                            WHEN v_current_failed >= 5
                            THEN clock_timestamp() + interval '15 minutes'
                            ELSE locked_until
                        END,
                        updated_at = clock_timestamp()
                    WHERE id = p_user_id AND tenant_id = p_tenant_id;
                END IF;
            END IF;
        END;
        $$;

        DROP FUNCTION IF EXISTS identity.lookup_user_memberships(UUID);
        CREATE OR REPLACE FUNCTION identity.lookup_user_memberships(p_user_id UUID)
        RETURNS TABLE (
            membership_id UUID,
            tenant_id UUID,
            tenant_name VARCHAR,
            tenant_slug VARCHAR,
            organization_id UUID,
            role VARCHAR,
            status VARCHAR
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        BEGIN
            IF p_user_id IS NULL THEN
                RETURN;
            END IF;

            RETURN QUERY
            SELECT
                m.id AS membership_id,
                m.tenant_id,
                t.name AS tenant_name,
                t.slug AS tenant_slug,
                t.organization_id,
                m.role,
                m.status
            FROM identity.tenant_memberships m
            JOIN identity.tenants t ON t.id = m.tenant_id
            WHERE m.user_id = p_user_id
              AND t.status = 'active';
        END;
        $$;

        DROP FUNCTION IF EXISTS identity.lookup_user_membership(UUID, UUID);
        CREATE OR REPLACE FUNCTION identity.lookup_user_membership(p_user_id UUID, p_tenant_id UUID)
        RETURNS TABLE (
            membership_id UUID,
            tenant_id UUID,
            role VARCHAR,
            status VARCHAR,
            user_is_active BOOLEAN
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        BEGIN
            IF p_user_id IS NULL OR p_tenant_id IS NULL THEN
                RETURN;
            END IF;

            RETURN QUERY
            SELECT
                m.id AS membership_id,
                m.tenant_id,
                m.role,
                m.status,
                u.is_active AS user_is_active
            FROM identity.tenant_memberships m
            JOIN identity.users u ON u.id = m.user_id
            WHERE m.user_id = p_user_id
              AND m.tenant_id = p_tenant_id
            LIMIT 1;
        END;
        $$;

        DROP FUNCTION IF EXISTS identity.lookup_invitation_by_token_hash(VARCHAR);
        CREATE OR REPLACE FUNCTION identity.lookup_invitation_by_token_hash(p_token_hash VARCHAR)
        RETURNS TABLE (
            id UUID,
            tenant_id UUID,
            email VARCHAR,
            role VARCHAR,
            expires_at TIMESTAMPTZ,
            is_claimed BOOLEAN,
            is_revoked BOOLEAN
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, pg_temp
        AS $$
        BEGIN
            IF p_token_hash IS NULL OR length(p_token_hash) < 32 THEN
                RETURN;
            END IF;

            RETURN QUERY
            SELECT
                i.id,
                i.tenant_id,
                i.email,
                i.role,
                i.expires_at,
                i.is_claimed,
                i.is_revoked
            FROM identity.user_invitations i
            WHERE i.invitation_token_hash = p_token_hash
              AND i.is_claimed = false
              AND i.is_revoked = false
              AND i.expires_at > clock_timestamp()
            LIMIT 1;
        END;
        $$;

        DROP FUNCTION IF EXISTS identity.claim_user_invitation(UUID, UUID);
        DROP FUNCTION IF EXISTS identity.claim_user_invitation(VARCHAR, UUID, VARCHAR, UUID);
        CREATE OR REPLACE FUNCTION identity.claim_user_invitation(
            p_invitation_token_hash VARCHAR,
            p_user_id UUID,
            p_email VARCHAR,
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
            IF p_invitation_token_hash IS NULL OR p_user_id IS NULL OR p_email IS NULL OR p_tenant_id IS NULL THEN
                RETURN FALSE;
            END IF;

            UPDATE identity.user_invitations
            SET
                is_claimed = TRUE,
                claimed_at = clock_timestamp(),
                claimed_by_user_id = p_user_id
            WHERE invitation_token_hash = p_invitation_token_hash
              AND lower(email) = lower(p_email)
              AND tenant_id = p_tenant_id
              AND is_claimed = FALSE
              AND is_revoked = FALSE
              AND expires_at > clock_timestamp();

            GET DIAGNOSTICS v_updated = ROW_COUNT;
            RETURN v_updated > 0;
        END;
        $$;
        """
    )

    # 4. Explicitly transfer ownership to proofrail_identity_fn_owner and set individual grants
    op.execute(
        """
        DO $$
        DECLARE
            f RECORD;
        BEGIN
            FOR f IN
                SELECT unnest(ARRAY[
                    'identity.lookup_api_key_by_prefix(character varying)',
                    'identity.record_api_key_last_used(uuid)',
                    'identity.lookup_user_for_auth(character varying, uuid)',
                    'identity.record_user_login_attempt(uuid, uuid, boolean)',
                    'identity.lookup_user_memberships(uuid)',
                    'identity.lookup_user_membership(uuid, uuid)',
                    'identity.lookup_invitation_by_token_hash(character varying)',
                    'identity.claim_user_invitation(character varying, uuid, character varying, uuid)'
                ]) AS sig
            LOOP
                EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
                EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO proofrail_app', f.sig);
                CALL identity.set_function_owner(f.sig, 'proofrail_identity_fn_owner');
            END LOOP;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DO $$
        DECLARE
            f RECORD;
        BEGIN
            FOR f IN
                SELECT unnest(ARRAY[
                    'identity.lookup_api_key_by_prefix(VARCHAR)',
                    'identity.record_api_key_last_used(UUID)',
                    'identity.lookup_user_for_auth(VARCHAR, UUID)',
                    'identity.record_user_login_attempt(UUID, UUID, BOOLEAN)',
                    'identity.lookup_user_memberships(UUID)',
                    'identity.lookup_user_membership(UUID, UUID)',
                    'identity.lookup_invitation_by_token_hash(VARCHAR)',
                    'identity.claim_user_invitation(VARCHAR, UUID, VARCHAR, UUID)'
                ]) AS sig
            LOOP
                BEGIN
                    CALL identity.set_function_owner(f.sig, 'proofrail_migrator');
                EXCEPTION WHEN OTHERS THEN
                    NULL;
                END;
            END LOOP;
        END $$;

        DROP POLICY IF EXISTS fn_owner_select_api_keys ON identity.api_keys;
        DROP POLICY IF EXISTS fn_owner_update_api_keys ON identity.api_keys;
        DROP POLICY IF EXISTS fn_owner_select_agents ON identity.agents;
        DROP POLICY IF EXISTS fn_owner_select_tenants ON identity.tenants;
        DROP POLICY IF EXISTS fn_owner_select_users ON identity.users;
        DROP POLICY IF EXISTS fn_owner_update_users ON identity.users;
        DROP POLICY IF EXISTS fn_owner_select_memberships ON identity.tenant_memberships;
        DROP POLICY IF EXISTS fn_owner_select_invitations ON identity.user_invitations;
        DROP POLICY IF EXISTS fn_owner_update_invitations ON identity.user_invitations;
        """
    )
