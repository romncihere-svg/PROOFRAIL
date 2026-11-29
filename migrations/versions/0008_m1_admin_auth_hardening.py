"""M1 Security Remediation 9 & 10: Secure Administrative SECURITY DEFINER Function Authorization.

Establishes an independently verifiable cryptographic authorization trust boundary:
1. Creates internal authorization secret storage (identity.internal_auth_secrets) accessible
   strictly by proofrail_identity_fn_owner (and migrator for maintenance).
   Zero access for proofrail_app, proofrail_auth, and PUBLIC.
   Zero hardcoded development secrets.
2. Creates assertion replay protection storage (identity.consumed_assertion_nonces) accessible
   strictly by proofrail_identity_fn_owner (and migrator for maintenance).
3. Implements cryptographic authorization assertion verifier:
   identity.verify_admin_authorization(text, character varying, text, uuid, uuid)
   Owned by proofrail_identity_fn_owner with fixed search_path = identity, public, pg_temp.
   - Enforces key_id lookup and secret rotation support.
   - Enforces HMAC-SHA256 signature verification.
   - Enforces 60-second expiration window.
   - Enforces atomic nonce consumption and concurrent replay rejection.
   - Enforces canonical operation parameter digest matching.
   - Revalidates caller user account existence and active status in database.
   - Revalidates caller tenant membership status and admin role in database.
   - Revalidates caller organization membership for organization-scoped operations.
   - Revalidates target tenant active status and organization boundary.
   - Narrowly restricts bootstrap operations.
4. Hardens all 8 administrative SECURITY DEFINER functions to compute canonical operation
   digests from runtime parameters and verify cryptographic assertions:
   - identity.admin_create_invitation
   - identity.admin_create_agent
   - identity.admin_create_agent_api_key
   - identity.admin_assign_membership
   - identity.admin_update_membership_status
   - identity.admin_deactivate_user_account
   - identity.admin_revoke_invitation
   - identity.admin_revoke_api_key
5. Revokes EXECUTE ON FUNCTION identity.lookup_api_key_by_prefix from proofrail_app,
   permitting it exclusively for dedicated authentication role proofrail_auth.
6. Configures strict least-privilege ACLs: grants execute on administrative functions strictly to
   proofrail_app and proofrail_migrator (denied to proofrail_auth and PUBLIC).
7. Enforces zero table-level and zero sequence privileges across schema identity.

Revision ID: 0008_m1_admin_auth_hardening
Revises: 0007_m1_privilege_cleanup
Create Date: 2026-11-21 19:15:00.000000
"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0008_m1_admin_auth_hardening"
down_revision: str | None = "0007_m1_privilege_cleanup"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Internal Authorization Secrets Storage (Zero hardcoded secrets committed)
    op.execute(
        """
        DROP TABLE IF EXISTS identity.internal_auth_secrets CASCADE;
        CREATE TABLE identity.internal_auth_secrets (
            key_id character varying(64) PRIMARY KEY,
            secret text NOT NULL,
            is_active boolean NOT NULL DEFAULT true,
            created_at timestamp with time zone NOT NULL DEFAULT clock_timestamp(),
            retired_at timestamp with time zone DEFAULT NULL
        );

        -- Strict Least Privilege: Inaccessible to runtime and auth roles
        REVOKE ALL PRIVILEGES ON identity.internal_auth_secrets FROM proofrail_app, proofrail_auth, PUBLIC;
        GRANT SELECT ON identity.internal_auth_secrets TO proofrail_identity_fn_owner;
        GRANT ALL ON identity.internal_auth_secrets TO proofrail_migrator;
        """
    )

    # 2. Replay Protection: Consumed Assertion Nonces Storage
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS identity.consumed_assertion_nonces (
            nonce character varying(128) PRIMARY KEY,
            action character varying(64) NOT NULL,
            caller_id uuid NOT NULL,
            expires_at timestamp with time zone NOT NULL,
            consumed_at timestamp with time zone NOT NULL DEFAULT clock_timestamp()
        );

        -- Strict Least Privilege: Inaccessible to runtime and auth roles
        REVOKE ALL PRIVILEGES ON identity.consumed_assertion_nonces FROM proofrail_app, proofrail_auth, PUBLIC;
        GRANT SELECT, INSERT, DELETE ON identity.consumed_assertion_nonces TO proofrail_identity_fn_owner;
        GRANT ALL ON identity.consumed_assertion_nonces TO proofrail_migrator;
        """
    )

    # 3. Cryptographic Authorization Verification Helper
    op.execute(
        """
        DROP FUNCTION IF EXISTS identity.verify_admin_authorization(text, character varying, uuid, uuid);
        DROP FUNCTION IF EXISTS identity.verify_admin_authorization(text, character varying, text, uuid, uuid);

        CREATE OR REPLACE FUNCTION identity.verify_admin_authorization(
            p_auth_token text,
            p_action character varying,
            p_operation_digest text,
            p_target_tenant_id uuid,
            p_target_org_id uuid DEFAULT NULL
        )
        RETURNS void
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, public, pg_temp
        AS $$
        DECLARE
            v_dot_pos int;
            v_payload text;
            v_signature text;
            v_secret text;
            v_expected_sig text;
            v_sig_bytes bytea;
            v_expected_bytes bytea;
            v_diff int;
            v_i int;
            v_parts text[];
            v_version text;
            v_key_id text;
            v_caller_id uuid;
            v_caller_role text;
            v_caller_org_id uuid;
            v_caller_tenant_id uuid;
            v_token_action text;
            v_token_target_tenant_id uuid;
            v_token_target_org_id uuid;
            v_exp bigint;
            v_nonce text;
            v_token_digest text;
            v_now_epoch bigint;
            v_tenant_org_id uuid;
            v_nonce_inserted int;

            -- Caller database verification variables
            v_caller_is_active boolean;
            v_caller_global_role text;
            v_mem_role text;
            v_mem_status text;
            v_target_tenant_status text;
        BEGIN
            IF p_auth_token IS NULL OR length(p_auth_token) < 32 THEN
                RAISE EXCEPTION 'Authorization token is required';
            END IF;

            v_dot_pos := position('.' in p_auth_token);
            IF v_dot_pos <= 1 THEN
                RAISE EXCEPTION 'Malformed authorization token format';
            END IF;

            v_payload := substring(p_auth_token from 1 for v_dot_pos - 1);
            v_signature := substring(p_auth_token from v_dot_pos + 1);

            -- Constant-time verification requirement:
            -- 1. Validate signature format: exactly 64 hexadecimal characters
            IF v_signature IS NULL OR v_signature !~ '^[0-9a-fA-F]{64}$' THEN
                RAISE EXCEPTION 'Malformed authorization token signature encoding or length';
            END IF;

            -- Parse payload: v2:key_id:caller_id:role:org_id:tenant_id:action:target_tenant_id:target_org_id:exp:nonce:digest
            v_parts := string_to_array(v_payload, ':');
            IF array_length(v_parts, 1) != 12 THEN
                RAISE EXCEPTION 'Invalid authorization token payload components';
            END IF;

            v_version := v_parts[1];
            IF v_version != 'v2' THEN
                RAISE EXCEPTION 'Unsupported authorization token version: %', v_version;
            END IF;

            v_key_id := v_parts[2];
            v_caller_id := NULLIF(v_parts[3], '')::uuid;
            v_caller_role := v_parts[4];
            v_caller_org_id := NULLIF(v_parts[5], '')::uuid;
            v_caller_tenant_id := NULLIF(v_parts[6], '')::uuid;
            v_token_action := v_parts[7];
            v_token_target_tenant_id := NULLIF(v_parts[8], '')::uuid;
            v_token_target_org_id := NULLIF(v_parts[9], '')::uuid;

            -- Validate expiration field format (must be positive digits)
            IF v_parts[10] IS NULL OR v_parts[10] !~ '^[0-9]+$' THEN
                RAISE EXCEPTION 'Malformed or invalid authorization token expiration: %', v_parts[10];
            END IF;
            v_exp := v_parts[10]::bigint;
            IF v_exp <= 0 THEN
                RAISE EXCEPTION 'Malformed or invalid authorization token expiration: %', v_parts[10];
            END IF;

            v_nonce := v_parts[11];
            v_token_digest := v_parts[12];

            -- 1. Retrieve active internal authorization secret by key_id
            SELECT s.secret INTO v_secret
            FROM identity.internal_auth_secrets s
            WHERE s.key_id = v_key_id AND s.is_active = true;

            IF v_secret IS NULL THEN
                RAISE EXCEPTION 'Invalid, unknown, or inactive authorization key_id: %', v_key_id;
            END IF;

            -- 2. Fixed-iteration byte comparison over fixed 32-byte HMAC
            -- Iterates through all 32 bytes unconditionally without early exit to prevent
            -- premature string-termination timing leakage. (Note: PL/pgSQL does not guarantee
            -- hardware-level constant time; formal constant-time guarantees reside at the C/OpenSSL layer.)
            v_expected_sig := encode(public.hmac(convert_to(v_payload, 'UTF8'), convert_to(v_secret, 'UTF8'), 'sha256'), 'hex');
            v_sig_bytes := decode(lower(v_signature), 'hex');
            v_expected_bytes := decode(v_expected_sig, 'hex');

            v_diff := 0;
            FOR v_i IN 0..31 LOOP
                v_diff := v_diff | (get_byte(v_expected_bytes, v_i) # get_byte(v_sig_bytes, v_i));
            END LOOP;

            IF v_diff != 0 THEN
                RAISE EXCEPTION 'Invalid authorization token signature';
            END IF;

            -- 3. Verify expiration (enforcing max 60s window against wall-clock timestamp)
            v_now_epoch := floor(extract(epoch from clock_timestamp()))::bigint;
            IF v_now_epoch >= v_exp THEN
                RAISE EXCEPTION 'Authorization token has expired (exp: %, now: %)', v_exp, v_now_epoch;
            END IF;

            IF v_exp > (v_now_epoch + 60) THEN
                RAISE EXCEPTION 'Authorization token lifetime exceeds maximum allowed window of 60 seconds (exp: %, max: %)', v_exp, (v_now_epoch + 60);
            END IF;

            -- 4. Replay Protection: Atomically consume nonce
            INSERT INTO identity.consumed_assertion_nonces (nonce, action, caller_id, expires_at)
            VALUES (v_nonce, p_action, v_caller_id, to_timestamp(v_exp))
            ON CONFLICT (nonce) DO NOTHING;
            GET DIAGNOSTICS v_nonce_inserted = ROW_COUNT;
            IF v_nonce_inserted = 0 THEN
                RAISE EXCEPTION 'Authorization assertion has already been consumed (replay detected: %)', v_nonce;
            END IF;

            -- 5. Verify action match
            IF v_token_action != p_action::text THEN
                RAISE EXCEPTION 'Authorization action mismatch: token is for %, requested %', v_token_action, p_action;
            END IF;

            -- 6. Verify operation parameter digest match
            IF v_token_digest != p_operation_digest THEN
                RAISE EXCEPTION 'Operation parameter digest mismatch: token digest %, computed digest %', v_token_digest, p_operation_digest;
            END IF;

            -- 7. Verify target tenant match if specified in token
            IF v_token_target_tenant_id IS NOT NULL AND p_target_tenant_id IS NOT NULL AND v_token_target_tenant_id != p_target_tenant_id THEN
                RAISE EXCEPTION 'Authorization token target tenant % does not match operation target tenant %', v_token_target_tenant_id, p_target_tenant_id;
            END IF;

            -- 8. Verify target org match if specified in token
            IF v_token_target_org_id IS NOT NULL AND p_target_org_id IS NOT NULL AND v_token_target_org_id != p_target_org_id THEN
                RAISE EXCEPTION 'Authorization token target organization % does not match operation target organization %', v_token_target_org_id, p_target_org_id;
            END IF;

            -- 9. Revalidate caller against database state
            IF v_caller_role = 'bootstrap' THEN
                -- Narrowly scoped bootstrap mechanism: restricted to initial bootstrap actions only
                IF p_action NOT IN ('assign_membership', 'create_agent', 'create_agent_api_key') THEN
                    RAISE EXCEPTION 'Bootstrap role is restricted to initial provisioning actions (attempted %)', p_action;
                END IF;
                IF p_target_tenant_id IS NOT NULL THEN
                    IF NOT EXISTS (SELECT 1 FROM identity.tenants WHERE id = p_target_tenant_id AND status = 'active') THEN
                        RAISE EXCEPTION 'Target tenant % does not exist or is not active', p_target_tenant_id;
                    END IF;
                END IF;

            ELSIF v_caller_role = 'admin' THEN
                -- 1. Caller user must exist and be active
                SELECT u.is_active, u.role INTO v_caller_is_active, v_caller_global_role
                FROM identity.users u
                WHERE u.id = v_caller_id;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Caller user % does not exist', v_caller_id;
                END IF;
                IF NOT v_caller_is_active THEN
                    RAISE EXCEPTION 'Caller user account % is deactivated', v_caller_id;
                END IF;

                -- 2. Caller must hold active admin membership in the asserted tenant
                IF v_caller_tenant_id IS NULL THEN
                    RAISE EXCEPTION 'Tenant administrator assertion missing tenant_id claim';
                END IF;
                SELECT tm.role, tm.status INTO v_mem_role, v_mem_status
                FROM identity.tenant_memberships tm
                WHERE tm.user_id = v_caller_id AND tm.tenant_id = v_caller_tenant_id;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Caller % has no membership in asserted tenant %', v_caller_id, v_caller_tenant_id;
                END IF;
                IF v_mem_status != 'active' THEN
                    RAISE EXCEPTION 'Caller membership in tenant % is % (must be active)', v_caller_tenant_id, v_mem_status;
                END IF;
                IF v_mem_role != 'admin' THEN
                    RAISE EXCEPTION 'Caller membership role in tenant % is %, expected admin', v_caller_tenant_id, v_mem_role;
                END IF;

                -- 3. Target tenant containment
                IF p_target_tenant_id IS NULL THEN
                    RAISE EXCEPTION 'Tenant administrator requires a target tenant';
                END IF;
                IF v_caller_tenant_id != p_target_tenant_id THEN
                    RAISE EXCEPTION 'Tenant administrator % is not authorized for target tenant %', v_caller_id, p_target_tenant_id;
                END IF;

                SELECT t.status, t.organization_id INTO v_target_tenant_status, v_tenant_org_id
                FROM identity.tenants t
                WHERE t.id = p_target_tenant_id;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Target tenant % does not exist', p_target_tenant_id;
                END IF;
                IF v_target_tenant_status != 'active' THEN
                    RAISE EXCEPTION 'Target tenant % is not active (status: %)', p_target_tenant_id, v_target_tenant_status;
                END IF;

                -- 4. Role action permissions
                IF p_action = 'deactivate_user_account' THEN
                    RAISE EXCEPTION 'Action deactivate_user_account requires org_admin role';
                END IF;

            ELSIF v_caller_role = 'org_admin' THEN
                -- 1. Caller user must exist and be active
                SELECT u.is_active, u.role INTO v_caller_is_active, v_caller_global_role
                FROM identity.users u
                WHERE u.id = v_caller_id;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Caller user % does not exist', v_caller_id;
                END IF;
                IF NOT v_caller_is_active THEN
                    RAISE EXCEPTION 'Caller user account % is deactivated', v_caller_id;
                END IF;
                IF v_caller_global_role != 'org_admin' THEN
                    RAISE EXCEPTION 'Caller user % does not possess org_admin role (found %)', v_caller_id, v_caller_global_role;
                END IF;

                -- 2. Caller must belong to asserted organization
                IF v_caller_org_id IS NULL THEN
                    RAISE EXCEPTION 'Organization administrator assertion missing org_id claim';
                END IF;

                IF NOT EXISTS (
                    SELECT 1 FROM identity.tenants t
                    JOIN identity.tenant_memberships tm ON tm.tenant_id = t.id
                    WHERE tm.user_id = v_caller_id AND tm.status = 'active' AND t.organization_id = v_caller_org_id
                ) AND NOT EXISTS (
                    SELECT 1 FROM identity.users u
                    JOIN identity.tenants t ON t.id = u.tenant_id
                    WHERE u.id = v_caller_id AND t.organization_id = v_caller_org_id
                ) THEN
                    RAISE EXCEPTION 'Caller % has no active membership in organization %', v_caller_id, v_caller_org_id;
                END IF;

                -- 3. Target tenant containment
                IF p_target_tenant_id IS NOT NULL THEN
                    SELECT t.status, t.organization_id INTO v_target_tenant_status, v_tenant_org_id
                    FROM identity.tenants t
                    WHERE t.id = p_target_tenant_id;

                    IF NOT FOUND THEN
                        RAISE EXCEPTION 'Target tenant % does not exist', p_target_tenant_id;
                    END IF;
                    IF v_target_tenant_status != 'active' THEN
                        RAISE EXCEPTION 'Target tenant % is not active (status: %)', p_target_tenant_id, v_target_tenant_status;
                    END IF;
                    IF v_tenant_org_id != v_caller_org_id THEN
                        RAISE EXCEPTION 'Target tenant % belongs to foreign organization % (caller org: %)', p_target_tenant_id, v_tenant_org_id, v_caller_org_id;
                    END IF;
                END IF;

                -- 4. Target org containment
                IF p_target_org_id IS NOT NULL AND p_target_org_id != v_caller_org_id THEN
                    RAISE EXCEPTION 'Organization administrator % is not authorized for target organization %', v_caller_id, p_target_org_id;
                END IF;

            ELSE
                RAISE EXCEPTION 'Caller role % is not authorized for administrative operations', v_caller_role;
            END IF;
        END;
        $$;
        """
    )

    # 4. Drop legacy signatures and obsolete overloads
    op.execute(
        """
        DROP FUNCTION IF EXISTS identity.claim_user_invitation(character varying,uuid,character varying,uuid);
        DROP FUNCTION IF EXISTS identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,uuid,timestamp with time zone) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,text,uuid,timestamp with time zone) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb,text) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone,text) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_assign_membership(uuid,character varying,character varying,character varying,character varying,uuid) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_assign_membership(uuid,character varying,character varying,character varying,text,character varying,uuid) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_update_membership_status(uuid,uuid,character varying,character varying) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_update_membership_status(uuid,uuid,character varying,character varying,text) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_deactivate_user_account(uuid,uuid) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_deactivate_user_account(uuid,uuid,text) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_revoke_invitation(uuid,uuid) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_revoke_invitation(uuid,uuid,text) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_revoke_api_key(uuid,uuid,uuid) CASCADE;
        DROP FUNCTION IF EXISTS identity.admin_revoke_api_key(uuid,uuid,text,uuid) CASCADE;
        """
    )

    # 5. Define the 8 Hardened Administrative Functions with Canonical Operation Digest
    op.execute(
        """
        -- 1. admin_create_invitation
        CREATE OR REPLACE FUNCTION identity.admin_create_invitation(
            p_tenant_id uuid,
            p_invited_by_user_id uuid,
            p_email character varying,
            p_role character varying,
            p_token_hash character varying,
            p_auth_token text,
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
        SET search_path = identity, public, pg_temp
        AS $$
        DECLARE
            v_id uuid;
            v_expires_at timestamp with time zone;
            v_now timestamp with time zone := clock_timestamp();
            v_canonical_str text;
            v_digest text;
        BEGIN
            IF p_tenant_id IS NULL OR p_email IS NULL OR p_role IS NULL OR p_token_hash IS NULL THEN
                RAISE EXCEPTION 'tenant_id, email, role, and token_hash are required';
            END IF;

            v_id := COALESCE(p_invitation_id, gen_random_uuid());
            v_expires_at := date_trunc('second', COALESCE(p_expires_at, v_now + interval '7 days'));

            -- Compute canonical operation digest
            v_canonical_str := 'action=create_invitation'
                || '|email=' || lower(trim(p_email))
                || '|expires_at=' || to_char(v_expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
                || '|invitation_id=' || lower(v_id::text)
                || '|invited_by_user_id=' || COALESCE(lower(p_invited_by_user_id::text), '')
                || '|role=' || p_role
                || '|tenant_id=' || lower(p_tenant_id::text)
                || '|token_hash=' || p_token_hash;
            v_digest := encode(public.digest(convert_to(v_canonical_str, 'UTF8'), 'sha256'), 'hex');

            -- Independently verify administrative authorization
            PERFORM identity.verify_admin_authorization(p_auth_token, 'create_invitation', v_digest, p_tenant_id);

            IF p_role NOT IN ('admin', 'operator', 'auditor', 'org_admin') THEN
                RAISE EXCEPTION 'Invalid role: %', p_role;
            END IF;

            IF p_invited_by_user_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM identity.users u WHERE u.id = p_invited_by_user_id
            ) THEN
                RAISE EXCEPTION 'Inviting user % does not exist', p_invited_by_user_id;
            END IF;

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            INSERT INTO identity.user_invitations (
                id, tenant_id, email, role, invitation_token_hash, expires_at,
                is_claimed, is_revoked, invited_by_user_id, created_at
            ) VALUES (
                v_id, p_tenant_id, lower(trim(p_email)), p_role, p_token_hash, v_expires_at,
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

        -- 2. admin_create_agent
        CREATE OR REPLACE FUNCTION identity.admin_create_agent(
            p_agent_id uuid,
            p_tenant_id uuid,
            p_environment_id uuid,
            p_name character varying,
            p_identity_urn character varying,
            p_framework character varying,
            p_permissions jsonb,
            p_auth_token text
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
        SET search_path = identity, public, pg_temp
        AS $$
        DECLARE
            v_id uuid;
            v_now timestamp with time zone := clock_timestamp();
            v_perms jsonb;
            v_canonical_str text;
            v_digest text;
        BEGIN
            IF p_tenant_id IS NULL OR p_name IS NULL OR p_identity_urn IS NULL THEN
                RAISE EXCEPTION 'tenant_id, name, and identity_urn are required';
            END IF;

            v_id := COALESCE(p_agent_id, gen_random_uuid());
            v_perms := COALESCE(p_permissions, '[]'::jsonb);
            IF jsonb_typeof(v_perms) != 'array' THEN
                RAISE EXCEPTION 'permissions must be a JSON array';
            END IF;

            -- Compute canonical operation digest
            v_canonical_str := 'action=create_agent'
                || '|agent_id=' || lower(v_id::text)
                || '|environment_id=' || COALESCE(lower(p_environment_id::text), '')
                || '|framework=' || COALESCE(p_framework, 'custom')
                || '|identity_urn=' || p_identity_urn
                || '|name=' || p_name
                || '|permissions=' || v_perms::jsonb::text
                || '|tenant_id=' || lower(p_tenant_id::text);
            v_digest := encode(public.digest(convert_to(v_canonical_str, 'UTF8'), 'sha256'), 'hex');

            -- Independently verify administrative authorization
            PERFORM identity.verify_admin_authorization(p_auth_token, 'create_agent', v_digest, p_tenant_id);

            IF p_environment_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM identity.environments e WHERE e.id = p_environment_id AND e.tenant_id = p_tenant_id
            ) THEN
                RAISE EXCEPTION 'Environment % does not belong to tenant %', p_environment_id, p_tenant_id;
            END IF;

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

        -- 3. admin_create_agent_api_key
        CREATE OR REPLACE FUNCTION identity.admin_create_agent_api_key(
            p_key_id uuid,
            p_agent_id uuid,
            p_tenant_id uuid,
            p_environment_id uuid,
            p_name character varying,
            p_key_prefix character varying,
            p_key_hash character varying,
            p_scopes jsonb,
            p_expires_at timestamp with time zone,
            p_auth_token text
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
        SET search_path = identity, public, pg_temp
        AS $$
        DECLARE
            v_id uuid;
            v_expires_at timestamp with time zone;
            v_now timestamp with time zone := clock_timestamp();
            v_scopes jsonb;
            v_canonical_str text;
            v_digest text;
        BEGIN
            IF p_tenant_id IS NULL OR p_agent_id IS NULL OR p_key_prefix IS NULL OR p_key_hash IS NULL THEN
                RAISE EXCEPTION 'tenant_id, agent_id, key_prefix, and key_hash are required';
            END IF;

            v_id := COALESCE(p_key_id, gen_random_uuid());
            v_scopes := COALESCE(p_scopes, '["actions:propose", "actions:read"]'::jsonb);
            IF jsonb_typeof(v_scopes) != 'array' THEN
                RAISE EXCEPTION 'scopes must be a JSON array';
            END IF;

            IF p_expires_at IS NOT NULL THEN
                v_expires_at := date_trunc('second', p_expires_at);
            ELSE
                v_expires_at := NULL;
            END IF;

            -- Compute canonical operation digest
            v_canonical_str := 'action=create_agent_api_key'
                || '|agent_id=' || lower(p_agent_id::text)
                || '|environment_id=' || COALESCE(lower(p_environment_id::text), '')
                || '|expires_at=' || COALESCE(to_char(v_expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), '')
                || '|key_hash=' || p_key_hash
                || '|key_id=' || lower(v_id::text)
                || '|key_prefix=' || p_key_prefix
                || '|name=' || COALESCE(p_name, 'Agent API Key')
                || '|scopes=' || v_scopes::jsonb::text
                || '|tenant_id=' || lower(p_tenant_id::text);
            v_digest := encode(public.digest(convert_to(v_canonical_str, 'UTF8'), 'sha256'), 'hex');

            -- Independently verify administrative authorization
            PERFORM identity.verify_admin_authorization(p_auth_token, 'create_agent_api_key', v_digest, p_tenant_id);

            IF NOT EXISTS (SELECT 1 FROM identity.agents a WHERE a.id = p_agent_id AND a.tenant_id = p_tenant_id) THEN
                RAISE EXCEPTION 'Agent % does not belong to tenant %', p_agent_id, p_tenant_id;
            END IF;

            IF p_environment_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM identity.environments e WHERE e.id = p_environment_id AND e.tenant_id = p_tenant_id
            ) THEN
                RAISE EXCEPTION 'Environment % does not belong to tenant %', p_environment_id, p_tenant_id;
            END IF;

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            INSERT INTO identity.api_keys (
                id, tenant_id, agent_id, environment_id, key_prefix, key_hash,
                name, scopes, is_active, expires_at, created_at
            ) VALUES (
                v_id, p_tenant_id, p_agent_id, p_environment_id, p_key_prefix, p_key_hash,
                COALESCE(p_name, 'Agent API Key'), v_scopes, TRUE, v_expires_at, v_now
            );

            RETURN QUERY
            SELECT k.id, k.tenant_id, k.agent_id, k.environment_id, k.key_prefix,
                   k.name, k.scopes, k.is_active, k.expires_at, k.revoked_at,
                   k.superseded_by_id, k.last_used_at, k.created_at
            FROM identity.api_keys k
            WHERE k.id = v_id;
        END;
        $$;

        -- 4. admin_assign_membership
        CREATE OR REPLACE FUNCTION identity.admin_assign_membership(
            p_tenant_id uuid,
            p_email character varying,
            p_full_name character varying,
            p_role character varying,
            p_auth_token text,
            p_password_hash character varying DEFAULT NULL,
            p_user_id uuid DEFAULT NULL
        )
        RETURNS TABLE (user_id uuid, membership_id uuid)
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, public, pg_temp
        AS $$
        DECLARE
            v_user_id uuid;
            v_mem_id uuid;
            v_canonical_str text;
            v_digest text;
        BEGIN
            IF p_tenant_id IS NULL OR p_email IS NULL OR p_role IS NULL THEN
                RAISE EXCEPTION 'tenant_id, email, and role are required';
            END IF;

            -- Find or assign user_id
            SELECT u.id INTO v_user_id FROM identity.users u WHERE lower(u.email) = lower(trim(p_email));
            IF v_user_id IS NULL THEN
                v_user_id := COALESCE(p_user_id, gen_random_uuid());
            END IF;

            -- Compute canonical operation digest
            v_canonical_str := 'action=assign_membership'
                || '|email=' || lower(trim(p_email))
                || '|full_name=' || COALESCE(p_full_name, '')
                || '|password_hash=' || COALESCE(p_password_hash, '')
                || '|role=' || p_role
                || '|tenant_id=' || lower(p_tenant_id::text)
                || '|user_id=' || lower(v_user_id::text);
            v_digest := encode(public.digest(convert_to(v_canonical_str, 'UTF8'), 'sha256'), 'hex');

            -- Independently verify administrative authorization
            PERFORM identity.verify_admin_authorization(p_auth_token, 'assign_membership', v_digest, p_tenant_id);

            IF p_role NOT IN ('admin', 'operator', 'auditor', 'org_admin') THEN
                RAISE EXCEPTION 'Invalid role: %', p_role;
            END IF;

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            -- Find or create user
            IF NOT EXISTS (SELECT 1 FROM identity.users u WHERE u.id = v_user_id) THEN
                INSERT INTO identity.users (
                    id, tenant_id, email, full_name, role, password_hash, is_active, created_at, updated_at
                ) VALUES (
                    v_user_id, p_tenant_id, lower(trim(p_email)), p_full_name, p_role, p_password_hash, TRUE, clock_timestamp(), clock_timestamp()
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

        -- 5. admin_update_membership_status
        CREATE OR REPLACE FUNCTION identity.admin_update_membership_status(
            p_tenant_id uuid,
            p_user_id uuid,
            p_role character varying,
            p_status character varying,
            p_auth_token text
        )
        RETURNS boolean
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, public, pg_temp
        AS $$
        DECLARE
            v_canonical_str text;
            v_digest text;
        BEGIN
            IF p_tenant_id IS NULL OR p_user_id IS NULL THEN
                RAISE EXCEPTION 'tenant_id and user_id are required';
            END IF;

            -- Compute canonical operation digest
            v_canonical_str := 'action=update_membership_status'
                || '|role=' || COALESCE(p_role, '')
                || '|status=' || COALESCE(p_status, '')
                || '|tenant_id=' || lower(p_tenant_id::text)
                || '|user_id=' || lower(p_user_id::text);
            v_digest := encode(public.digest(convert_to(v_canonical_str, 'UTF8'), 'sha256'), 'hex');

            -- Independently verify administrative authorization
            PERFORM identity.verify_admin_authorization(p_auth_token, 'update_membership_status', v_digest, p_tenant_id);

            IF p_role IS NOT NULL AND p_role NOT IN ('admin', 'operator', 'auditor', 'org_admin') THEN
                RAISE EXCEPTION 'Invalid role: %', p_role;
            END IF;

            IF p_status IS NOT NULL AND p_status NOT IN ('active', 'suspended', 'revoked') THEN
                RAISE EXCEPTION 'Invalid status: %', p_status;
            END IF;

            IF NOT EXISTS (
                SELECT 1 FROM identity.tenant_memberships tm WHERE tm.user_id = p_user_id AND tm.tenant_id = p_tenant_id
            ) THEN
                RAISE EXCEPTION 'Membership for user % in tenant % does not exist', p_user_id, p_tenant_id;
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

        -- 6. admin_deactivate_user_account
        CREATE OR REPLACE FUNCTION identity.admin_deactivate_user_account(
            p_user_id uuid,
            p_org_id uuid,
            p_auth_token text
        )
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, public, pg_temp
        AS $$
        DECLARE
            v_revoked integer := 0;
            v_canonical_str text;
            v_digest text;
        BEGIN
            IF p_user_id IS NULL OR p_org_id IS NULL THEN
                RAISE EXCEPTION 'user_id and org_id are required';
            END IF;

            -- Compute canonical operation digest
            v_canonical_str := 'action=deactivate_user_account'
                || '|org_id=' || lower(p_org_id::text)
                || '|user_id=' || lower(p_user_id::text);
            v_digest := encode(public.digest(convert_to(v_canonical_str, 'UTF8'), 'sha256'), 'hex');

            -- Independently verify administrative authorization
            PERFORM identity.verify_admin_authorization(p_auth_token, 'deactivate_user_account', v_digest, NULL, p_org_id);

            -- Validate target user exists and belongs to or has association with this organization
            IF NOT EXISTS (
                SELECT 1 FROM identity.users u
                WHERE u.id = p_user_id
                  AND (
                      u.tenant_id IN (SELECT t.id FROM identity.tenants t WHERE t.organization_id = p_org_id)
                      OR EXISTS (
                          SELECT 1 FROM identity.tenant_memberships tm
                          JOIN identity.tenants t ON t.id = tm.tenant_id
                          WHERE tm.user_id = u.id AND t.organization_id = p_org_id
                      )
                  )
            ) THEN
                RAISE EXCEPTION 'Target user % does not belong to organization %', p_user_id, p_org_id;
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
              AND tenant_id IN (SELECT t.id FROM identity.tenants t WHERE t.organization_id = p_org_id);

            GET DIAGNOSTICS v_revoked = ROW_COUNT;
            RETURN v_revoked;
        END;
        $$;

        -- 7. admin_revoke_invitation
        CREATE OR REPLACE FUNCTION identity.admin_revoke_invitation(
            p_invitation_id uuid,
            p_tenant_id uuid,
            p_auth_token text
        )
        RETURNS boolean
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, public, pg_temp
        AS $$
        DECLARE
            v_updated integer;
            v_canonical_str text;
            v_digest text;
        BEGIN
            IF p_invitation_id IS NULL OR p_tenant_id IS NULL THEN
                RAISE EXCEPTION 'invitation_id and tenant_id are required';
            END IF;

            -- Compute canonical operation digest
            v_canonical_str := 'action=revoke_invitation'
                || '|invitation_id=' || lower(p_invitation_id::text)
                || '|tenant_id=' || lower(p_tenant_id::text);
            v_digest := encode(public.digest(convert_to(v_canonical_str, 'UTF8'), 'sha256'), 'hex');

            -- Independently verify administrative authorization
            PERFORM identity.verify_admin_authorization(p_auth_token, 'revoke_invitation', v_digest, p_tenant_id);

            IF NOT EXISTS (
                SELECT 1 FROM identity.user_invitations ui
                WHERE ui.id = p_invitation_id AND ui.tenant_id = p_tenant_id
            ) THEN
                RAISE EXCEPTION 'Invitation % in tenant % does not exist', p_invitation_id, p_tenant_id;
            END IF;

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            UPDATE identity.user_invitations
            SET is_revoked = TRUE,
                revoked_at = clock_timestamp()
            WHERE id = p_invitation_id AND tenant_id = p_tenant_id;

            RETURN FOUND;
        END;
        $$;

        -- 8. admin_revoke_api_key
        CREATE OR REPLACE FUNCTION identity.admin_revoke_api_key(
            p_key_id uuid,
            p_tenant_id uuid,
            p_auth_token text,
            p_superseded_by_id uuid DEFAULT NULL
        )
        RETURNS boolean
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = identity, public, pg_temp
        AS $$
        DECLARE
            v_canonical_str text;
            v_digest text;
        BEGIN
            IF p_key_id IS NULL OR p_tenant_id IS NULL THEN
                RAISE EXCEPTION 'key_id and tenant_id are required';
            END IF;

            -- Compute canonical operation digest
            v_canonical_str := 'action=revoke_api_key'
                || '|key_id=' || lower(p_key_id::text)
                || '|superseded_by_id=' || COALESCE(lower(p_superseded_by_id::text), '')
                || '|tenant_id=' || lower(p_tenant_id::text);
            v_digest := encode(public.digest(convert_to(v_canonical_str, 'UTF8'), 'sha256'), 'hex');

            -- Independently verify administrative authorization
            PERFORM identity.verify_admin_authorization(p_auth_token, 'revoke_api_key', v_digest, p_tenant_id);

            IF NOT EXISTS (
                SELECT 1 FROM identity.api_keys k
                WHERE k.id = p_key_id AND k.tenant_id = p_tenant_id
            ) THEN
                RAISE EXCEPTION 'API key % in tenant % does not exist', p_key_id, p_tenant_id;
            END IF;

            IF p_superseded_by_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM identity.api_keys k WHERE k.id = p_superseded_by_id AND k.tenant_id = p_tenant_id
            ) THEN
                RAISE EXCEPTION 'Superseding API key % does not exist in tenant %', p_superseded_by_id, p_tenant_id;
            END IF;

            PERFORM set_config('app.current_tenant_id', p_tenant_id::text, true);

            UPDATE identity.api_keys
            SET is_active = FALSE,
                revoked_at = clock_timestamp(),
                superseded_by_id = p_superseded_by_id
            WHERE id = p_key_id AND tenant_id = p_tenant_id;

            RETURN FOUND;
        END;
        $$;
        """
    )

    # 6. Correct Ownership & Restrictive ACL Configuration via Trusted Administrative Procedures
    op.execute(
        """
        CALL identity.set_function_owner('identity.verify_admin_authorization(text,character varying,text,uuid,uuid)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,text,uuid,timestamp with time zone)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb,text)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone,text)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_assign_membership(uuid,character varying,character varying,character varying,text,character varying,uuid)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_update_membership_status(uuid,uuid,character varying,character varying,text)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_deactivate_user_account(uuid,uuid,text)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_revoke_invitation(uuid,uuid,text)', 'proofrail_identity_fn_owner');
        CALL identity.set_function_owner('identity.admin_revoke_api_key(uuid,uuid,text,uuid)', 'proofrail_identity_fn_owner');

        -- Configure Restrictive ACLs:
        CALL identity.configure_function_acl('identity.verify_admin_authorization(text,character varying,text,uuid,uuid)', true, false);
        CALL identity.configure_function_acl('identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,text,uuid,timestamp with time zone)', true, false);
        CALL identity.configure_function_acl('identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb,text)', true, false);
        CALL identity.configure_function_acl('identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone,text)', true, false);
        CALL identity.configure_function_acl('identity.admin_assign_membership(uuid,character varying,character varying,character varying,text,character varying,uuid)', true, false);
        CALL identity.configure_function_acl('identity.admin_update_membership_status(uuid,uuid,character varying,character varying,text)', true, false);
        CALL identity.configure_function_acl('identity.admin_deactivate_user_account(uuid,uuid,text)', true, false);
        CALL identity.configure_function_acl('identity.admin_revoke_invitation(uuid,uuid,text)', true, false);
        CALL identity.configure_function_acl('identity.admin_revoke_api_key(uuid,uuid,text,uuid)', true, false);

        -- Restrict API Key Prefix Lookup strictly to proofrail_auth (revoked from proofrail_app)
        CALL identity.configure_function_acl('identity.lookup_api_key_by_prefix(character varying)', false, true);
        """
    )


def downgrade() -> None:
    raise NotImplementedError("Irreversible security hardening migration")
