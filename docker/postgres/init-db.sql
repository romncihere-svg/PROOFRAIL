-- PROOFRAIL PostgreSQL 16+ Database Role Separation & Initialization
-- Executed on fresh PostgreSQL container startup by administrative role

-- Required Extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================================
-- 1. ROLE DEFINITIONS (Strict Separation of Privileges)
-- ============================================================================

-- A. Migration Role: Owns all schemas, tables, triggers, and RLS policies.
--    Does NOT possess SUPERUSER or BYPASSRLS privileges.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
        CREATE ROLE proofrail_migrator WITH
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS
            PASSWORD 'proofrail_migrator_dev_pw';
    END IF;
END $$;

-- B. Application Runtime Role: Used exclusively by FastAPI / background workers.
--    Does NOT own tables, cannot execute DDL, and CANNOT bypass RLS.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
        CREATE ROLE proofrail_app WITH
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS
            PASSWORD 'proofrail_app_dev_pw';
    END IF;
END $$;

-- C. Dedicated Function Owner Role: Owns privileged SECURITY DEFINER functions in identity schema.
--    NOLOGIN, non-superuser, NOBYPASSRLS. Cannot be assumed by proofrail_app or proofrail_migrator.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_identity_fn_owner') THEN
        CREATE ROLE proofrail_identity_fn_owner WITH
            NOLOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
END $$;

-- D. Dedicated Pre-Authentication Credential Role: Used exclusively by authentication pipelines
--    for initial candidate and credential verification prior to tenant context establishment.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_auth') THEN
        CREATE ROLE proofrail_auth WITH
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS
            PASSWORD 'proofrail_auth_dev_pw';
    END IF;
END $$;

-- E. Dedicated Recovery Role: Used exclusively by background worker for cross-tenant discovery.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_recovery') THEN
        CREATE ROLE proofrail_recovery WITH
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS
            PASSWORD 'proofrail_recovery_dev_pw';
    END IF;
END $$;

-- F. Dedicated Protected Dispatch Role: Used exclusively by authorized dispatch boundary for raw execution payload retrieval.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_dispatcher') THEN
        CREATE ROLE proofrail_dispatcher WITH
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS
            PASSWORD 'proofrail_dispatcher_dev_pw';
    END IF;
END $$;

-- G. Dedicated Controlled Egress Proxy Role: Used exclusively by proofrail-egress-proxy service.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_proxy') THEN
        CREATE ROLE proofrail_proxy WITH
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS
            PASSWORD 'proofrail_proxy_dev_pw';
    END IF;
END $$;

-- Prevent runtime or migration roles from assuming or setting role to proofrail_identity_fn_owner, proofrail_auth, proofrail_recovery, proofrail_dispatcher, or proofrail_proxy
REVOKE proofrail_identity_fn_owner FROM proofrail_app, proofrail_migrator, proofrail_auth, proofrail_recovery, proofrail_dispatcher, proofrail_proxy;
REVOKE proofrail_auth FROM proofrail_app, proofrail_migrator, proofrail_recovery, proofrail_dispatcher, proofrail_proxy;
REVOKE proofrail_recovery FROM proofrail_app, proofrail_migrator, proofrail_auth, proofrail_dispatcher, proofrail_proxy;
REVOKE proofrail_dispatcher FROM proofrail_app, proofrail_migrator, proofrail_auth, proofrail_recovery, proofrail_proxy;
REVOKE proofrail_proxy FROM proofrail_app, proofrail_migrator, proofrail_auth, proofrail_recovery, proofrail_dispatcher;
REVOKE proofrail_app FROM proofrail_auth, proofrail_recovery, proofrail_dispatcher, proofrail_proxy;

-- Transfer database ownership and connect privileges now that roles exist
ALTER DATABASE proofrail OWNER TO proofrail_migrator;
GRANT ALL PRIVILEGES ON DATABASE proofrail TO proofrail_migrator;
GRANT CONNECT ON DATABASE proofrail TO proofrail_app, proofrail_auth, proofrail_recovery, proofrail_dispatcher, proofrail_proxy;

-- ============================================================================
-- 2. SCHEMA DEFINITIONS & OWNERSHIP
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS identity AUTHORIZATION proofrail_migrator;
CREATE SCHEMA IF NOT EXISTS policy AUTHORIZATION proofrail_migrator;
CREATE SCHEMA IF NOT EXISTS execution AUTHORIZATION proofrail_migrator;
CREATE SCHEMA IF NOT EXISTS approval AUTHORIZATION proofrail_migrator;
CREATE SCHEMA IF NOT EXISTS verification AUTHORIZATION proofrail_migrator;
CREATE SCHEMA IF NOT EXISTS recovery AUTHORIZATION proofrail_migrator;
CREATE SCHEMA IF NOT EXISTS evidence AUTHORIZATION proofrail_migrator;

-- Ensure migration role has full ownership and creation privileges
GRANT ALL ON SCHEMA public TO proofrail_migrator;
GRANT ALL ON SCHEMA identity TO proofrail_migrator;
GRANT ALL ON SCHEMA policy TO proofrail_migrator;
GRANT ALL ON SCHEMA execution TO proofrail_migrator;
GRANT ALL ON SCHEMA approval TO proofrail_migrator;
GRANT ALL ON SCHEMA verification TO proofrail_migrator;
GRANT ALL ON SCHEMA recovery TO proofrail_migrator;
GRANT ALL ON SCHEMA evidence TO proofrail_migrator;

-- Ensure application runtime role only has USAGE on schemas (cannot create or drop objects)
GRANT USAGE ON SCHEMA identity TO proofrail_app;
GRANT USAGE ON SCHEMA policy TO proofrail_app;
GRANT USAGE ON SCHEMA execution TO proofrail_app;
GRANT USAGE ON SCHEMA approval TO proofrail_app;
GRANT USAGE ON SCHEMA verification TO proofrail_app;
GRANT USAGE ON SCHEMA recovery TO proofrail_app;
GRANT USAGE ON SCHEMA evidence TO proofrail_app;

-- Ensure dedicated function-owner, auth, and proxy roles have USAGE on required schemas
GRANT USAGE ON SCHEMA identity TO proofrail_identity_fn_owner;
GRANT USAGE ON SCHEMA identity TO proofrail_auth;
GRANT USAGE ON SCHEMA identity, execution, evidence TO proofrail_proxy;

-- ============================================================================
-- 3. DEFAULT PRIVILEGES (Automatic Grants for Migrator-Created Tables)
-- ============================================================================

-- Principle of Least Privilege: Broad default privileges on schema identity are REMOVED.
-- Future tables and sequences in identity remain strictly inaccessible until migrations
-- explicitly grant targeted table or column-level permissions.
-- (Non-identity operational schemas retain runtime DML default privileges).

ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA policy
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO proofrail_app;

ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA execution
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO proofrail_app;

ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA approval
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO proofrail_app;

ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA verification
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO proofrail_app;

ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA recovery
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO proofrail_app;

ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA evidence
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO proofrail_app;

-- Sequence usage for ID generation if sequences are used (identity excluded)
ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA policy
    GRANT USAGE, SELECT ON SEQUENCES TO proofrail_app;
ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA execution
    GRANT USAGE, SELECT ON SEQUENCES TO proofrail_app;
ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA approval
    GRANT USAGE, SELECT ON SEQUENCES TO proofrail_app;
ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA verification
    GRANT USAGE, SELECT ON SEQUENCES TO proofrail_app;
ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA recovery
    GRANT USAGE, SELECT ON SEQUENCES TO proofrail_app;
ALTER DEFAULT PRIVILEGES FOR ROLE proofrail_migrator IN SCHEMA evidence
    GRANT USAGE, SELECT ON SEQUENCES TO proofrail_app;

-- Privilege Principle: Broad EXECUTE grants on identity functions are removed.
-- Execution of SECURITY DEFINER functions is granted individually per function in migrations.

-- ============================================================================
-- 4. TRUSTED ADMINISTRATIVE PROCEDURES (Hardened Scoped Ownership Transfer)
-- ============================================================================

-- Trusted procedure allowing migrator to transfer function ownership to dedicated
-- function owner role without requiring migrator to have SET ROLE privileges.
-- Strict security controls:
-- 1. Allowed target is strictly proofrail_identity_fn_owner.
-- 2. Canonical function resolution via to_regprocedure.
-- 3. Strict schema verification (identity schema only).
-- 4. Explicit allowlist of 8 canonical security definer function signatures.
-- 5. Derives SQL identifiers safely from PostgreSQL catalogs (pg_proc, pg_namespace).
-- 6. Does not grant EXECUTE to proofrail_app; execution grants are explicit in migrations.
-- 7. Executable exclusively by proofrail_migrator (PUBLIC revoked).
DROP PROCEDURE IF EXISTS identity.set_function_owner(text, text);
CREATE OR REPLACE PROCEDURE identity.set_function_owner(p_function_sig text, p_target_owner text DEFAULT 'proofrail_identity_fn_owner')
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_proc_oid regprocedure;
    v_proname name;
    v_nspname name;
    v_identity_args text;
    v_allowed_sigs text[] := ARRAY[
        'identity.lookup_api_key_by_prefix(character varying)',
        'identity.record_api_key_last_used(uuid)',
        'identity.lookup_user_for_auth(character varying,uuid)',
        'identity.record_user_login_attempt(uuid,uuid,boolean)',
        'identity.lookup_user_memberships(uuid)',
        'identity.lookup_user_membership(uuid,uuid)',
        'identity.lookup_invitation_by_token_hash(character varying)',
        'identity.claim_user_invitation(character varying,uuid,character varying,uuid)',
        'identity.claim_user_invitation(character varying,uuid,character varying,uuid,character varying,character varying)',
        'identity.admin_assign_membership(uuid,character varying,character varying,character varying,character varying,uuid)',
        'identity.admin_assign_membership(uuid,character varying,character varying,character varying,text,character varying,uuid)',
        'identity.admin_update_membership_status(uuid,uuid,character varying,character varying)',
        'identity.admin_update_membership_status(uuid,uuid,character varying,character varying,text)',
        'identity.admin_deactivate_user_account(uuid,uuid)',
        'identity.admin_deactivate_user_account(uuid,uuid,text)',
        'identity.admin_revoke_invitation(uuid,uuid)',
        'identity.admin_revoke_invitation(uuid,uuid,text)',
        'identity.admin_revoke_api_key(uuid,uuid,uuid)',
        'identity.admin_revoke_api_key(uuid,uuid,text,uuid)',
        'identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,uuid,timestamp with time zone)',
        'identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,text,uuid,timestamp with time zone)',
        'identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb)',
        'identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb,text)',
        'identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone)',
        'identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone,text)',
        'identity.verify_admin_authorization(text,character varying,uuid,uuid)',
        'identity.verify_admin_authorization(text,character varying,text,uuid,uuid)'
    ];
BEGIN
    IF p_target_owner != 'proofrail_identity_fn_owner' THEN
        RAISE EXCEPTION 'Unauthorized ownership target role: %', p_target_owner;
    END IF;

    BEGIN
        v_proc_oid := to_regprocedure(p_function_sig);
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'Malformed or invalid function signature: %', p_function_sig;
    END;

    IF v_proc_oid IS NULL THEN
        RAISE EXCEPTION 'Function not found: %', p_function_sig;
    END IF;

    SELECT p.proname, n.nspname, pg_get_function_identity_arguments(p.oid)
    INTO v_proname, v_nspname, v_identity_args
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE p.oid = v_proc_oid::oid;

    IF v_nspname != 'identity' THEN
        RAISE EXCEPTION 'Function % does not belong to identity schema (found %)', p_function_sig, v_nspname;
    END IF;

    IF NOT (v_proc_oid::text = ANY(v_allowed_sigs)) THEN
        RAISE EXCEPTION 'Function % (canonical: %) is not in the explicit allowlist', p_function_sig, v_proc_oid::text;
    END IF;

    EXECUTE format('ALTER FUNCTION %I.%I(%s) OWNER TO proofrail_identity_fn_owner', v_nspname, v_proname, v_identity_args);
END;
$$;

ALTER PROCEDURE identity.set_function_owner(text, text) OWNER TO postgres;
REVOKE ALL ON PROCEDURE identity.set_function_owner(text, text) FROM PUBLIC;
GRANT EXECUTE ON PROCEDURE identity.set_function_owner(text, text) TO proofrail_migrator;

-- Trusted administrative procedure allowing migrator to configure ACLs on SECURITY DEFINER
-- functions without possessing ownership or superuser privileges.
-- Restricted strictly to the canonical allowlist of 8 identity security functions.
DROP PROCEDURE IF EXISTS identity.configure_function_acl(text, boolean, boolean);
CREATE OR REPLACE PROCEDURE identity.configure_function_acl(
    p_function_sig text,
    p_grant_app boolean,
    p_grant_auth boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_proc_oid regprocedure;
    v_proname name;
    v_nspname name;
    v_identity_args text;
    v_allowed_sigs text[] := ARRAY[
        'identity.lookup_api_key_by_prefix(character varying)',
        'identity.record_api_key_last_used(uuid)',
        'identity.lookup_user_for_auth(character varying,uuid)',
        'identity.record_user_login_attempt(uuid,uuid,boolean)',
        'identity.lookup_user_memberships(uuid)',
        'identity.lookup_user_membership(uuid,uuid)',
        'identity.lookup_invitation_by_token_hash(character varying)',
        'identity.claim_user_invitation(character varying,uuid,character varying,uuid)',
        'identity.claim_user_invitation(character varying,uuid,character varying,uuid,character varying,character varying)',
        'identity.admin_assign_membership(uuid,character varying,character varying,character varying,character varying,uuid)',
        'identity.admin_assign_membership(uuid,character varying,character varying,character varying,text,character varying,uuid)',
        'identity.admin_update_membership_status(uuid,uuid,character varying,character varying)',
        'identity.admin_update_membership_status(uuid,uuid,character varying,character varying,text)',
        'identity.admin_deactivate_user_account(uuid,uuid)',
        'identity.admin_deactivate_user_account(uuid,uuid,text)',
        'identity.admin_revoke_invitation(uuid,uuid)',
        'identity.admin_revoke_invitation(uuid,uuid,text)',
        'identity.admin_revoke_api_key(uuid,uuid,uuid)',
        'identity.admin_revoke_api_key(uuid,uuid,text,uuid)',
        'identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,uuid,timestamp with time zone)',
        'identity.admin_create_invitation(uuid,uuid,character varying,character varying,character varying,text,uuid,timestamp with time zone)',
        'identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb)',
        'identity.admin_create_agent(uuid,uuid,uuid,character varying,character varying,character varying,jsonb,text)',
        'identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone)',
        'identity.admin_create_agent_api_key(uuid,uuid,uuid,uuid,character varying,character varying,character varying,jsonb,timestamp with time zone,text)',
        'identity.verify_admin_authorization(text,character varying,uuid,uuid)',
        'identity.verify_admin_authorization(text,character varying,text,uuid,uuid)'
    ];
BEGIN
    BEGIN
        v_proc_oid := to_regprocedure(p_function_sig);
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'Malformed function signature: %', p_function_sig;
    END;

    IF v_proc_oid IS NULL THEN
        RAISE EXCEPTION 'Function not found: %', p_function_sig;
    END IF;

    SELECT p.proname, n.nspname, pg_get_function_identity_arguments(p.oid)
    INTO v_proname, v_nspname, v_identity_args
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE p.oid = v_proc_oid::oid;

    IF v_nspname != 'identity' THEN
        RAISE EXCEPTION 'Procedure % is outside identity schema', p_function_sig;
    END IF;

    IF NOT (p_function_sig = ANY(v_allowed_sigs) OR (v_nspname || '.' || v_proname || '(' || v_identity_args || ')') = ANY(v_allowed_sigs)) THEN
        RAISE EXCEPTION 'Function % is not on the approved allowlist', p_function_sig;
    END IF;

    EXECUTE format('REVOKE ALL ON FUNCTION %I.%I(%s) FROM PUBLIC', v_nspname, v_proname, v_identity_args);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %I.%I(%s) TO proofrail_migrator', v_nspname, v_proname, v_identity_args);

    IF p_grant_app THEN
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.%I(%s) TO proofrail_app', v_nspname, v_proname, v_identity_args);
    ELSE
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %I.%I(%s) FROM proofrail_app', v_nspname, v_proname, v_identity_args);
    END IF;

    IF p_grant_auth THEN
        EXECUTE format('GRANT EXECUTE ON FUNCTION %I.%I(%s) TO proofrail_auth', v_nspname, v_proname, v_identity_args);
    ELSE
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %I.%I(%s) FROM proofrail_auth', v_nspname, v_proname, v_identity_args);
    END IF;
END;
$$;

ALTER PROCEDURE identity.configure_function_acl(text, boolean, boolean) OWNER TO postgres;
REVOKE ALL ON PROCEDURE identity.configure_function_acl(text, boolean, boolean) FROM PUBLIC;
GRANT EXECUTE ON PROCEDURE identity.configure_function_acl(text, boolean, boolean) TO proofrail_migrator;

