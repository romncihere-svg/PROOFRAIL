"""M2 Nonce Retention Security: Strict Purge Authority & Retention Bounds.

Revision ID: 0013_m2_nonce_retention_security
Revises: 0012_m2_auth_trust_boundary
Create Date: 2026-11-22 17:00:00.000000

Remediations:
1. Restrict nonce-purge authority:
   - Revoke EXECUTE on execution.purge_expired_consumed_nonces(interval) from proofrail_app, proofrail_auth, and PUBLIC.
   - Restrict execution strictly to the dedicated maintenance role (proofrail_migrator).
   - Ensure ordinary runtime and agent principals cannot invoke nonce cleanup.
   - Explicitly ensure record_authorization_evidence() remains executable by proofrail_app and migrator.
2. Make retention cutoff impossible to weaken:
   - Parameter strictly validated: reject negative intervals, zero intervals (violating minimum safety buffer),
     and intervals outside documented bounded range [1 hour, 365 days].
   - Deletion condition independently enforces can.expires_at < clock_timestamp() in addition to the retention buffer,
     guaranteeing unexpired nonces can never be deleted regardless of caller parameters.
   - Preserves all nonces referenced by execution.authorization_evidence.
   - Guarantees replay protection cannot be weakened by cleanup operations.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0013_m2_nonce_retention_security"
down_revision: str | None = "0012_m2_auth_trust_boundary"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Replace execution.purge_expired_consumed_nonces() with strictly bounded retention policy
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.purge_expired_consumed_nonces(
            p_retention_window interval DEFAULT interval '7 days'
        )
        RETURNS bigint
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, identity, public, pg_temp
        AS $$
        DECLARE
            v_deleted_count bigint;
        BEGIN
            -- 1. Strictly validate p_retention_window parameter against documented policy:
            IF p_retention_window IS NULL THEN
                RAISE EXCEPTION 'Retention window parameter must not be null'
                    USING ERRCODE = 'null_value_not_allowed';
            END IF;

            -- Reject negative intervals
            IF p_retention_window < INTERVAL '0 seconds' THEN
                RAISE EXCEPTION 'Retention window must be non-negative (got %)', p_retention_window
                    USING ERRCODE = 'check_violation';
            END IF;

            -- Reject zero intervals as violating the required minimum retention safety buffer
            IF p_retention_window = INTERVAL '0 seconds' THEN
                RAISE EXCEPTION 'Retention window must be strictly positive: zero interval violates minimum safety buffer policy'
                    USING ERRCODE = 'check_violation';
            END IF;

            -- Enforce bounded range: minimum 1 hour to prevent immediate truncation of active windows
            IF p_retention_window < INTERVAL '1 hour' THEN
                RAISE EXCEPTION 'Retention window % violates minimum safety buffer of 1 hour', p_retention_window
                    USING ERRCODE = 'check_violation';
            END IF;

            -- Enforce bounded range: maximum 365 days to prevent overflow or excessive retention
            IF p_retention_window > INTERVAL '365 days' THEN
                RAISE EXCEPTION 'Retention window % exceeds maximum allowable limit of 365 days', p_retention_window
                    USING ERRCODE = 'check_violation';
            END IF;

            -- 2. Delete eligible expired nonces:
            --    - can.expires_at < clock_timestamp() independently guarantees that unexpired nonces
            --      are never deleted regardless of any calculation or input.
            --    - can.expires_at < (clock_timestamp() - p_retention_window) enforces the retention buffer.
            --    - NOT EXISTS ensures all nonces referenced by execution.authorization_evidence are preserved.
            DELETE FROM identity.consumed_assertion_nonces can
            WHERE can.expires_at < clock_timestamp()
              AND can.expires_at < (clock_timestamp() - p_retention_window)
              AND NOT EXISTS (
                  SELECT 1 FROM execution.authorization_evidence ae
                  WHERE ae.nonce = can.nonce
              );

            GET DIAGNOSTICS v_deleted_count = ROW_COUNT;
            RETURN v_deleted_count;
        END;
        $$;
        """
    )

    # 2. Strict function ACLs on execution.purge_expired_consumed_nonces()
    op.execute(
        """
        -- Revoke all privileges from PUBLIC on the purge function
        REVOKE ALL ON FUNCTION execution.purge_expired_consumed_nonces(interval) FROM PUBLIC;

        DO $$
        BEGIN
            -- Revoke from application role
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                REVOKE ALL ON FUNCTION execution.purge_expired_consumed_nonces(interval) FROM proofrail_app;
            END IF;

            -- Revoke from auth role
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_auth') THEN
                REVOKE ALL ON FUNCTION execution.purge_expired_consumed_nonces(interval) FROM proofrail_auth;
            END IF;

            -- Assign ownership and EXECUTE strictly to the dedicated maintenance/migrator role
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                ALTER FUNCTION execution.purge_expired_consumed_nonces(interval) OWNER TO proofrail_migrator;
                GRANT EXECUTE ON FUNCTION execution.purge_expired_consumed_nonces(interval) TO proofrail_migrator;
            END IF;
        END $$;
        """
    )

    # 3. Maintain execution.record_authorization_evidence() ACLs:
    #    Keep independently executable by proofrail_app (trusted boundary) and proofrail_migrator,
    #    with PUBLIC execute explicitly revoked.
    op.execute(
        """
        REVOKE ALL ON FUNCTION execution.record_authorization_evidence(uuid, uuid, text, text) FROM PUBLIC;

        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                GRANT EXECUTE ON FUNCTION execution.record_authorization_evidence(uuid, uuid, text, text) TO proofrail_app;
            END IF;
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                GRANT EXECUTE ON FUNCTION execution.record_authorization_evidence(uuid, uuid, text, text) TO proofrail_migrator;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    # Fail-closed downgrade implementation:
    # Under NO circumstances will rollback restore unsafe permissions or vulnerable behavior.
    # Preserves parameter bounds, independent clock expiration, and evidence references.
    # Never restores EXECUTE to proofrail_app, proofrail_auth, or PUBLIC.
    op.execute(
        """
        -- Maintain fail-closed function definition
        CREATE OR REPLACE FUNCTION execution.purge_expired_consumed_nonces(
            p_retention_window interval DEFAULT interval '7 days'
        )
        RETURNS bigint
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, identity, public, pg_temp
        AS $$
        DECLARE
            v_deleted_count bigint;
        BEGIN
            IF p_retention_window IS NULL THEN
                RAISE EXCEPTION 'Retention window parameter must not be null'
                    USING ERRCODE = 'null_value_not_allowed';
            END IF;

            IF p_retention_window < INTERVAL '0 seconds' THEN
                RAISE EXCEPTION 'Retention window must be non-negative (got %)', p_retention_window
                    USING ERRCODE = 'check_violation';
            END IF;

            IF p_retention_window = INTERVAL '0 seconds' THEN
                RAISE EXCEPTION 'Retention window must be strictly positive: zero interval violates minimum safety buffer policy'
                    USING ERRCODE = 'check_violation';
            END IF;

            IF p_retention_window < INTERVAL '1 hour' THEN
                RAISE EXCEPTION 'Retention window % violates minimum safety buffer of 1 hour', p_retention_window
                    USING ERRCODE = 'check_violation';
            END IF;

            IF p_retention_window > INTERVAL '365 days' THEN
                RAISE EXCEPTION 'Retention window % exceeds maximum allowable limit of 365 days', p_retention_window
                    USING ERRCODE = 'check_violation';
            END IF;

            DELETE FROM identity.consumed_assertion_nonces can
            WHERE can.expires_at < clock_timestamp()
              AND can.expires_at < (clock_timestamp() - p_retention_window)
              AND NOT EXISTS (
                  SELECT 1 FROM execution.authorization_evidence ae
                  WHERE ae.nonce = can.nonce
              );

            GET DIAGNOSTICS v_deleted_count = ROW_COUNT;
            RETURN v_deleted_count;
        END;
        $$;

        -- Ensure EXECUTE remains strictly revoked from PUBLIC, proofrail_app, and proofrail_auth
        REVOKE ALL ON FUNCTION execution.purge_expired_consumed_nonces(interval) FROM PUBLIC;

        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                REVOKE ALL ON FUNCTION execution.purge_expired_consumed_nonces(interval) FROM proofrail_app;
            END IF;
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_auth') THEN
                REVOKE ALL ON FUNCTION execution.purge_expired_consumed_nonces(interval) FROM proofrail_auth;
            END IF;
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                ALTER FUNCTION execution.purge_expired_consumed_nonces(interval) OWNER TO proofrail_migrator;
                GRANT EXECUTE ON FUNCTION execution.purge_expired_consumed_nonces(interval) TO proofrail_migrator;
            END IF;
        END $$;
        """
    )
