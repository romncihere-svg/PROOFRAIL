"""Migration 0014: Fail-Closed Security Downgrade.

Revision ID: 0014_m2_fail_closed_downgrade
Revises: 0013_m2_nonce_retention_security
Create Date: 2026-11-22

Enforces fail-closed security invariants across all execution schema functions and table privileges.
Guarantees that under rollback/downgrade, security boundaries are strictly preserved:
1. Never restore EXECUTE on execution.purge_expired_consumed_nonces(interval) to proofrail_app, proofrail_auth, or PUBLIC.
2. Never restore unbounded purge implementation.
3. Preserve independent expires_at < clock_timestamp() deletion condition.
4. Preserve retention interval bounds [1 hour, 365 days].
5. Preserve authorization-evidence references (NOT EXISTS check).
6. Never restore INSERT on execution.authorization_evidence to proofrail_app.
7. Preserve foreign key fk_auth_evidence_consumed_nonce as ON DELETE RESTRICT.
"""

from alembic import op

# revision identifiers, used by Alembic.
revision = "0014_m2_fail_closed_downgrade"
down_revision = "0013_m2_nonce_retention_security"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Enforce fail-closed purge function definition with strict bounds and clock checks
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
            -- Enforce parameter validation: reject negative, zero, or excessively large retention windows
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

            -- Purge consumed nonces meeting ALL fail-closed criteria:
            -- 1. Must be independently past its own expires_at timestamp
            -- 2. Must be past the retention window relative to clock_timestamp()
            -- 3. Must NOT be referenced by any authorization evidence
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

    # 2. Strict ACL enforcement on purge function:
    #    Explicitly revoke ALL from PUBLIC, proofrail_app, and proofrail_auth.
    #    Grant EXECUTE strictly to proofrail_migrator (maintenance/admin role).
    op.execute(
        """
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

    # 4. Enforce authorization_evidence table ACLs:
    #    proofrail_app has SELECT only; INSERT, UPDATE, DELETE strictly revoked.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                GRANT SELECT ON execution.authorization_evidence TO proofrail_app;
                REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON execution.authorization_evidence FROM proofrail_app;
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
