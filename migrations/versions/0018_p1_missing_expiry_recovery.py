"""Migration 0018: Fail-closed recovery discovery for missing lease expiry.

Revision ID: 0018_p1_missing_expiry_recovery
Revises: 0017_p1_worker_instance_identity
Create Date: 2026-11-24

Security & Architecture:
1. Updates execution.discover_expired_lease_tenants(integer) to discover tenants possessing
   actions in DISPATCHING with missing (NULL) lease expiry as well as expired leases.
2. Ensures DISPATCHING actions with missing lease expiry cannot remain indefinitely unrecovered
   or stranded in dispatch eligibility.
3. Preserves SECURITY DEFINER execution, dedicated proofrail_recovery execution grant,
   round-robin cursor pagination, and least-privilege boundary.
4. Fail-closed downgrade cleanly restores the migration 0016 discovery query.
"""

from alembic import op

# revision identifiers, used by Alembic. Length must be <= 32 chars.
revision = "0018_p1_missing_expiry_recovery"
down_revision = "0017_p1_worker_instance_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Update discovery function to find tenants with expired leases OR missing (NULL) lease expiry in DISPATCHING
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.discover_expired_lease_tenants(p_limit integer DEFAULT 100)
        RETURNS TABLE (tenant_id uuid)
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, public, pg_temp
        AS $$
        DECLARE
            v_last_cursor uuid;
            v_count integer := 0;
            v_remaining integer;
            v_tid uuid;
            v_tenants uuid[] := '{}';
        BEGIN
            IF p_limit IS NULL OR p_limit < 1 THEN
                p_limit := 100;
            END IF;

            -- 1. Pessimistically lock and retrieve current persistent cursor position
            SELECT cursor_tenant_id
            INTO v_last_cursor
            FROM execution.fencing_coordination
            WHERE counter_name = 'lease_recovery_cursor'
            FOR UPDATE;

            IF NOT FOUND THEN
                INSERT INTO execution.fencing_coordination (counter_name, current_token, cursor_tenant_id, last_reseeded_at, updated_at)
                VALUES ('lease_recovery_cursor', 0, NULL, clock_timestamp(), clock_timestamp())
                ON CONFLICT (counter_name) DO UPDATE
                    SET updated_at = clock_timestamp()
                RETURNING cursor_tenant_id INTO v_last_cursor;
            END IF;

            -- 2. Query candidates strictly after the last cursor position
            IF v_last_cursor IS NOT NULL THEN
                FOR v_tid IN
                    SELECT DISTINCT a.tenant_id
                    FROM execution.actions a
                    WHERE a.status = 'DISPATCHING'
                      AND (a.lease_expires_at IS NULL OR a.lease_expires_at <= clock_timestamp())
                      AND a.tenant_id > v_last_cursor
                    ORDER BY a.tenant_id ASC
                    LIMIT p_limit
                LOOP
                    v_tenants := array_append(v_tenants, v_tid);
                    v_count := v_count + 1;
                END LOOP;
            END IF;

            -- 3. If under p_limit, wrap around to the beginning (round-robin pagination)
            v_remaining := p_limit - v_count;
            IF v_remaining > 0 THEN
                FOR v_tid IN
                    SELECT DISTINCT a.tenant_id
                    FROM execution.actions a
                    WHERE a.status = 'DISPATCHING'
                      AND (a.lease_expires_at IS NULL OR a.lease_expires_at <= clock_timestamp())
                      AND (v_last_cursor IS NULL OR a.tenant_id <= v_last_cursor)
                    ORDER BY a.tenant_id ASC
                    LIMIT v_remaining
                LOOP
                    IF NOT (v_tid = ANY(v_tenants)) THEN
                        v_tenants := array_append(v_tenants, v_tid);
                        v_count := v_count + 1;
                    END IF;
                END LOOP;
            END IF;

            -- 4. Advance persistent cursor if any expired tenant candidates were discovered
            IF v_count > 0 THEN
                UPDATE execution.fencing_coordination
                SET cursor_tenant_id = v_tenants[v_count],
                    current_token = current_token + 1,
                    updated_at = clock_timestamp()
                WHERE counter_name = 'lease_recovery_cursor';
            END IF;

            -- 5. Return discovered tenant IDs deterministically
            RETURN QUERY
            SELECT unnest(v_tenants);
        END;
        $$;

        ALTER FUNCTION execution.discover_expired_lease_tenants(integer) OWNER TO proofrail_migrator;
        REVOKE ALL ON FUNCTION execution.discover_expired_lease_tenants(integer) FROM PUBLIC, proofrail_app;

        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_recovery') THEN
                GRANT USAGE ON SCHEMA execution TO proofrail_recovery;
                GRANT EXECUTE ON FUNCTION execution.discover_expired_lease_tenants(integer) TO proofrail_recovery;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    # Revert to migration 0016 version requiring lease_expires_at IS NOT NULL
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.discover_expired_lease_tenants(p_limit integer DEFAULT 100)
        RETURNS TABLE (tenant_id uuid)
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, public, pg_temp
        AS $$
        DECLARE
            v_last_cursor uuid;
            v_count integer := 0;
            v_remaining integer;
            v_tid uuid;
            v_tenants uuid[] := '{}';
        BEGIN
            IF p_limit IS NULL OR p_limit < 1 THEN
                p_limit := 100;
            END IF;

            -- 1. Pessimistically lock and retrieve current persistent cursor position
            SELECT cursor_tenant_id
            INTO v_last_cursor
            FROM execution.fencing_coordination
            WHERE counter_name = 'lease_recovery_cursor'
            FOR UPDATE;

            IF NOT FOUND THEN
                INSERT INTO execution.fencing_coordination (counter_name, current_token, cursor_tenant_id, last_reseeded_at, updated_at)
                VALUES ('lease_recovery_cursor', 0, NULL, clock_timestamp(), clock_timestamp())
                ON CONFLICT (counter_name) DO UPDATE
                    SET updated_at = clock_timestamp()
                RETURNING cursor_tenant_id INTO v_last_cursor;
            END IF;

            -- 2. Query candidates strictly after the last cursor position
            IF v_last_cursor IS NOT NULL THEN
                FOR v_tid IN
                    SELECT DISTINCT a.tenant_id
                    FROM execution.actions a
                    WHERE a.status = 'DISPATCHING'
                      AND a.lease_expires_at IS NOT NULL
                      AND a.lease_expires_at <= clock_timestamp()
                      AND a.tenant_id > v_last_cursor
                    ORDER BY a.tenant_id ASC
                    LIMIT p_limit
                LOOP
                    v_tenants := array_append(v_tenants, v_tid);
                    v_count := v_count + 1;
                END LOOP;
            END IF;

            -- 3. If under p_limit, wrap around to the beginning (round-robin pagination)
            v_remaining := p_limit - v_count;
            IF v_remaining > 0 THEN
                FOR v_tid IN
                    SELECT DISTINCT a.tenant_id
                    FROM execution.actions a
                    WHERE a.status = 'DISPATCHING'
                      AND a.lease_expires_at IS NOT NULL
                      AND a.lease_expires_at <= clock_timestamp()
                      AND (v_last_cursor IS NULL OR a.tenant_id <= v_last_cursor)
                    ORDER BY a.tenant_id ASC
                    LIMIT v_remaining
                LOOP
                    IF NOT (v_tid = ANY(v_tenants)) THEN
                        v_tenants := array_append(v_tenants, v_tid);
                        v_count := v_count + 1;
                    END IF;
                END LOOP;
            END IF;

            -- 4. Advance persistent cursor if any expired tenant candidates were discovered
            IF v_count > 0 THEN
                UPDATE execution.fencing_coordination
                SET cursor_tenant_id = v_tenants[v_count],
                    current_token = current_token + 1,
                    updated_at = clock_timestamp()
                WHERE counter_name = 'lease_recovery_cursor';
            END IF;

            -- 5. Return discovered tenant IDs deterministically
            RETURN QUERY
            SELECT unnest(v_tenants);
        END;
        $$;

        ALTER FUNCTION execution.discover_expired_lease_tenants(integer) OWNER TO proofrail_migrator;
        REVOKE ALL ON FUNCTION execution.discover_expired_lease_tenants(integer) FROM PUBLIC, proofrail_app;

        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_recovery') THEN
                GRANT USAGE ON SCHEMA execution TO proofrail_recovery;
                GRANT EXECUTE ON FUNCTION execution.discover_expired_lease_tenants(integer) TO proofrail_recovery;
            END IF;
        END $$;
        """
    )
