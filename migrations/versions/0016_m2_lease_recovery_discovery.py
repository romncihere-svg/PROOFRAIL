"""Migration 0016: Durable database-backed tenant discovery for expired worker lease recovery.

Revision ID: 0016_m2_lease_recovery_discovery
Revises: 0015_m2_protect_auth_evidence
Create Date: 2026-11-23

Security & Architecture:
1. Implements execution.discover_expired_lease_tenants(integer):
   - SECURITY DEFINER function owned by proofrail_migrator with fixed search_path.
   - Queries distinct tenant IDs possessing actions in DISPATCHING whose leases have expired (lease_expires_at <= clock_timestamp()).
   - Bounded by parameter limit (default 100).
   - Uses persistent database-backed round-robin cursor in execution.fencing_coordination.
   - Paginates strictly past last cursor position, wrapping around to the beginning if under limit.
   - Prevents starvation when earlier tenants repeatedly fail recovery.
   - Transactional pessimistic row locking (FOR UPDATE) coordinates concurrent workers safely.
2. Adds least-privilege scoped SELECT policy on execution.actions for proofrail_migrator:
   - Preserves forced RLS on execution.actions.
   - Preserves strict tenant isolation for proofrail_app (which still cannot query execution.actions without setting tenant context).
   - Allows the trusted SECURITY DEFINER discovery function to read tenant IDs across actions.
3. Grants EXECUTE exclusively to dedicated runtime role proofrail_recovery; strictly revokes from PUBLIC and proofrail_app.
4. Fail-closed downgrade cleanly drops function, migrator policy, and cursor state.
"""

from alembic import op

# revision identifiers, used by Alembic.
revision = "0016_m2_lease_recovery_discovery"
down_revision = "0015_m2_protect_auth_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Add scoped RLS policy allowing proofrail_migrator to read actions for trusted discovery
    op.execute(
        """
        DROP POLICY IF EXISTS migrator_select_actions ON execution.actions;
        CREATE POLICY migrator_select_actions ON execution.actions
            FOR SELECT TO proofrail_migrator
            USING (true);
        """
    )

    # 2. Add persistent cursor column to global coordination table and seed cursor row
    op.execute(
        """
        ALTER TABLE execution.fencing_coordination
            ADD COLUMN IF NOT EXISTS cursor_tenant_id uuid;

        INSERT INTO execution.fencing_coordination (counter_name, current_token, cursor_tenant_id, last_reseeded_at, updated_at)
        VALUES ('lease_recovery_cursor', 0, NULL, clock_timestamp(), clock_timestamp())
        ON CONFLICT (counter_name) DO NOTHING;
        """
    )

    # 3. Create authoritative database discovery function with round-robin cursor pagination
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
        """
    )

    # 4. Ownership and least-privilege grant configuration
    op.execute(
        """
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
    # 1. Revoke grants and drop discovery function
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_recovery') THEN
                REVOKE ALL ON FUNCTION execution.discover_expired_lease_tenants(integer) FROM proofrail_recovery;
            END IF;
        END $$;
        REVOKE ALL ON FUNCTION execution.discover_expired_lease_tenants(integer) FROM PUBLIC, proofrail_app;
        DROP FUNCTION IF EXISTS execution.discover_expired_lease_tenants(integer);
        """
    )

    # 2. Drop migrator RLS policy on execution.actions
    op.execute("DROP POLICY IF EXISTS migrator_select_actions ON execution.actions;")

    # 3. Clean up cursor row and column from execution.fencing_coordination
    op.execute(
        "DELETE FROM execution.fencing_coordination WHERE counter_name = 'lease_recovery_cursor';"
    )
    op.execute("ALTER TABLE execution.fencing_coordination DROP COLUMN IF EXISTS cursor_tenant_id;")
