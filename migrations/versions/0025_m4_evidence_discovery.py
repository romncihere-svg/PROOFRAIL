"""Migration 0025: Durable Multi-Instance Evidence Tenant Discovery (P1-26).

Revision ID: 0025_m4_evidence_discovery
Revises: 0024_m4_partitions_hardening
Create Date: 2026-11-27
"""

from alembic import op

revision = "0025_m4_evidence_discovery"
down_revision = "0024_m4_partitions_hardening"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                EXECUTE 'DROP POLICY IF EXISTS migrator_select_pending_events ON evidence.pending_events';
                EXECUTE 'CREATE POLICY migrator_select_pending_events ON evidence.pending_events FOR SELECT TO proofrail_migrator USING (true)';
            END IF;
        END $$;

        CREATE OR REPLACE FUNCTION evidence.discover_pending_evidence_tenants(
            p_limit integer DEFAULT 100
        )
        RETURNS TABLE(tenant_id uuid)
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = evidence, pg_temp
        AS $$
        BEGIN
            RETURN QUERY
            SELECT pe.tenant_id
            FROM evidence.pending_events pe
            GROUP BY pe.tenant_id
            ORDER BY MAX(pe.created_at) DESC
            LIMIT GREATEST(1, COALESCE(p_limit, 100));
        END;
        $$;

        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                ALTER FUNCTION evidence.discover_pending_evidence_tenants(integer) OWNER TO proofrail_migrator;
            END IF;
            REVOKE ALL ON FUNCTION evidence.discover_pending_evidence_tenants(integer) FROM PUBLIC;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                REVOKE ALL ON FUNCTION evidence.discover_pending_evidence_tenants(integer) FROM proofrail_app;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proofrail_recovery') THEN
                GRANT USAGE ON SCHEMA evidence TO proofrail_recovery;
                GRANT EXECUTE ON FUNCTION evidence.discover_pending_evidence_tenants(integer) TO proofrail_recovery;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP FUNCTION IF EXISTS evidence.discover_pending_evidence_tenants(integer);
        DROP POLICY IF EXISTS migrator_select_pending_events ON evidence.pending_events;
        """
    )
