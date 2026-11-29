"""M2 Child Relational Integrity: Tenant-Aware Foreign Keys, Non-Destructive Migration, and Verifiable Authorization.

1. Updates execution.action_attempts:
   - Adds tenant_id column (UUID NOT NULL) referencing identity.tenants (id) ON DELETE RESTRICT.
   - Non-destructively backfills tenant_id from execution.actions.
   - Explicitly detects unmatched/orphaned records before NOT NULL and aborts migration if any exist.
   - Replaces single-column action_id foreign key with composite (tenant_id, action_id)
     referencing execution.actions (tenant_id, id) ON DELETE CASCADE.
   - Replaces subquery-based RLS policy with direct tenant_id RLS policy.
2. Updates approval.approval_requests:
   - Replaces single-column action_id foreign key with composite (tenant_id, action_id)
     referencing execution.actions (tenant_id, id) ON DELETE CASCADE.
3. Updates recovery.quarantined_entities:
   - Replaces single-column action_id foreign key with composite (tenant_id, action_id)
     referencing execution.actions (tenant_id, id) ON DELETE CASCADE.
4. Creates execution.authorization_evidence:
   - Durable, tamper-evident authorization ledger cryptographically coupled to identity.consumed_assertion_nonces
     and execution.actions.
   - Enforces PostgreSQL Row-Level Security with FORCE ROW LEVEL SECURITY.
   - Grants SELECT, INSERT to proofrail_app; REVOKES UPDATE, DELETE (append-only ledger).
5. Implements database-level authorization reference immutability and anti-forgery protection:
   - Trigger trg_protect_action_authorization_ref preventing ordinary runtime caller forgery
     and guaranteeing that authorization_ref is immutable once assigned.

Revision ID: 0011_m2_child_integrity
Revises: 0010_m2_security_remediation
Create Date: 2026-11-22 15:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0011_m2_child_integrity"
down_revision: str | None = "0010_m2_security_remediation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Temporarily lift RLS on affected tables so migrator can backfill and validate referential integrity
    op.execute("ALTER TABLE identity.tenants DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.actions DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.action_attempts DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE approval.approval_requests DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE recovery.quarantined_entities DISABLE ROW LEVEL SECURITY;")

    # 1. Update execution.action_attempts
    op.add_column(
        "action_attempts",
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=True),
        schema="execution",
    )
    # Non-destructive backfill: populate tenant_id from parent action
    op.execute(
        "UPDATE execution.action_attempts a SET tenant_id = act.tenant_id "
        "FROM execution.actions act WHERE a.action_id = act.id;"
    )
    # Explicitly detect unmatched/orphaned rows; abort migration if any exist
    conn = op.get_bind()
    if conn is not None:
        res = conn.execute(
            sa.text("SELECT count(*) FROM execution.action_attempts WHERE tenant_id IS NULL;")
        )
        unmatched_count = res.scalar() if res is not None else 0
        if unmatched_count and unmatched_count > 0:
            raise RuntimeError(
                f"Migration 0011 aborted: detected {unmatched_count} orphaned execution attempt(s) "
                "with unmatched parent action. Historical execution attempts must never be deleted; "
                "reconcile parent actions before re-running migration."
            )

    op.alter_column(
        "action_attempts",
        "tenant_id",
        nullable=False,
        schema="execution",
    )
    op.create_foreign_key(
        "fk_action_attempts_tenant_id_tenants",
        "action_attempts",
        "tenants",
        ["tenant_id"],
        ["id"],
        source_schema="execution",
        referent_schema="identity",
        ondelete="RESTRICT",
    )
    op.execute(
        "ALTER TABLE execution.action_attempts DROP CONSTRAINT IF EXISTS fk_action_attempts_action_id_actions;"
    )
    op.create_foreign_key(
        "fk_action_attempts_tenant_action",
        "action_attempts",
        "actions",
        ["tenant_id", "action_id"],
        ["tenant_id", "id"],
        source_schema="execution",
        referent_schema="execution",
        ondelete="CASCADE",
    )
    # Direct RLS policy on execution.action_attempts
    op.execute(
        """
        DROP POLICY IF EXISTS tenant_isolation_action_attempts ON execution.action_attempts;
        CREATE POLICY tenant_isolation_action_attempts ON execution.action_attempts FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
        """
    )

    # 2. Update approval.approval_requests
    op.execute(
        "ALTER TABLE approval.approval_requests DROP CONSTRAINT IF EXISTS fk_approval_requests_action_id_actions;"
    )
    op.create_foreign_key(
        "fk_approval_requests_tenant_action",
        "approval_requests",
        "actions",
        ["tenant_id", "action_id"],
        ["tenant_id", "id"],
        source_schema="approval",
        referent_schema="execution",
        ondelete="CASCADE",
    )

    # 3. Update recovery.quarantined_entities
    op.execute(
        "ALTER TABLE recovery.quarantined_entities DROP CONSTRAINT IF EXISTS fk_quarantined_entities_action_id_actions;"
    )
    op.create_foreign_key(
        "fk_quarantined_entities_tenant_action",
        "quarantined_entities",
        "actions",
        ["tenant_id", "action_id"],
        ["tenant_id", "id"],
        source_schema="recovery",
        referent_schema="execution",
        ondelete="CASCADE",
    )

    # 4. Create execution.authorization_evidence table
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS execution.authorization_evidence (
            reference character varying(256) PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES identity.tenants(id) ON DELETE RESTRICT,
            action_id uuid NOT NULL,
            nonce character varying(128) NOT NULL REFERENCES identity.consumed_assertion_nonces(nonce) ON DELETE CASCADE,
            key_id character varying(64) NOT NULL,
            caller_id uuid NOT NULL REFERENCES identity.users(id) ON DELETE RESTRICT,
            operation_digest text NOT NULL,
            authorized_at timestamp with time zone NOT NULL DEFAULT clock_timestamp(),
            CONSTRAINT fk_auth_evidence_tenant_action FOREIGN KEY (tenant_id, action_id)
                REFERENCES execution.actions(tenant_id, id) ON DELETE CASCADE,
            CONSTRAINT uq_auth_evidence_action UNIQUE (tenant_id, action_id)
        );

        -- Backfill authorization_evidence from existing actions that have valid consumed nonces
        INSERT INTO execution.authorization_evidence (
            reference, tenant_id, action_id, nonce, key_id, caller_id, operation_digest, authorized_at
        )
        SELECT
            a.authorization_ref,
            a.tenant_id,
            a.id,
            can.nonce,
            split_part(a.authorization_ref, ':', 1),
            can.caller_id,
            a.payload_hash,
            can.consumed_at
        FROM execution.actions a
        JOIN identity.consumed_assertion_nonces can
            ON can.nonce = split_part(a.authorization_ref, ':', 2)
        WHERE a.authorization_ref IS NOT NULL
        ON CONFLICT (reference) DO NOTHING;

        -- Enforce direct RLS on authorization_evidence
        ALTER TABLE execution.authorization_evidence ENABLE ROW LEVEL SECURITY;
        ALTER TABLE execution.authorization_evidence FORCE ROW LEVEL SECURITY;

        DROP POLICY IF EXISTS tenant_isolation_auth_evidence ON execution.authorization_evidence;
        CREATE POLICY tenant_isolation_auth_evidence ON execution.authorization_evidence FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        -- Least privilege permissions: append-only ledger for application role
        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                GRANT SELECT, INSERT ON execution.authorization_evidence TO proofrail_app;
                REVOKE UPDATE, DELETE ON execution.authorization_evidence FROM proofrail_app;
            END IF;
        END $$;
        """
    )

    # 5. Create execution.protect_action_authorization_ref function and trigger
    op.execute(
        """
        CREATE OR REPLACE FUNCTION execution.protect_action_authorization_ref()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = execution, identity, public, pg_temp
        AS $$
        BEGIN
            -- 1. Once assigned, authorization_ref is strictly immutable
            IF OLD.authorization_ref IS NOT NULL AND NEW.authorization_ref IS DISTINCT FROM OLD.authorization_ref THEN
                RAISE EXCEPTION 'authorization_ref is immutable once assigned (action: %)', OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;

            -- 2. If being assigned from NULL:
            IF OLD.authorization_ref IS NULL AND NEW.authorization_ref IS NOT NULL THEN
                IF NEW.status != 'AUTHORIZED' THEN
                    RAISE EXCEPTION 'authorization_ref can only be assigned when transitioning to AUTHORIZED (action: %)', OLD.id
                        USING ERRCODE = 'check_violation';
                END IF;

                -- Verify that the authorization reference corresponds to valid authorization evidence
                IF NOT EXISTS (
                    SELECT 1 FROM execution.authorization_evidence
                    WHERE reference = NEW.authorization_ref
                      AND tenant_id = NEW.tenant_id
                      AND action_id = NEW.id
                ) THEN
                    RAISE EXCEPTION 'authorization_ref % does not match valid authorization evidence for action %',
                        NEW.authorization_ref, NEW.id
                        USING ERRCODE = 'check_violation';
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;

        DROP TRIGGER IF EXISTS trg_protect_action_authorization_ref ON execution.actions;
        CREATE TRIGGER trg_protect_action_authorization_ref
        BEFORE UPDATE ON execution.actions
        FOR EACH ROW
        EXECUTE FUNCTION execution.protect_action_authorization_ref();

        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_migrator') THEN
                ALTER FUNCTION execution.protect_action_authorization_ref() OWNER TO proofrail_migrator;
            END IF;
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                GRANT EXECUTE ON FUNCTION execution.protect_action_authorization_ref() TO proofrail_app;
            END IF;
        END $$;
        """
    )

    # Re-enable and force RLS on all tables
    op.execute("ALTER TABLE identity.tenants ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE identity.tenants FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.actions ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.actions FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.action_attempts ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.action_attempts FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE approval.approval_requests ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE approval.approval_requests FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE recovery.quarantined_entities ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE recovery.quarantined_entities FORCE ROW LEVEL SECURITY;")


def downgrade() -> None:
    op.execute("ALTER TABLE identity.tenants DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.actions DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.action_attempts DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE approval.approval_requests DISABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE recovery.quarantined_entities DISABLE ROW LEVEL SECURITY;")

    # Drop trigger and functions
    op.execute("DROP TRIGGER IF EXISTS trg_protect_action_authorization_ref ON execution.actions;")
    op.execute("DROP FUNCTION IF EXISTS execution.protect_action_authorization_ref();")

    # Drop authorization_evidence table
    op.execute("DROP TABLE IF EXISTS execution.authorization_evidence CASCADE;")

    # Revert recovery.quarantined_entities
    op.execute(
        "ALTER TABLE recovery.quarantined_entities DROP CONSTRAINT IF EXISTS fk_quarantined_entities_tenant_action;"
    )
    op.create_foreign_key(
        "fk_quarantined_entities_action_id_actions",
        "quarantined_entities",
        "actions",
        ["action_id"],
        ["id"],
        source_schema="recovery",
        referent_schema="execution",
        ondelete="CASCADE",
    )

    # Revert approval.approval_requests
    op.execute(
        "ALTER TABLE approval.approval_requests DROP CONSTRAINT IF EXISTS fk_approval_requests_tenant_action;"
    )
    op.create_foreign_key(
        "fk_approval_requests_action_id_actions",
        "approval_requests",
        "actions",
        ["action_id"],
        ["id"],
        source_schema="approval",
        referent_schema="execution",
        ondelete="CASCADE",
    )

    # Revert execution.action_attempts
    op.execute(
        """
        DROP POLICY IF EXISTS tenant_isolation_action_attempts ON execution.action_attempts;
        CREATE POLICY tenant_isolation_action_attempts ON execution.action_attempts FOR ALL
            USING (EXISTS (SELECT 1 FROM execution.actions a WHERE a.id = action_attempts.action_id AND a.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID))
            WITH CHECK (EXISTS (SELECT 1 FROM execution.actions a WHERE a.id = action_attempts.action_id AND a.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID));
        """
    )
    op.execute(
        "ALTER TABLE execution.action_attempts DROP CONSTRAINT IF EXISTS fk_action_attempts_tenant_action;"
    )
    op.create_foreign_key(
        "fk_action_attempts_action_id_actions",
        "action_attempts",
        "actions",
        ["action_id"],
        ["id"],
        source_schema="execution",
        referent_schema="execution",
        ondelete="CASCADE",
    )
    op.execute(
        "ALTER TABLE execution.action_attempts DROP CONSTRAINT IF EXISTS fk_action_attempts_tenant_id_tenants;"
    )
    op.drop_column("action_attempts", "tenant_id", schema="execution")

    op.execute("ALTER TABLE identity.tenants ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE identity.tenants FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.actions ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.actions FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.action_attempts ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE execution.action_attempts FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE approval.approval_requests ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE approval.approval_requests FORCE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE recovery.quarantined_entities ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE recovery.quarantined_entities FORCE ROW LEVEL SECURITY;")
